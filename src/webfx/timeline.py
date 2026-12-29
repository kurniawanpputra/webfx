"""Streaming Apache log aggregation. Never assume the investigator's time zone."""

from __future__ import annotations

import gzip
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from ipaddress import ip_address
from typing import Any

MIN_LOG_COVERAGE_PCT = 50

_MONTHS = {m.lower(): i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_COMMON = re.compile(r"(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d\d):(\d\d):(\d\d)")
_APACHE = re.compile(r"(?:[A-Za-z]{3}\s+)?([A-Za-z]{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s+(\d{4})")
_ISO = re.compile(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)")
_ZONE = re.compile(r"(?:\s*)(Z|UTC|[+-]\d{2}:?\d{2})$", re.I)
_FRACTION = re.compile(r"(?<=:\d\d:\d\d)\.\d{1,9}(?=\s|[Zz+-]|$)")
_ACCESS = re.compile(
    r"^(?P<peer>\S+)\s+\S+\s+\S+\s+\[(?P<stamp>[^\]]*)\]\s+"
    r'"(?:(?P<method>[^"\s]+)\s+(?P<path>[^"\s]+)(?:\s+[^"\s]+)?|-)"'
    r"\s+(?P<status>[1-5][0-9]{2})(?=\s|$)"
)
_ERROR = re.compile(
    r"^(?:\[(?P<stamp>[^\]]*)\]\s+)?\[(?P<module>[\w.-]*):"
    r"(?P<level>emerg|alert|crit|error|warn|notice|info|debug|trace[1-8])\]\s*"
    r"(?P<message>.*)$",
    re.I,
)
_TIMEOUT = re.compile(
    r"^(?:\[pid [^\]]+\]\s*)?(?:\[client (?P<peer>\[[^\]]+\](?::\d+)?|[^\]]+)\]\s*)?"
    r"AH01382:\s+Request (header|body) read timeout\b",
    re.I,
)


# Apache logs capacity exhaustion once per process. Anchored to the message start
# so client-supplied text later in a line cannot imitate the event.
_CAPACITY = re.compile(
    r"^(?:\[pid [^\]]+\]\s*)?AH\d{5}:\s+"
    r"(?:server reached Max(?:RequestWorkers|Clients)\b|scoreboard is full\b)",
    re.I,
)
CRITICAL_LEVELS = ("emerg", "alert", "crit")


@lru_cache(maxsize=64)
def parse_offset(value: str) -> timezone:
    """Fixed offset for dates that do not carry one. No DST inference."""
    if value.upper() in ("Z", "UTC"):
        return timezone.utc
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", value)
    if not m or int(m[2]) > 23 or int(m[3]) > 59:
        raise ValueError("Use --log-timezone=UTC or a fixed offset such as +07:00 or -0500.")
    return timezone(timedelta(hours=int(m[2]), minutes=int(m[3])) * (-1 if m[1] == "-" else 1))


@lru_cache(maxsize=8192)
def _second(stamp: str, offset: timezone | None) -> datetime | None:
    try:
        m = _ZONE.search(stamp)
        if m:
            offset = parse_offset(m[1])
            stamp = stamp[: m.start()]
        common = _COMMON.fullmatch(stamp)
        if common:
            day, month, year, h, minute, sec = common.groups()
            fields = (year, _MONTHS[month.lower()], day, h, minute, sec)
        elif error := _APACHE.fullmatch(stamp):
            month, day, h, minute, sec, year = error.groups()
            fields = (year, _MONTHS[month.lower()], day, h, minute, sec)
        elif iso := _ISO.fullmatch(stamp):
            fields = iso.groups()
        else:
            return None
        dt = datetime(*map(int, fields), tzinfo=offset)
        return dt.astimezone(timezone.utc) if offset else dt
    except (ValueError, KeyError, OverflowError):
        return None


def offset_label(offset: timezone) -> str:
    minutes = int(offset.utcoffset(None).total_seconds() // 60)
    sign, minutes = ("-", -minutes) if minutes < 0 else ("+", minutes)
    return f"{sign}{minutes // 60:02d}:{minutes % 60:02d}"


@lru_cache(maxsize=1024)
def _recorded_offset(tail: str) -> str | None:
    m = _ZONE.search(tail)
    return offset_label(parse_offset(m[1])) if m else None


def timestamp(raw: str | None, offset: timezone | None = None) -> datetime | None:
    if not isinstance(raw, str) or not raw or len(raw) > 100:
        return None
    return _second(_FRACTION.sub("", raw.strip()), offset)


def minute_key(dt: datetime) -> str:
    return dt.isoformat(timespec="minutes").split("+")[0] + (":00Z" if dt.tzinfo else ":00")


@lru_cache(maxsize=16384)
def canonical_ip(value: str) -> str | None:
    if not value or "%" in value or len(value) > 45:
        return None
    try:
        addr = ip_address(value)
        return str(getattr(addr, "ipv4_mapped", None) or addr)
    except ValueError:
        return None


def client_ip(value: str | None) -> str | None:
    """Read Apache [client address:port]. Leave ambiguous bare IPv6 intact."""
    if not value:
        return None
    if value.startswith("["):
        host, _, port = value[1:].partition("]")
        if port and not re.fullmatch(r":\d{1,5}", port):
            return None
        return canonical_ip(host) if not port or int(port[1:]) <= 65535 else None
    direct = canonical_ip(value)
    if direct:
        return direct
    host, _, port = value.rpartition(":")
    if re.fullmatch(r"[0-9]{1,5}", port) and int(port) <= 65535:
        return canonical_ip(host)
    return None


def _read(path):
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as stream:
        yield from stream


def _rank(counts, limit):
    return sorted(counts.items(), key=lambda p: (-p[1], p[0]))[:limit]


def _minute():
    return {
        "seconds": Counter(),
        "ips": Counter(),
        "peers": Counter(),
        "count": 0,
        "status_408": 0,
        "status_5xx": 0,
        "errors": 0,
        "header": 0,
        "body": 0,
        "critical": 0,
        "capacity": 0,
        "matched": Counter(),
    }


def _compact(key, row, access):
    # Only retain per-minute aggregates and the peers relevant to timeouts.
    result = {"start": key, "count": row["count"], "peers": dict(sorted(row["peers"].items()))}
    if access:
        hottest = min(row["ips"], key=lambda ip: (-row["ips"][ip], ip), default=None)
        result.update(
            status_408=row["status_408"],
            status_5xx=row["status_5xx"],
            peak_rps=max(row["seconds"].values()) if key else None,
            active_seconds=len(row["seconds"]) if key else None,
            top_ip=hottest,
            top_count=row["ips"][hottest] if hottest else 0,
            matched=dict(sorted(row["matched"].items())),
        )
    else:
        result.update(errors=row["errors"], header=row["header"], body=row["body"],
                      critical=row["critical"], capacity=row["capacity"])
    return result


def parse_log(path, *, access, offset=None, error_log=None, limit=10) -> dict[str, Any]:
    """Parse access or error records once. A missing time never becomes epoch zero."""
    pattern = _ACCESS if access else _ERROR
    peers = {
        r["start"]: r["peers"]
        for r in (error_log or {}).get("minutes", [])
        if r["start"] and r["start"].endswith("Z") and r["peers"]
    }
    rows = defaultdict(_minute)
    statuses, levels, methods, paths, ips = (Counter() for _ in range(5))
    samples = []
    offsets: Counter[str] = Counter()
    assumed = 0
    total = missed = missing_time = missing_ip = parsed = 0
    reason = "unparsed_access_line" if access else "unparsed_error_line"
    for total, line in enumerate(_read(path), 1):
        line = line.strip()
        if not line:
            continue
        match = pattern.match(line)
        if not match:
            missed += 1
            if len(samples) < 20:
                samples.append({"file": path.name, "line": total, "reason": reason})
            continue
        parsed += 1
        dt = timestamp(match["stamp"], offset)
        key = minute_key(dt) if dt else None
        row = rows[key]
        row["count"] += 1
        if not dt:
            missing_time += 1
        else:
            recorded = _recorded_offset(match["stamp"].strip()[-6:])
            if recorded:
                offsets[recorded] += 1
            elif offset:
                assumed += 1
        if access:
            status = match["status"]
            statuses[status] += 1
            if match["method"]:
                methods[match["method"]] += 1
                paths[match["path"]] += 1
            if dt:
                row["seconds"][dt.second] += 1
            peer = canonical_ip(match["peer"])
            if peer:
                ips[peer] += 1
                row["ips"][peer] += 1
                if peer in peers.get(key, {}):
                    row["matched"][peer] += 1
            else:
                missing_ip += 1
            row["status_5xx"] += int(status.startswith("5"))
            if status == "408":
                row["status_408"] += 1
                if peer:
                    row["peers"][peer] += 1
        else:
            level = match["level"].lower()
            levels[level] += 1
            event = _TIMEOUT.match(match["message"]) if match["module"].lower() == "reqtimeout" else None
            if event:
                row[event[2].lower()] += 1
                peer = client_ip(event["peer"])
                if peer:
                    row["peers"][peer] += 1
                else:
                    missing_ip += 1
            elif level == "error":
                # Timeouts have a separate rule. Do not also score generic errors.
                row["errors"] += 1
            elif level in CRITICAL_LEVELS:
                row["critical"] += 1
            if match["module"].lower().startswith(("mpm_", "core")) and _CAPACITY.match(match["message"]):
                row["capacity"] += 1
    data = {
        "file": str(path),
        "total_lines": total,
        "unparsed_count": missed,
        "unparsed_sample": samples,
        "missing_timestamps": missing_time,
        "missing_client_ips": missing_ip,
        "recorded_offsets": dict(sorted(offsets.items())),
        "assumed_offset": offset_label(offset) if assumed else None,
        "assumed_offset_records": assumed,
        "minutes": [_compact(key, rows[key], access) for key in sorted(rows, key=lambda k: k or "")],
    }
    if access:
        data.update(
            parsed_requests=parsed,
            status_counts=dict(sorted(statuses.items())),
            method_counts=dict(sorted(methods.items())),
            unique_ips=len(ips),
            error_4xx_count=sum(n for k, n in statuses.items() if k.startswith("4")),
            error_5xx_count=sum(n for k, n in statuses.items() if k.startswith("5")),
            top_ip_share=max(ips.values(), default=0) / parsed if parsed else 0.0,
            top_ips=_rank(ips, limit),
            top_paths=_rank(paths, limit),
        )
    else:
        data.update(parsed_lines=parsed, level_counts=dict(sorted(levels.items())))
    return data


def timing_eligible(log):
    parsed = log.get("parsed_requests", log.get("parsed_lines"))
    timed = parsed - log["missing_timestamps"]
    nonblank = parsed + log["unparsed_count"]
    return timed > 0 and 100 * timed >= MIN_LOG_COVERAGE_PCT * nonblank


def _count(value):
    if type(value) is not int or not 0 <= value < 2**64:
        raise ValueError("Expected a nonnegative integer counter.")
    return value


def _peer_total(peers):
    if not isinstance(peers, dict) or any(canonical_ip(ip) != ip or not _count(n) for ip, n in peers.items()):
        raise ValueError("Invalid peer counts.")
    return sum(peers.values())


def validate_minutes(log, access):
    """Validate persisted observation counters before using them in a diff."""
    rows = log["minutes"]
    if not isinstance(rows, list):
        raise ValueError("Expected a list of log minutes.")
    total = untimed = unattributed = events = errors = critical = 0
    previous = None
    for i, row in enumerate(rows):
        key, n = row["start"], _count(row["count"])
        if n == 0:
            raise ValueError("Empty log minute.")
        if key is None and i == 0:
            untimed = n
        else:
            dt = timestamp(key)
            if not dt or minute_key(dt) != key or (previous and previous >= key):
                raise ValueError("Invalid or unsorted log minute.")
            previous = key
        peers = _peer_total(row["peers"])
        total += n
        if access:
            count = _count(row["status_408"])
            errors += _count(row["status_5xx"])
            top = _count(row["top_count"])
            if (top and (not row["top_ip"] or canonical_ip(row["top_ip"]) != row["top_ip"])) or (
                not top and row["top_ip"] is not None
            ):
                raise ValueError("Invalid top peer.")
            if (
                count + row["status_5xx"] > n
                or top > n
                or _peer_total(row["matched"]) > n
                or max([0, *row["peers"].values(), *row["matched"].values()]) > top
            ):
                raise ValueError("Inconsistent access minute.")
            peak, seconds = row["peak_rps"], row["active_seconds"]
            if key is None:
                if peak is not None or seconds is not None:
                    raise ValueError("Untimed record contains a rate.")
            elif not (1 <= _count(seconds) <= 60 and _count(peak) + seconds - 1 <= n <= peak * seconds):
                raise ValueError("Invalid requests per second.")
        else:
            count = _count(row["header"]) + _count(row["body"])
            errors += _count(row["errors"])
            critical += _count(row["critical"])
            if count + row["errors"] + row["critical"] > n or _count(row["capacity"]) > n:
                raise ValueError("Inconsistent error minute.")
        if peers > count:
            raise ValueError("More timeout peers than events.")
        unattributed += count - peers
        events += count
    offsets = log["recorded_offsets"]
    if (
        not isinstance(offsets, dict)
        or any(offset_label(parse_offset(k)) != k for k in offsets)
        or sum(_count(v) for v in offsets.values()) + _count(log["assumed_offset_records"]) > total - untimed
        or (log["assumed_offset"] is None) != (log["assumed_offset_records"] == 0)
        or (log["assumed_offset"] is not None
            and offset_label(parse_offset(log["assumed_offset"])) != log["assumed_offset"])
    ):
        raise ValueError("Invalid recorded time offsets.")
    missing = _count(log["missing_client_ips"])
    if (
        total != log["parsed_requests" if access else "parsed_lines"]
        or untimed != _count(log["missing_timestamps"])
        or missing > total
    ):
        raise ValueError("Inconsistent per-minute totals.")
    if access:
        highest = log["top_ips"][0][1] if log["top_ips"] else 0
        if _count(highest) > total - missing or log["top_ip_share"] != (highest / total if total else 0.0):
            raise ValueError("Inconsistent top peer fraction.")
        counts = log["status_counts"]
        if (
            any(not re.fullmatch(r"[1-5][0-9]{2}", k) for k in counts)
            or events != counts.get("408", 0)
            or errors != log["error_5xx_count"]
            or _count(log["error_4xx_count"]) != sum(n for k, n in counts.items() if k.startswith("4"))
            or missing < unattributed
        ):
            raise ValueError("Status totals do not match the timeline.")
    elif critical > sum(log["level_counts"].get(k, 0) for k in CRITICAL_LEVELS):
        raise ValueError("Critical totals do not match the timeline.")
    elif not errors <= log["level_counts"].get("error", 0) <= errors + events or missing != unattributed:
        raise ValueError("Error totals do not match the timeline.")
