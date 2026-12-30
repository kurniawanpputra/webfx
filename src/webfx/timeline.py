"""Streaming Apache log aggregation. Never assume the investigator's time zone."""

from __future__ import annotations

import gzip
import re
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from ipaddress import ip_address, ip_network
from typing import Any

from .files import GZIP_ERRORS, is_gzip

MIN_LOG_COVERAGE_PCT = 50

_MONTHS = {m.lower(): i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
_COMMON = re.compile(r"(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d\d):(\d\d):(\d\d)")
_APACHE = re.compile(r"(?:[A-Za-z]{3}\s+)?([A-Za-z]{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s+(\d{4})")
_ISO = re.compile(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)")
_ZONE = re.compile(r"(?:\s*)(Z|UTC|[+-]\d{2}:?\d{2})$", re.I)
_FRACTION = re.compile(r"(?<=:\d\d:\d\d)\.\d{1,9}(?=\s|[Zz+-]|$)")
# Apache escapes quotes and control bytes inside quoted fields with a backslash.
_QUOTED = r'[^"\\]*(?:\\.[^"\\]*)*'
# The optional first field is the vhost:port prefix of Debian's vhost_combined format.
_ACCESS = re.compile(
    r"^(?:(?P<vhost>[^\s:]+:\d{1,5})\s+)??(?P<peer>\S+)\s+\S+\s+\S+\s+\[(?P<stamp>[^\]]*)\]\s+"
    rf'"(?P<request>{_QUOTED})"\s+(?P<status>[1-5][0-9]{{2}})(?=\s|$)'
    rf'(?:\s+\S+\s+"(?P<referer>{_QUOTED})"\s+"(?P<agent>{_QUOTED})")?'
)
# A login name can contain spaces. Apache writes a quote inside a name as \", so the first
# ] "  after the name is the real end of the timestamp, whatever a client sends.
_ACCESS_SPACED_USER = re.compile(
    r"^(?:(?P<vhost>[^\s:]+:\d{1,5})\s+)?(?P<peer>\S+)\s+\S+\s"
    r'(?:[^"\\]|\\.)*?\s\[(?P<stamp>[^\]\[]{1,100})\]\s+'
    rf'"(?P<request>{_QUOTED})"\s+(?P<status>[1-5][0-9]{{2}})(?=\s|$)'
    rf'(?:\s+\S+\s+"(?P<referer>{_QUOTED})"\s+"(?P<agent>{_QUOTED})")?'
)
_REQUEST = re.compile(r"([A-Za-z][A-Za-z_-]*)\s+(\S+)(?:\s+\S+)?")
MAX_NETWORKS = 70_000  # Every IPv4 /16 fits.
_OPEN_MINUTES = 10
_KEPT = 3
_ERROR = re.compile(
    r"^(?:\[(?P<stamp>[^\]]*)\]\s+)?\[(?:(?P<module>[\w.-]*):)?"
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
    r"^(?:\[pid [^\]]+\]\s*)?(?:AH\d{5}:\s+)?"
    r"(?:server reached Max(?:RequestWorkers|Clients)\b|scoreboard is full\b)",
    re.I,
)
# The event MPM logs this once (AH10159) when it can no longer keep spare threads.
_NEAR_CAPACITY = re.compile(
    r"^(?:\[pid [^\]]+\]\s*)?(?:AH\d{5}:\s+)?server is within MinSpareThreads of MaxRequestWorkers\b",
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
            fields = [year, _MONTHS[month.lower()], day, h, minute, sec]
        elif error := _APACHE.fullmatch(stamp):
            month, day, h, minute, sec, year = error.groups()
            fields = [year, _MONTHS[month.lower()], day, h, minute, sec]
        elif iso := _ISO.fullmatch(stamp):
            fields = list(iso.groups())
        else:
            return None
        dt = datetime(*map(int, fields)).replace(tzinfo=offset)  # type: ignore[arg-type]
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


@lru_cache(maxsize=65536)
def network(ip: str) -> str:
    """Group a canonical address by IPv4 /16 or IPv6 /32, roughly one provider block."""
    if ":" in ip:
        return str(ip_network((ip, 32), strict=False))
    a, b, _ = ip.split(".", 2)
    return f"{a}.{b}.0.0/16"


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


def _read(path, damaged):
    """Yield every readable line. A damaged gzip file is noted, not fatal."""
    opener = gzip.open if is_gzip(path) else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as stream:
        try:
            yield from stream
        except GZIP_ERRORS:
            damaged.append(str(path))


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
        "near_capacity": 0,
        "matched": Counter(),
        "paths": Counter(),
        "agents": Counter(),
        "combined": 0,
        "no_referer": 0,
        "new_networks": 0,
        "squeezed": 0,
    }


def _squeeze(row):
    """Shrink finished minutes, or a day of paths and agents would not fit in memory."""
    row["squeezed"] = len(row["paths"]) - _KEPT if len(row["paths"]) > _KEPT else 0
    for name in ("paths", "agents"):
        row[name] = Counter(dict(row[name].most_common(_KEPT)))


def _leader(counts):
    if not counts:
        return None, 0
    name = min(counts, key=lambda k: (-counts[k], k))
    return name[:200], counts[name]


def _compact(key, row, access, known):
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
            distinct_paths=row["squeezed"] + len(row["paths"]),
            combined=row["combined"],
            no_referer=row["no_referer"],
            new_network_requests=row["new_networks"] if known is not None else None,
        )
        result["top_path"], result["top_path_count"] = _leader(row["paths"])
        result["top_agent"], result["top_agent_count"] = _leader(row["agents"])
    else:
        result.update(errors=row["errors"], header=row["header"], body=row["body"],
                      critical=row["critical"], capacity=row["capacity"], near_capacity=row["near_capacity"])
    return result


def parse_log(sources, *, access, offset=None, error_log=None, limit=10, known_networks=None) -> dict[str, Any]:
    """Parse one log, given as one or more rotated files. A missing time never becomes epoch zero."""
    files = [sources] if not isinstance(sources, (list, tuple)) else list(sources)
    pattern = _ACCESS if access else _ERROR
    peers = {
        r["start"]: r["peers"]
        for r in (error_log or {}).get("minutes", [])
        if r["start"] and r["start"].endswith("Z") and r["peers"]
    }
    rows: dict[str | None, dict[str, Any]] = {}
    open_minutes: deque[str] = deque()
    statuses: Counter[str] = Counter()
    levels: Counter[str] = Counter()
    methods: Counter[str] = Counter()
    paths: Counter[str] = Counter()
    ips: Counter[str] = Counter()
    vhosts: Counter[str] = Counter()
    networks: Counter[str] = Counter()
    malformed = 0
    samples: list[dict[str, Any]] = []
    damaged: list[str] = []
    offsets: Counter[str] = Counter()
    assumed = 0
    total = missed = missing_time = missing_ip = parsed = 0
    reason = "unparsed_access_line" if access else "unparsed_error_line"
    records = ((name, number, text) for name in files for number, text in enumerate(_read(name, damaged), 1))
    for total, (path, number, line) in enumerate(records, 1):  # noqa: B007
        line = line.strip()
        if not line:
            continue
        match = pattern.match(line)
        if not match and access:
            match = _ACCESS_SPACED_USER.match(line)
        if not match:
            missed += 1
            if len(samples) < 20:
                samples.append({"file": path.name, "line": number, "reason": reason})
            continue
        parsed += 1
        dt = timestamp(match["stamp"], offset)
        key = minute_key(dt) if dt else None
        row = rows.get(key)
        if row is None:
            row = rows[key] = _minute()
            if access and key:
                open_minutes.append(key)
                if len(open_minutes) > _OPEN_MINUTES:
                    _squeeze(rows[open_minutes.popleft()])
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
            request = _REQUEST.fullmatch(match["request"])
            if request:
                methods[request[1]] += 1
                # Drop the query so random parameters cannot hide a repeated target.
                target = request[2].partition("?")[0][:200]
                paths[target] += 1
                row["paths"][target] += 1
            elif match["request"] not in ("", "-"):
                malformed += 1
            if match["vhost"]:
                vhosts[match["vhost"]] += 1
            if match["agent"] is not None:
                row["combined"] += 1
                row["agents"][match["agent"]] += 1
                row["no_referer"] += match["referer"] in ("-", "")
            if dt:
                row["seconds"][dt.second] += 1
            peer = canonical_ip(match["peer"])
            if peer:
                ips[peer] += 1
                row["ips"][peer] += 1
                block = network(peer)
                networks[block] += 1
                if known_networks is not None and block not in known_networks:
                    row["new_networks"] += 1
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
            module = (match["module"] or "").lower()
            levels[level] += 1
            event = _TIMEOUT.match(match["message"]) if module == "reqtimeout" else None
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
            # Apache 2.2 has neither module names nor AH codes.
            if not module or module.startswith(("mpm_", "core")):
                row["capacity"] += bool(_CAPACITY.match(match["message"]))
                row["near_capacity"] += bool(_NEAR_CAPACITY.match(match["message"]))
    data = {
        "file": str(files[0]),
        "files": [str(name) for name in files],
        "damaged_files": damaged,
        "total_lines": total,
        "unparsed_count": missed,
        "unparsed_sample": samples,
        "missing_timestamps": missing_time,
        "missing_client_ips": missing_ip,
        "recorded_offsets": dict(sorted(offsets.items())),
        "assumed_offset": offset_label(offset) if assumed else None,
        "assumed_offset_records": assumed,
        "minutes": [_compact(key, rows[key], access, known_networks) for key in sorted(rows, key=lambda k: k or "")],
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
            malformed_requests=malformed,
            top_vhosts=_rank(vhosts, limit),
            networks=sorted(networks)[:MAX_NETWORKS],
            top_networks=_rank(networks, limit),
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
            combined = _count(row["combined"])
            fresh = row["new_network_requests"]
            if (
                combined > n
                or _count(row["no_referer"]) > combined
                or _count(row["top_agent_count"]) > combined
                or _count(row["top_path_count"]) > n
                or _count(row["distinct_paths"]) > n
                or (fresh is not None and _count(fresh) > n)
                or any(row[k] is not None and not isinstance(row[k], str) for k in ("top_path", "top_agent"))
            ):
                raise ValueError("Inconsistent traffic mix.")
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
            if count + row["errors"] + row["critical"] > n or max(
                    _count(row["capacity"]), _count(row["near_capacity"])) > n:
                raise ValueError("Inconsistent error minute.")
        if peers > count:
            raise ValueError("More timeout peers than events.")
        unattributed += count - peers
        events += count
    if not isinstance(log["damaged_files"], list) or not all(isinstance(name, str) for name in log["damaged_files"]):
        raise ValueError("Invalid list of damaged files.")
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
        blocks = log["networks"]
        if not isinstance(blocks, list) or len(blocks) > MAX_NETWORKS or not all(isinstance(b, str) for b in blocks):
            raise ValueError("Invalid source networks.")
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
