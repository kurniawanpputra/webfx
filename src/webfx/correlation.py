"""Deterministic, evidence-aware scoring for WebFX. Pure functions, no file I/O."""

from __future__ import annotations

import math
from statistics import median
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from .timeline import MIN_LOG_COVERAGE_PCT, canonical_ip, minute_key, timing_eligible

POLICY = "minute-v3"
TIMEOUT_THRESHOLD = 20
VOLUME = "high_http_request_volume"
CONCENTRATION = "concentrated_source_ip"
FIVE_XX = "elevated_http_5xx"
ERRORS = "elevated_error_log_entries"
CRITICAL = "critical_apache_errors"
CAPACITY = "apache_capacity_exhausted"
AUTOMATED = "automated_traffic_pattern"
NEW_SOURCES = "surge_from_new_networks"
CONFIG = "slow_read_vulnerable_timeout_config"
HTTP_TIMEOUT = "elevated_http_408"
REQ_TIMEOUT = "request_timeout_burst"
HEADER = "elevated_request_header_timeouts"
BODY = "elevated_request_body_timeouts"
IP_408 = "concentrated_http_408_source"
IP_ERROR = "concentrated_reqtimeout_source"
SYN = "elevated_syn_rate"
PACKETS = "high_packet_rate"
SYN_FLOOR = 50
ACCESS_RULES = {VOLUME, CONCENTRATION, FIVE_XX, HTTP_TIMEOUT, IP_408, AUTOMATED, NEW_SOURCES}
ERROR_RULES = {ERRORS, CRITICAL, CAPACITY, REQ_TIMEOUT, HEADER, BODY, IP_ERROR}
PCAP_RULES = {SYN, PACKETS}
# signal: (floor, points at the floor, maximum points, multiple of the floor that earns the maximum)
# Points grow with the logarithm of the measurement, so each doubling adds the same amount.
SCALES = {
    VOLUME: (1, 10, 50, 50),  # floor 1 = the smallest traffic that meets any volume trigger
    CONCENTRATION: (100, 5, 20, 1000),
    FIVE_XX: (20, 15, 30, 50),
    ERRORS: (20, 10, 20, 50),
    CRITICAL: (1, 10, 20, 100),
    CAPACITY: (1, 25, 25, 2),
    HTTP_TIMEOUT: (TIMEOUT_THRESHOLD, 40, 60, 10),
    REQ_TIMEOUT: (TIMEOUT_THRESHOLD, 40, 60, 10),
    SYN: (SYN_FLOOR, 20, 50, 20),
    PACKETS: (15000, 10, 20, 20),
    "high_established_tcp_sockets": (300, 20, 35, 20),
    "elevated_time_wait_sockets": (150, 10, 20, 20),
    "elevated_syn_recv_sockets": (50, 20, 50, 20),
}
# With a baseline, a signal needs GROWTH_MIN times the baseline peak. GROWTH_FULL earns the maximum.
GROWTH_MIN = 2
GROWTH_FULL = 20
BASELINE_FLOORS = {"requests": 200, "peak_rps": 50}
BASELINE_MAXIMUM = {VOLUME: (15, 70), SYN: (20, 70)}
# Heavy traffic alone looks the same as a popular site. Without a baseline or
# one of these symptoms, the score stays below the strong band.
# How the traffic is made up, compared with normal minutes. Two or more changes
# at once suggest software rather than the usual visitors.
MIX_POINTS = {2: 20, 3: 40, 4: 50}
NEW_SOURCES_POINTS = 10
MIX_FLOOR = 200          # requests in the judged minute
MIX_NORMAL_REQUESTS = 30  # smallest minute that says anything about normal traffic
MIX_NORMAL_MINUTES = 60   # minutes needed before a log can serve as its own reference
MIX_FIELDS = ("top_path", "distinct_paths", "top_agent", "no_referer", "new_networks")
MIX_LABELS = {
    "path": "requests concentrate on one path, or spread over unusually many",
    "agent": "one user agent dominates",
    "referer": "requests lack a referer",
    "networks": "requests come from networks not seen before",
}
# Volume that grew less than this, with an unchanged mix, fits a busy day.
SURGE_GROWTH = 10
SURGE_FACTOR = 0.6
MIN_ERROR_SHARE = 0.01
SYMPTOMS = {FIVE_XX, HTTP_TIMEOUT, REQ_TIMEOUT, CAPACITY, "elevated_syn_recv_sockets"}
UNCORROBORATED_MAX = 69
SOCKET_RULES = {
    "estab": ("high_established_tcp_sockets", 300, 20),
    "time_wait": ("elevated_time_wait_sockets", 150, 10),
    "syn_recv": ("elevated_syn_recv_sockets", 50, 20),
}
BASELINE_FIELDS = ("requests", "peak_rps", "status_5xx", "status_408", "errors", "critical", "capacity",
                   "reqtimeout", "syn_rate_per_sec", "packets", "estab", "time_wait", "syn_recv")
BASELINE_SHARES = ("status_5xx_share", "status_408_share")
EXPLANATIONS = {
    VOLUME: "Requests per minute or per second reached the volume trigger. Points grow with volume.",
    CONCENTRATION: "One peer supplied at least 60% of 100 or more requests in a minute.",
    FIVE_XX: "At least 20 server error responses in a minute, and at least 1% of requests.",
    AUTOMATED: "The make-up of the traffic changed in at least two ways at once. "
               "Crawlers, monitoring and app campaigns can do this too.",
    ERRORS: "At least 20 error-level entries excluding recognised request timeouts.",
    CRITICAL: "At least one crit, alert or emerg entry. Check the cause, which may be unrelated to load.",
    CAPACITY: "Apache reported that it reached MaxRequestWorkers or filled its scoreboard. "
              "Clients may have been refused. Apache logs this once, not per refused request.",
    NEW_SOURCES: "Volume grew and an unusual share came from networks absent from the baseline.",
    CONFIG: "Timeout >= 60 s or KeepAliveTimeout >= 10 s. This is context only.",
    HTTP_TIMEOUT: "At least 20 HTTP 408 responses in a minute.",
    REQ_TIMEOUT: "At least 20 AH01382 header/body timeouts in a minute. Investigate possible slow HTTP activity.",
    HEADER: "At least 20 header timeouts in a minute (detail only).",
    BODY: "At least 20 body timeouts in a minute (detail only).",
    IP_408: "One peer accounts for at least 60% of a 408 burst (detail only).",
    IP_ERROR: "One peer accounts for at least 60% of an AH01382 burst (detail only).",
    SYN: "At least 50 initial TCP SYN packets per second among readable packets.",
    PACKETS: "At least 250 packets per second in a 60-second bucket.",
}
for _field, (_name, _minimum, _) in SOCKET_RULES.items():
    EXPLANATIONS[_name] = f"At least {_minimum} {_field} sockets in a snapshot."


def verdict(score):
    if score is None:
        return "insufficient evidence"
    if score >= 70:
        return "strong dos signal"
    return "moderate dos signal" if score >= 40 else "low / baseline signal"


def _peak(rows, field):
    return max((row[field] for row in rows if row.get(field) is not None), default=None)


def _network(stats, sources):
    """Keep unknowns distinct from zero. An ss snapshot has no capture time."""
    buckets = stats.get("buckets") or []
    sockets = [b["sockets"] for b in buckets if b.get("sockets")] if "sockets" in sources else []
    if not buckets and "sockets" in sources:
        sockets = [stats["socket_statistics"]["tcp"]]
    captures = []
    if "pcap" in sources:
        captures = [b for b in buckets if (b.get("pcap") or {}).get("packets", 0)]
        if not buckets:
            captures = [{"pcap": stats["pcap"]}]
    packet_rows = [b["pcap"] for b in captures]
    count = _peak(packet_rows, "packets") if buckets else None
    rate = _peak(packet_rows, "syn_rate_per_sec")
    peaks = {
        "max_established_tcp": _peak(sockets, "estab"),
        "max_time_wait_tcp": _peak(sockets, "time_wait"),
        "max_syn_recv_tcp": _peak(sockets, "syn_recv"),
        "peak_syn_rate_per_sec": round(rate, 4) if rate is not None else None,
        "peak_pkt_rate_per_sec": round(count / 60, 4) if count is not None else None,
    }
    return peaks, sockets, captures


def _capture_start(bucket):
    """Only a documented, aligned UTC minute can join log observations."""
    if bucket.get("start_utc") is None:
        if bucket.get("end_utc") is not None:
            raise ValueError("PCAP bucket end without a start.")
        return None

    def utc_minute(value):
        raw = value[:-1] + "+00:00" if value.endswith("Z") else value
        if len(raw) != 25 or raw[10] != "T" or not raw.endswith("+00:00"):
            raise ValueError("Expected a UTC bucket like 2026-12-24T02:00:00Z.")
        dt = datetime.fromisoformat(raw)
        if dt.utcoffset() != timedelta(0) or dt.second or dt.microsecond:
            raise ValueError("Expected a PCAP UTC minute boundary.")
        return dt.astimezone(timezone.utc)

    start = utc_minute(bucket["start_utc"])
    if bucket.get("end_utc") is not None and utc_minute(bucket["end_utc"]) - start != timedelta(seconds=60):
        raise ValueError("Expected a 60-second PCAP bucket.")
    return minute_key(start)


def syn_undecided(row):
    """True when unreadable packets could change whether the SYN rule applies.

    The observed rate is a lower bound. Counting every unreadable packet as a
    SYN gives the upper bound.
    """
    rate = row.get("syn_rate_per_sec")
    if rate is None:
        return True
    return rate < SYN_FLOOR <= rate + (row.get("syn_unclassified_packets") or 0) / 60


def baseline_metrics(artifacts, sources):
    """Peak normal activity from a baseline run. None marks an unusable measurement."""
    result: dict[str, Any] = dict.fromkeys(BASELINE_FIELDS)
    result.update(dict.fromkeys(BASELINE_SHARES))
    result["dominant_peers"] = []
    result["mix"] = None
    for name, fields in (("access_log", ("peak_rps", "status_5xx", "status_408")),
                         ("error_log", ("errors", "critical", "capacity"))):
        log = artifacts.get(name)
        if not log or not timing_eligible(log):
            continue
        rows = [r for r in log["minutes"] if r["start"]]
        for field in fields:
            result[field] = _peak(rows, field)
        if name == "access_log":
            result["requests"] = _peak(rows, "count")
            total = sum(r["count"] for r in rows)
            for field in ("status_5xx", "status_408"):
                result[field + "_share"] = sum(r[field] for r in rows) / total
            result["mix"] = _normal_mix(rows, 0.99)
            result["dominant_peers"] = sorted({r["top_ip"] for r in rows if _concentrated(r)})
        else:
            result["reqtimeout"] = max(r["header"] + r["body"] for r in rows)
    _, sockets, captures = _network(artifacts.get("pcap_summary", {}), sources)
    for field in SOCKET_RULES:
        result[field] = _peak(sockets, field)
    packets = [c["pcap"] for c in captures if c.get("start_utc")]
    result["packets"] = _peak(packets, "packets")
    if packets and not any(syn_undecided(p) for p in packets):
        result["syn_rate_per_sec"] = _peak(packets, "syn_rate_per_sec")
    return result


def validate_baseline(metrics):
    if not isinstance(metrics, dict) or set(metrics) != {*BASELINE_FIELDS, *BASELINE_SHARES, "dominant_peers", "mix"}:
        raise ValueError("Invalid baseline measurements.")
    for field in BASELINE_FIELDS:
        value = metrics[field]
        types = (int, float) if field == "syn_rate_per_sec" else (int,)
        if value is not None and (type(value) not in types or not 0 <= value < 2**64):
            raise ValueError(f"Invalid baseline value for {field}.")
    mix = metrics["mix"]
    shares = [metrics[name] for name in BASELINE_SHARES]
    if mix is not None:
        if not isinstance(mix, dict) or set(mix) != {*MIX_FIELDS, "minutes"} or type(mix["minutes"]) is not int:
            raise ValueError("Invalid baseline traffic mix.")
        shares += [mix[name] for name in MIX_FIELDS]
    if any(v is not None and (type(v) not in (int, float) or not 0 <= v <= 1) for v in shares):
        raise ValueError("Invalid baseline share.")
    peers = metrics["dominant_peers"]
    if not isinstance(peers, list) or any(not isinstance(p, str) or canonical_ip(p) != p for p in peers):
        raise ValueError("Invalid baseline peers.")
    return metrics


def _concentrated(row):
    return row["count"] >= 100 and 5 * row["top_count"] >= 3 * row["count"]


def _shares(row):
    """Shares that describe a minute of traffic. None marks a field the log lacks."""
    n, combined = row["count"], row["combined"]
    detailed = combined >= 0.9 * n
    fresh = row["new_network_requests"]
    return {
        "top_path": row["top_path_count"] / n,
        "distinct_paths": row["distinct_paths"] / n,
        "top_agent": row["top_agent_count"] / combined if detailed else None,
        "no_referer": row["no_referer"] / combined if detailed else None,
        "new_networks": fresh / n if fresh is not None else None,
    }


def _normal_mix(rows, level):
    """Upper end (or median) of each share over ordinary minutes."""
    shares = [_shares(r) for r in rows if r["start"] and r["count"] >= MIX_NORMAL_REQUESTS]
    if not shares:
        return None
    result: dict[str, Any] = {"minutes": len(shares)}
    for name in MIX_FIELDS:
        values = sorted(s[name] for s in shares if s[name] is not None)
        if len(values) < len(shares):
            result[name] = None
        elif level is None:
            result[name] = median(values)
        else:
            result[name] = values[min(len(values) - 1, int(level * len(values)))]
    return result


def _mix_changes(row, normal, own):
    """Return (changed kinds, kinds that could be assessed).

    normal comes from the baseline. own is this log's median minute. Whether
    networks are new is judged against own, because every day brings new visitors.
    """
    changed: set[str] = set()
    measured: set[str] = set()
    shares = _shares(row)
    checks = [("path", "top_path"), ("path", "distinct_paths"), ("agent", "top_agent"), ("referer", "no_referer")]
    for kind, name in checks:
        usual = (normal or own or {}).get(name)
        if shares[name] is None or usual is None or usual >= 0.9:
            continue
        measured.add(kind)
        margin = 0.2 if normal else 0.3
        if shares[name] >= usual + min(margin, (1 - usual) / 2):
            changed.add(kind)
    fresh = shares["new_networks"]
    if normal and fresh is not None:
        usual = own["new_networks"] if own else 0.4 if normal["minutes"] >= MIX_NORMAL_MINUTES else None
        if usual is not None and usual < 0.9:
            measured.add("networks")
            if fresh >= usual + min(0.2, (1 - usual) / 2):
                changed.add("networks")
    return changed, measured


class _Candidate:
    """Points for one observation, measured against the baseline when there is one."""

    def __init__(self, baseline):
        self.baseline = baseline
        self.points: dict[str, int] = {}
        self.details: dict[str, dict[str, Any]] = {}
        self.within: set[str] = set()
        self.grew = False
        self.mix: list[str] = []
        self.usual_mix = False

    def add(self, signal, value, field, *, floor=None, unit=None):
        """Score one measurement and keep the highest result for the signal."""
        first, low, high, multiple = SCALES[signal]
        floor = first if floor is None else floor
        if value is None or value < floor:
            return
        normal = self.baseline.get(field) if self.baseline else None
        detail = {"measurement": unit or field, "value": value, "baseline": normal, "growth": None}
        if normal is None:
            position = math.log(value / floor) / math.log(multiple)
        else:
            # Half the floor stands in for a near-zero baseline, so 1 -> 5 is not a fivefold surge.
            growth = value / max(normal, floor / GROWTH_MIN)
            if growth < GROWTH_MIN:
                self.within.add(signal)
                return
            low, high = BASELINE_MAXIMUM.get(signal, (low, high))
            position = math.log(growth / GROWTH_MIN) / math.log(GROWTH_FULL / GROWTH_MIN)
            detail["growth"] = round(value / normal, 2) if normal else None
            self.grew = True
        points = round(low + (high - low) * min(1.0, position))
        if points > self.points.get(signal, -1):
            self.points[signal] = points
            self.details[signal] = detail

    def total(self, extra=0):
        score = min(100, sum(self.points.values()) + extra)
        if not self.grew and len(self.mix) < 3 and not SYMPTOMS.intersection(self.points):
            score = min(score, UNCORROBORATED_MAX)
        return score


def _share_is_normal(access, field, baseline):
    """Errors that merely rise along with traffic say nothing new."""
    usual = (baseline or {}).get(field + "_share")
    return bool(usual) and access[field] < 2 * usual * access["count"]


def _count_traffic_once(result, access, packet):
    """Requests, their SYN packets and all their packets are one event, not three."""
    points = result.points
    if VOLUME not in points:
        return
    rate = (packet or {}).get("syn_rate_per_sec")
    if rate is None or rate * 60 <= 1.5 * access["count"]:
        if SYN in points:
            points[SYN if points[SYN] <= points[VOLUME] else VOLUME] = 0
        if PACKETS in points:
            points[PACKETS] = 0


def _discount_ordinary_surge(result, measured):
    """Lower volume points when the visitors look the same as usual."""
    points = result.points
    growth = result.details.get(VOLUME, {}).get("growth")
    if (growth is None or growth >= SURGE_GROWTH or result.mix or len(measured) < 3
            or CONCENTRATION in points or SYMPTOMS.intersection(points)):
        return
    result.usual_mix = True
    for name in (VOLUME, SYN):
        if points.get(name):
            points[name] = round(points[name] * SURGE_FACTOR)


def _scores(access, error, packet, packet_bucket, baseline, own):
    # A signal with zero extra points supplies detail for a rule already counted.
    result = _Candidate(baseline)
    points = result.points
    patterns = []
    measured: set[str] = set()
    if access:
        n = access["count"]
        if access["peak_rps"] >= 100:
            patterns.append("http_request_burst")
        if n >= 600 and access["active_seconds"] >= 30:
            patterns.append("sustained_http_activity")
        if baseline and baseline.get("requests") is not None:
            for field, value in (("requests", n), ("peak_rps", access["peak_rps"])):
                result.add(VOLUME, value, field, floor=BASELINE_FLOORS[field])
            if VOLUME in points:
                result.within.discard(VOLUME)
        elif n >= 1000 or patterns:
            sustained = n / 600 if access["active_seconds"] >= 30 else 0
            result.add(VOLUME, max(1, n / 1000, access["peak_rps"] / 100, sustained), "volume")
            result.details[VOLUME].update(measurement="requests", value=n)
        if _concentrated(access):
            if baseline and access["top_ip"] in baseline["dominant_peers"]:
                result.within.add(CONCENTRATION)  # The usual proxy or gateway.
            else:
                result.add(CONCENTRATION, access["top_count"], "top_count", floor=60)
        if access["status_5xx"] >= MIN_ERROR_SHARE * n:
            if _share_is_normal(access, "status_5xx", baseline):
                if access["status_5xx"] >= SCALES[FIVE_XX][0]:
                    result.within.add(FIVE_XX)
            else:
                result.add(FIVE_XX, access["status_5xx"], "status_5xx")
        if _share_is_normal(access, "status_408", baseline):
            if access["status_408"] >= TIMEOUT_THRESHOLD:
                result.within.add(HTTP_TIMEOUT)
        else:
            result.add(HTTP_TIMEOUT, access["status_408"], "status_408")
        if n >= MIX_FLOOR:
            changed, measured = _mix_changes(access, (baseline or {}).get("mix"), own)
            result.mix = sorted(changed)
            if len(changed) in MIX_POINTS:
                points[AUTOMATED] = MIX_POINTS[len(changed)]
                result.details[AUTOMATED] = {"measurement": "changes", "value": len(changed),
                                             "baseline": None, "growth": None}
        if HTTP_TIMEOUT in points and 5 * max(access["peers"].values(), default=0) >= 3 * access["status_408"]:
            points[IP_408] = 0
    if error:
        result.add(ERRORS, error["errors"], "errors")
        result.add(CRITICAL, error["critical"], "critical")
        result.add(CAPACITY, error["capacity"], "capacity")
        events = error["header"] + error["body"]
        result.add(REQ_TIMEOUT, events, "reqtimeout")
        if REQ_TIMEOUT in points:
            if HTTP_TIMEOUT in points:
                # Both logs can record the same requests. Count the larger result once.
                smaller = HTTP_TIMEOUT if points[REQ_TIMEOUT] > points[HTTP_TIMEOUT] else REQ_TIMEOUT
                points[smaller] = 0
            if error["header"] >= TIMEOUT_THRESHOLD:
                points[HEADER] = 0
            if error["body"] >= TIMEOUT_THRESHOLD:
                points[BODY] = 0
            if 5 * max(error["peers"].values(), default=0) >= 3 * events:
                points[IP_ERROR] = 0
    if packet:
        result.add(SYN, packet.get("syn_rate_per_sec"), "syn_rate_per_sec")
        if packet_bucket:
            result.add(PACKETS, packet["packets"], "packets")
    if access:
        if result.mix == ["networks"] and VOLUME in points:
            points[NEW_SOURCES] = NEW_SOURCES_POINTS
        _discount_ordinary_surge(result, measured)
        _count_traffic_once(result, access, packet)
    return result, patterns


def _rank(counts, limit):
    return [
        {"ip": ip, "count": n}
        for ip, n in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))[:limit]
    ]


def _total(log, key):
    return sum(m[key] for m in log["minutes"]) if log else None


def correlate(artifacts, sources, top_n, baseline=None):
    """Compare independent candidates, never sum peaks from unrelated times."""
    access = artifacts.get("access_log")
    error = artifacts.get("error_log")
    stats = artifacts.get("pcap_summary", {})
    peaks, snapshots, captures = _network(stats, sources)
    warnings = []
    incomplete = []
    groups = {}
    clocks = {}
    ranks = {"http_408": Counter(), "ah01382": Counter()}
    for source, log, rank in (("access_log", access, "http_408"), ("error_log", error, "ah01382")):
        if not log:
            continue
        kinds = set()
        usable_time = timing_eligible(log)
        for row in log["minutes"]:
            key = row["start"]
            ranks[rank].update(row["peers"])
            if not key or not usable_time:
                continue
            clock = "UTC" if key.endswith("Z") else source + "_local"
            kinds.add(clock)
            groups.setdefault((clock, key), {})[source] = row
        clocks[source] = sorted(kinds)
        if log["missing_timestamps"]:
            warnings.append(
                f"{source}: {log['missing_timestamps']} parsed records lack a valid time. "
                "They are excluded from timed windows."
            )
            incomplete.append(source)
            if not usable_time:
                warnings.append(
                    f"{source}: fewer than {MIN_LOG_COVERAGE_PCT}% of nonblank records have valid times. "
                    "Time-based rules skipped."
                )
        if kinds - {"UTC"}:
            other = access if source == "error_log" else error
            hint = ", ".join((other or {}).get("recorded_offsets", {}))
            warnings.append(f"{source}: local times are isolated. Supply --log-timezone for UTC alignment."
                            + (f" The other log records {hint}." if hint else ""))
        if len(kinds) > 1:
            warnings.append(f"{source}: mixed local and UTC clocks. Time comparisons disabled.")
            if source not in incomplete:
                incomplete.append(source)
        if log["missing_client_ips"]:
            warnings.append(f"{source}: {log['missing_client_ips']} records lack a usable peer address.")
    for i, bucket in enumerate(captures):
        key = _capture_start(bucket)
        if key:
            group = groups.setdefault(("UTC", key), {})
            if "pcap" in group:
                raise ValueError("Duplicate PCAP minute. Supply one packet bucket per UTC minute.")
        else:
            if "pcap" not in incomplete:
                warnings.append("Unaligned capture measurements are scored separately.")
                incomplete.append("pcap")
            group = groups.setdefault(("capture", str(i)), {})
        group["pcap"] = bucket["pcap"]
    own = None
    if access and timing_eligible(access):
        own = _normal_mix(access["minutes"], None)
        if own and own["minutes"] < MIX_NORMAL_MINUTES:
            own = None
    windows = []
    candidates = []
    peak_timeouts = None
    for (clock, key), group in sorted(groups.items()):
        a, e, packet = group.get("access_log"), group.get("error_log"), group.get("pcap")
        result, patterns = _scores(a, e, packet, bool(stats.get("buckets")), baseline, own)
        points = result.points
        timed = clock != "capture"
        start = key if timed else None
        n408 = a["status_408"] if a else None
        nevents = e["header"] + e["body"] if e else None
        if a or e:
            peak_timeouts = max(peak_timeouts or 0, n408 or 0, nevents or 0)
        matches = []
        if a and e:
            for ip in sorted(a["matched"].keys() & e["peers"].keys()):
                matches.append(
                    {
                        "ip": ip,
                        "requests": a["matched"][ip],
                        "http_408": a["peers"].get(ip, 0),
                        "ah01382": e["peers"][ip],
                    }
                )
        entry = {
            "clock": clock,
            "start": start,
            "sources": sorted(group),
            "top_ip": a["top_ip"] if a else None,
            "top_ip_requests": a["top_count"] if a and a["top_ip"] else None,
            "requests": a["count"] if a else None,
            "peak_rps": a["peak_rps"] if a else None,
            "http_408": n408,
            "http_5xx": a["status_5xx"] if a else None,
            "header_timeouts": e["header"] if e else None,
            "body_timeouts": e["body"] if e else None,
            "ah01382": nevents,
            "error_entries": e["errors"] if e else None,
            "critical_entries": e["critical"] if e else None,
            "capacity_events": e["capacity"] if e else None,
            "packets": packet.get("packets") if packet else None,
            "syn_rate_per_sec": packet.get("syn_rate_per_sec") if packet else None,
            "syn_unclassified_pct": packet.get("syn_unclassified_pct") if packet else None,
            "possible_slow_http": nevents >= TIMEOUT_THRESHOLD if e else None,
            "matched_peers": matches,
            "top_path": a["top_path"] if a else None,
            "top_path_requests": a["top_path_count"] if a else None,
            "top_agent": a["top_agent"] if a else None,
            "top_agent_requests": a["top_agent_count"] if a else None,
            "mix_changes": result.mix if a else None,
            "usual_mix": result.usual_mix,
            "patterns": patterns,
            "points": points,
            "activity_score": result.total(),
        }
        windows.append(entry)
        candidates.append((f"{clock} {key}", result))
    for i, sockets in enumerate(snapshots):
        result = _Candidate(baseline)
        for field, (signal, _, _) in SOCKET_RULES.items():
            result.add(signal, sockets.get(field), field)
        candidates.append((f"socket snapshot {i + 1}", result))
    # With no usable time, keep simple untimed counts distinct from timed rates.
    if error and not timing_eligible(error):
        for row in error["minutes"]:
            if row["start"] is None:
                result = _Candidate(None)
                result.add(CAPACITY, row["capacity"], "capacity")
                for signal, value in ((ERRORS, row["errors"]), (CRITICAL, row["critical"])):
                    if value >= SCALES[signal][0]:
                        # A total without times is no rate, so volume cannot add points.
                        result.points[signal] = SCALES[signal][1]
                        result.details[signal] = {"measurement": "untimed total", "value": value,
                                                  "baseline": None, "growth": None}
                if result.points:
                    candidates.append(("untimed errors", result))
    flags = artifacts.get("apache_conf", {}).get("risk_flags", [])
    extra = 10 if {"high_request_timeout", "high_keepalive_timeout"}.intersection(flags) else 0
    best, chosen = max(candidates, key=lambda item: (item[1].total(extra), sum(item[1].points.values())),
                       default=(None, _Candidate(baseline)))
    selected = chosen.points.copy()
    signals = list(dict.fromkeys(name for _, c in candidates for name in c.points))
    within = sorted({name for _, c in candidates for name in c.within} - set(signals))
    if candidates and extra:
        selected[CONFIG] = extra
        signals.append(CONFIG)
    score = chosen.total(extra if candidates else 0) if sources else None
    label = verdict(score)
    if (access or error) and not windows and not snapshots:
        warnings.append("Too few valid log times for a time-based assessment.")
        if best is None and (access or _total(error, "header") or _total(error, "body")):
            score = None
            label = "insufficient timing evidence"
        else:
            label = "untimed error counts only"
    if snapshots:
        warnings.append("Socket snapshots are scored separately. Collection time is unknown.")
    peak_rps = _peak(windows, "peak_rps")
    timeline = {
        "bucket_seconds": 60,
        "clocks": clocks,
        "incomplete_sources": incomplete,
        "warnings": warnings,
        "windows": windows,
        "peak_rps": peak_rps,
        "peak_requests_per_minute": _peak(windows, "requests"),
        "burst_minutes": sum("http_request_burst" in w["patterns"] for w in windows)
        if peak_rps is not None
        else None,
        "sustained_minutes": sum("sustained_http_activity" in w["patterns"] for w in windows)
        if peak_rps is not None
        else None,
        "http_408": _total(access, "status_408"),
        "header_timeouts": _total(error, "header"),
        "body_timeouts": _total(error, "body"),
        "ah01382": (_total(error, "header") + _total(error, "body")) if error else None,
        "peak_timeouts_per_minute": peak_timeouts,
        "critical_entries": _total(error, "critical"),
        "capacity_events": _total(error, "capacity"),
        "slow_http_minutes": (
            sum(w["possible_slow_http"] is True for w in windows)
            if error and timing_eligible(error)
            else None
        ),
        "top_timeout_sources": {k: _rank(v, top_n) for k, v in ranks.items()},
    }
    corr = {
        "policy": POLICY,
        "dos_score": score,
        "verdict": label,
        "signals": signals,
        "telemetry_peaks": peaks,
        "score_basis": best,
        "score_points": selected,
        "score_details": chosen.details,
        "score_limited": score is not None and score < min(100, sum(selected.values())),
        "compared_with_baseline": baseline is not None,
        "within_baseline": within,
        "usual_mix": chosen.usual_mix,
        "explanations": {name: EXPLANATIONS[name] for name in signals},
    }
    return corr, timeline


def legacy_score(artifacts: dict[str, Any]) -> dict[str, Any]:
    """Frozen 1.1.2 semantics, for validating older summaries only."""
    access = artifacts.get("access_log", {})
    error = artifacts.get("error_log", {})
    conf = artifacts.get("apache_conf", {})
    pcap_sum = artifacts.get("pcap_summary", {})

    score = 0
    signals: list[str] = []

    parsed_req = int(access.get("parsed_requests", 0) or 0)
    http_5xx = int(access.get("error_5xx_count", 0) or 0)
    error_log_errors = int(error.get("level_counts", {}).get("error", 0) or 0)
    top_ip_share = float(access.get("top_ip_share", 0.0) or 0.0)
    conf_flags = conf.get("risk_flags", [])

    if parsed_req >= 1000:
        score += 25
        signals.append("high_http_request_volume")
    if top_ip_share >= 0.6 and parsed_req >= 100:
        score += 20
        signals.append("concentrated_source_ip")
    if http_5xx >= 20:
        score += 15
        signals.append("elevated_http_5xx")
    if error_log_errors >= 20:
        score += 10
        signals.append("elevated_error_log_entries")
    if "high_request_timeout" in conf_flags or "high_keepalive_timeout" in conf_flags:
        score += 10
        signals.append("slow_read_vulnerable_timeout_config")

    # Only observed values participate in a peak. Zero is a real measurement.
    buckets = pcap_sum.get("buckets") or []
    sockets = [(b.get("sockets") or {}) for b in buckets]
    captures = [(b.get("pcap") or {}) for b in buckets]
    if not buckets:
        sockets = [(pcap_sum.get("socket_statistics") or {}).get("tcp") or {}]
        captures = [pcap_sum.get("pcap") or {}]

    def peak(rows: list[dict[str, Any]], field: str) -> int | float | None:
        return max((row[field] for row in rows if row.get(field) is not None), default=None)

    max_estab = peak(sockets, "estab")
    max_time_wait = peak(sockets, "time_wait")
    max_syn_recv = peak(sockets, "syn_recv")
    max_syn_rate = peak(captures, "syn_rate_per_sec")
    # The whole-file packet count has no fixed duration. Only buckets span 60 s.
    packet_count = peak(captures, "packets") if buckets else None
    max_pkt_rate = packet_count / 60.0 if packet_count is not None else None

    if max_estab is not None and max_estab >= 300:
        score += 20
        signals.append("high_established_tcp_sockets")
    if max_time_wait is not None and max_time_wait >= 150:
        score += 10
        signals.append("elevated_time_wait_sockets")
    if max_syn_recv is not None and max_syn_recv >= 50:
        score += 20
        signals.append("elevated_syn_recv_sockets")
    if max_syn_rate is not None and max_syn_rate >= 50.0:
        score += 20
        signals.append("elevated_syn_rate")
    if max_pkt_rate is not None and max_pkt_rate >= 250.0:
        score += 10
        signals.append("high_packet_rate")

    score = min(score, 100)
    if score >= 70:
        verdict = "strong dos signal"
    elif score >= 40:
        verdict = "moderate dos signal"
    else:
        verdict = "low / baseline signal"

    return {
        "dos_score": score,
        "verdict": verdict,
        "signals": signals,
        "telemetry_peaks": {
            "max_established_tcp": max_estab,
            "max_time_wait_tcp": max_time_wait,
            "max_syn_recv_tcp": max_syn_recv,
            "peak_syn_rate_per_sec": round(max_syn_rate, 4) if max_syn_rate is not None else None,
            "peak_pkt_rate_per_sec": round(max_pkt_rate, 4) if max_pkt_rate is not None else None,
        },
    }
