"""Deterministic, evidence-aware scoring for WebFX. Pure functions, no file I/O."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any

from .timeline import MIN_LOG_COVERAGE_PCT, minute_key, timing_eligible

POLICY = "minute-v1"
TIMEOUT_THRESHOLD = 20
VOLUME = "high_http_request_volume"
CONCENTRATION = "concentrated_source_ip"
FIVE_XX = "elevated_http_5xx"
ERRORS = "elevated_error_log_entries"
CONFIG = "slow_read_vulnerable_timeout_config"
HTTP_TIMEOUT = "elevated_http_408"
REQ_TIMEOUT = "request_timeout_burst"
HEADER = "elevated_request_header_timeouts"
BODY = "elevated_request_body_timeouts"
IP_408 = "concentrated_http_408_source"
IP_ERROR = "concentrated_reqtimeout_source"
ACCESS_RULES = {VOLUME, CONCENTRATION, FIVE_XX, HTTP_TIMEOUT, IP_408}
ERROR_RULES = {ERRORS, REQ_TIMEOUT, HEADER, BODY, IP_ERROR}
PCAP_RULES = {"elevated_syn_rate", "high_packet_rate"}
SOCKET_RULES = {
    "estab": ("high_established_tcp_sockets", 300, 20),
    "time_wait": ("elevated_time_wait_sockets", 150, 10),
    "syn_recv": ("elevated_syn_recv_sockets", 50, 20),
}
EXPLANATIONS = {
    VOLUME: "At least 1,000 requests/min, 100 requests in a second, or sustained traffic.",
    CONCENTRATION: "One peer supplied at least 60% of 100 or more requests in a minute.",
    FIVE_XX: "At least 20 server error responses in a minute.",
    ERRORS: "At least 20 error-level entries excluding recognised request timeouts.",
    CONFIG: "Timeout >= 60 s or KeepAliveTimeout >= 10 s. This is context only.",
    HTTP_TIMEOUT: "At least 20 HTTP 408 responses in a minute.",
    REQ_TIMEOUT: "At least 20 AH01382 header/body timeouts in a minute. Investigate possible slow HTTP activity.",
    HEADER: "At least 20 header timeouts in a minute (detail only).",
    BODY: "At least 20 body timeouts in a minute (detail only).",
    IP_408: "One peer accounts for at least 60% of a 408 burst (detail only).",
    IP_ERROR: "One peer accounts for at least 60% of an AH01382 burst (detail only).",
    "elevated_syn_rate": "At least 50 initial TCP SYN packets per second.",
    "high_packet_rate": "At least 250 packets per second in a 60-second bucket.",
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


def _scores(access, error, packet, packet_bucket):
    # A signal with zero extra points supplies detail for a rule already counted.
    points = {}
    patterns = []
    if access:
        n = access["count"]
        if access["peak_rps"] >= 100:
            patterns.append("http_request_burst")
        if n >= 600 and access["active_seconds"] >= 30:
            patterns.append("sustained_http_activity")
        if n >= 1000 or patterns:
            points[VOLUME] = 25
        if n >= 100 and 5 * access["top_count"] >= 3 * n:
            points[CONCENTRATION] = 20
        if access["status_5xx"] >= 20:
            points[FIVE_XX] = 15
        if access["status_408"] >= TIMEOUT_THRESHOLD:
            points[HTTP_TIMEOUT] = 40
            if 5 * max(access["peers"].values(), default=0) >= 3 * access["status_408"]:
                points[IP_408] = 0
    if error:
        if error["errors"] >= 20:
            points[ERRORS] = 10
        events = error["header"] + error["body"]
        if events >= TIMEOUT_THRESHOLD:
            points[REQ_TIMEOUT] = 0 if HTTP_TIMEOUT in points else 40
            if error["header"] >= TIMEOUT_THRESHOLD:
                points[HEADER] = 0
            if error["body"] >= TIMEOUT_THRESHOLD:
                points[BODY] = 0
            if 5 * max(error["peers"].values(), default=0) >= 3 * events:
                points[IP_ERROR] = 0
    if packet:
        if (packet.get("syn_rate_per_sec") or 0) >= 50:
            points["elevated_syn_rate"] = 20
        if packet_bucket and packet["packets"] >= 15000:
            points["high_packet_rate"] = 10
    return points, patterns


def _rank(counts, limit):
    return [
        {"ip": ip, "count": n}
        for ip, n in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))[:limit]
    ]


def _total(log, key):
    return sum(m[key] for m in log["minutes"]) if log else None


def correlate(artifacts, sources, top_n):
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
            warnings.append(f"{source}: local times are isolated. Supply --log-timezone for UTC alignment.")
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
    windows = []
    candidates = []
    peak_timeouts = None
    for (clock, key), group in sorted(groups.items()):
        a, e, packet = group.get("access_log"), group.get("error_log"), group.get("pcap")
        points, patterns = _scores(a, e, packet, bool(stats.get("buckets")))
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
            "packets": packet.get("packets") if packet else None,
            "syn_rate_per_sec": packet.get("syn_rate_per_sec") if packet else None,
            "possible_slow_http": REQ_TIMEOUT in points if e else None,
            "matched_peers": matches,
            "patterns": patterns,
            "points": points,
            "activity_score": min(100, sum(points.values())),
        }
        windows.append(entry)
        candidates.append((f"{clock} {key}", points))
    for i, sockets in enumerate(snapshots):
        points = {
            signal: weight
            for field, (signal, minimum, weight) in SOCKET_RULES.items()
            if (sockets.get(field) or 0) >= minimum
        }
        candidates.append((f"socket snapshot {i + 1}", points))
    # With no usable time, keep simple untimed counts distinct from timed rates.
    if error and not timing_eligible(error):
        for row in error["minutes"]:
            if row["start"] is None and row["errors"] >= 20:
                candidates.append(("untimed errors", {ERRORS: 10}))
    best, selected = max(candidates, key=lambda item: sum(item[1].values()), default=(None, {}))
    selected = selected.copy()
    signals = list(dict.fromkeys(name for _, weights in candidates for name in weights))
    flags = artifacts.get("apache_conf", {}).get("risk_flags", [])
    if candidates and {"high_request_timeout", "high_keepalive_timeout"}.intersection(flags):
        selected[CONFIG] = 10
        signals.append(CONFIG)
    score = min(100, sum(selected.values())) if sources else None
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
