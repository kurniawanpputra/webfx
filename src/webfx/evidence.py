"""Read socket and configuration evidence, and judge which sources are usable."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from . import correlation as rules
from .files import read_text
from .timeline import MIN_LOG_COVERAGE_PCT, timing_eligible


def _counter(text):
    if len(text) > 20 or int(text) >= 2**64:
        raise ValueError("Socket counter out of range.")
    return int(text)


def parse_ss_summary(path: Path) -> dict[str, Any]:
    text = read_text(path)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    tcp_lines = [line for line in lines if line.startswith("TCP:")]
    if not lines or len(tcp_lines) != 1 or sum(line.startswith("Total:") for line in lines) != 1:
        raise ValueError("Expected one ss -s snapshot with Total: and TCP: rows.")
    total_line, tcp_line = lines[0], tcp_lines[0]
    total = re.fullmatch(r"Total:\s*([0-9]+)(?:\s+\(kernel\s+[0-9]+\))?", total_line)
    tcp = re.fullmatch(r"TCP:\s*([0-9]+)\s+\(([^()]*)\)", tcp_line)
    if not total or not tcp:
        raise ValueError("Malformed ss -s Total: or TCP: row.")
    total_sockets, total_tcp = _counter(total[1]), _counter(tcp[1])
    tcp_metrics = {"total_tcp": total_tcp, "estab": None, "closed": None,
                   "orphaned": None, "time_wait": None, "syn_recv": None}
    names = {"estab": "estab", "closed": "closed", "orphaned": "orphaned",
             "timewait": "time_wait", "synrecv": "syn_recv"}
    seen = set()
    for field in tcp[2].split(","):
        # Some iproute2 versions include extra numeric fields and a second TW count.
        item = re.fullmatch(r"([a-zA-Z][a-zA-Z_-]*)\s+([0-9]+)(?:/([0-9]+))?", field.strip())
        if not item:
            raise ValueError("Malformed TCP counter in ss -s snapshot.")
        token = item[1].lower().replace("_", "").replace("-", "")
        if token in seen or (item[3] is not None and token != "timewait"):
            raise ValueError("Duplicate or malformed TCP counter.")
        seen.add(token)
        if token in names:
            tcp_metrics[names[token]] = _counter(item[2])
    if any((tcp_metrics[field] or 0) > total_tcp
           for field in ("estab", "time_wait", "syn_recv")):
        raise ValueError("A TCP observation exceeds the reported TCP total.")
    if not seen.intersection({"estab", "timewait", "synrecv"}):
        raise ValueError("No usable TCP observations in ss -s snapshot.")

    return {
        "file": str(path),
        "total_summary": total_line,
        "total_sockets": total_sockets,
        "tcp_summary": tcp_line,
        "line_count": len(lines),
        "tcp": tcp_metrics,
    }


def parse_conf(path: Path) -> dict[str, Any]:
    lines = read_text(path).splitlines()
    directives: dict[str, str | None] = {
        "KeepAlive": None,
        "MaxKeepAliveRequests": None,
        "KeepAliveTimeout": None,
        "Timeout": None,
    }
    names = {key.casefold(): key for key in directives}
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0].casefold() in names:
            directives[names[parts[0].casefold()]] = parts[1]

    return {"file": str(path), "total_lines": len(lines), "directives": directives,
            "risk_flags": config_flags(directives)}


def parse_duration(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+(?:[.][0-9]+)?(?:ms|s)?", value, re.I):
        return None
    number = float(value.rstrip("mMsS"))
    if math.isfinite(number):
        return number / 1000 if value.lower().endswith("ms") else number
    return None


def config_flags(directives):
    risk_flags = []
    if (directives.get("KeepAlive") or "").lower() == "on":
        risk_flags.append("keepalive_enabled")
    if (parse_duration(directives.get("Timeout")) or 0) > 60:
        risk_flags.append("high_request_timeout")
    if (parse_duration(directives.get("KeepAliveTimeout")) or 0) >= 10:
        risk_flags.append("high_keepalive_timeout")
    return risk_flags


def collect_top_offenders(artifacts: dict[str, Any], top_n: int) -> dict[str, list[dict[str, Any]]]:
    limit = max(1, top_n)
    access = artifacts.get("access_log") or {}
    error = artifacts.get("error_log") or {}

    top_ips = [
        {"ip": ip, "count": count}
        for ip, count in (access.get("top_ips") or [])[:limit]
    ]
    top_paths = [
        {"path": uri, "count": count}
        for uri, count in (access.get("top_paths") or [])[:limit]
    ]

    error_levels: Counter[str] = Counter()
    for lvl, count in (error.get("level_counts") or {}).items():
        if isinstance(count, int):
            error_levels[str(lvl)] += count
    top_error_levels = [
        {"level": lvl, "count": count}
        for lvl, count in error_levels.most_common(limit)
    ]

    return {
        "top_source_ips": top_ips,
        "top_paths": top_paths,
        "top_error_levels": top_error_levels,
    }


def _timezone_conflicts(artifacts: dict[str, Any]) -> list[str]:
    """Compare the offset assumed for one log with offsets recorded in the other."""
    found = []
    for name, other in (("error_log", "access_log"), ("access_log", "error_log")):
        assumed = artifacts.get(name, {}).get("assumed_offset")
        recorded = artifacts.get(other, {}).get("recorded_offsets") or {}
        if assumed and recorded and assumed not in recorded:
            found.append(
                f"Timezones disagree: {name} was read as {assumed} from --log-timezone, but {other} records "
                f"{', '.join(recorded)}. The two logs may be misaligned. Check the server offset."
            )
    return found


def assess_evidence(artifacts: dict[str, Any]) -> dict[str, Any]:
    """Check supplied sources. Coverage counts nonblank log records only."""
    warnings: list[str] = []
    sources: list[str] = []
    unassessed: set[str] = set()
    logs: dict[str, dict[str, Any]] = {}
    for name, field in (("access_log", "parsed_requests"), ("error_log", "parsed_lines")):
        if name not in artifacts:
            continue
        log = artifacts[name]
        parsed = log[field]
        missed = log["unparsed_count"]
        total = parsed + missed
        logs[name] = {
            "total_lines": log["total_lines"], "parsed_lines": parsed,
            "unparsed_lines": missed,
            "coverage_pct": round(100 * parsed / total, 2) if total else None,
        }
        # Compare raw counts so rounding cannot move a log across the threshold.
        eligible = parsed > 0 and 100 * parsed >= MIN_LOG_COVERAGE_PCT * total
        if "minutes" in log:
            timed = parsed - log["missing_timestamps"]
            logs[name]["timed_lines"] = timed
            logs[name]["timestamp_coverage_pct"] = round(100 * timed / total, 2) if total else None
            logs[name]["eligible_for_timing"] = eligible and timing_eligible(log)
            if eligible and log["missing_timestamps"] and (name == "access_log" or timed or any(
                    m["header"] or m["body"] for m in log["minutes"])):
                warnings.append(f"{name}: only {timed} of {total} nonblank records have usable times.")
            untimed_events = any(m["header"] or m["body"] for m in log["minutes"]) if name == "error_log" else True
            if total and untimed_events and not logs[name]["eligible_for_timing"]:
                unassessed.add(name)
        logs[name]["eligible_for_scoring"] = eligible
        if total and not eligible:
            unassessed.add(name)
        if log.get("damaged_files"):
            unassessed.add(name)
            warnings.append(f"{name}: damaged gzip data in {', '.join(log['damaged_files'])}. Only the lines before "
                            "the damage were read, so later activity is missing.")
        if eligible:
            sources.append(name)
        if not total:
            warnings.append(f"{name}: no nonblank records.")
        elif not eligible:
            warnings.append(
                f"{name}: parsed {parsed} of {total} nonblank records, below "
                f"{MIN_LOG_COVERAGE_PCT}% coverage. Excluded from scoring and rankings."
            )
        elif missed:
            warnings.append(f"{name}: parsed {parsed} of {total} nonblank records.")

    warnings.extend(_timezone_conflicts(artifacts))

    if "apache_conf" in artifacts and not any(artifacts["apache_conf"]["directives"].values()):
        warnings.append("No supported Apache directives found.")

    if "pcap_summary" in artifacts:
        stats = artifacts["pcap_summary"]
        if not isinstance(stats, dict):
            raise ValueError("Expected a JSON object for network statistics.")
        if stats.get("schema_version", "1.0") != "1.0":
            raise ValueError("Unsupported stats.json schema. Import the original data again.")
        buckets = stats.get("buckets", [])
        if not isinstance(buckets, list):
            raise ValueError("Expected a list of telemetry buckets.")
        if not isinstance(stats.get("inputs") or [], list):
            raise ValueError("Expected a list of input records.")
        # A missing or null source was not supplied. Reject other non-object values.
        ss = stats.get("socket_statistics")
        cap = stats.get("pcap")
        if ss is None:
            ss = {}
        if cap is None:
            cap = {}
        if not isinstance(ss, dict) or not isinstance(cap, dict):
            raise ValueError("Invalid socket or PCAP metadata.")
        if ss.get("tcp") is not None and not isinstance(ss["tcp"], dict):
            raise ValueError("Invalid socket summary.")
        if not buckets:
            buckets = [{"sockets": ss.get("tcp"), "pcap": cap}]
        socket_ok = capture_ok = False
        for bucket in buckets:
            if not isinstance(bucket, dict):
                raise ValueError("Invalid telemetry bucket.")
            for field in ("start_utc", "end_utc"):
                if bucket.get(field) is not None and not isinstance(bucket[field], str):
                    raise ValueError(f"Invalid {field} in telemetry bucket.")
            for key, fields in (("sockets", ("estab", "time_wait", "syn_recv")),
                                ("pcap", ("packets", "syn_rate_per_sec", "syn_unclassified_packets"))):
                row = bucket.get(key)
                if row is None:
                    continue
                if not isinstance(row, dict):
                    raise ValueError(f"Invalid {key} record.")
                for field in fields:
                    value = row.get(field)
                    if value is None:
                        continue
                    types = (int, float) if field == "syn_rate_per_sec" else (int,)
                    if type(value) not in types or not 0 <= value < 2**64:
                        raise ValueError(f"Invalid telemetry value for {field}.")
                if key == "sockets":
                    socket_ok |= any(row.get(f) is not None for f in fields)
                elif cap.get("format", "pcap-classic") in ("pcap-classic", "pcapng"):
                    capture_ok |= (row.get("packets") or 0) > 0 and (
                        "buckets" in stats and bool(stats["buckets"])
                        or row.get("syn_rate_per_sec") is not None
                    )
        if socket_ok:
            sources.append("sockets")
        elif stats.get("socket_statistics") is not None:
            warnings.append("No usable TCP socket measurements.")
        if capture_ok:
            sources.append("pcap")
            packet_rows = [b.get("pcap") or {} for b in buckets
                           if isinstance(b, dict) and (b.get("pcap") or {}).get("packets")]
            undecided = sum(rules.syn_undecided(row) for row in packet_rows)
            if undecided:
                warnings.append(
                    f"PCAP: SYN-rate analysis is incomplete. In {undecided} of {len(packet_rows)} minutes, "
                    "unreadable packets could hide a SYN rate above the threshold."
                )
            if cap.get("truncated_tail_bytes"):
                warnings.append(f"PCAP: the capture ends mid-packet. The last {cap['truncated_tail_bytes']} bytes "
                                "were not used, so the final minute may be understated.")
            if cap.get("damaged_at_byte") is not None:
                unassessed.add("pcap")
                warnings.append(f"PCAP: damaged data after byte {cap['damaged_at_byte']}. Only the packets before it "
                                "were read, so later activity is missing.")
            if cap.get("untimed_packets"):
                warnings.append(f"PCAP: {cap['untimed_packets']} packets have no timestamp and were left out.")
        elif stats.get("pcap") is not None:
            warnings.append("No usable PCAP packet telemetry.")
        if not socket_ok and not capture_ok:
            warnings.append("Network summary has no usable observations.")

    if not sources:
        status = "insufficient_evidence"
        warnings.append("No usable activity evidence. Configuration alone cannot establish activity.")
    else:
        status = "partial" if warnings else "ok"
    return {"evidence_status": status, "usable_sources": sources, "unassessed_sources": sorted(unassessed),
            "minimum_log_coverage_pct": MIN_LOG_COVERAGE_PCT,
            "logs": logs, "warnings": warnings}


def usable_logs(artifacts, quality):
    return {k: v for k, v in artifacts.items()
            if k not in quality["logs"] or quality["logs"][k]["eligible_for_scoring"]}
