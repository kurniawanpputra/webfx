"""CLI entrypoint and DoS/incident correlator for webfx."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import math
import os
import re
import sys
import zlib
from collections import Counter
from dataclasses import dataclass
from dataclasses import field as dc_field
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

from . import __author__, __version__
from . import correlation as rules
from .capture import inspect_pcap as _inspect_pcap
from .timeline import (
    MIN_LOG_COVERAGE_PCT,
    parse_log,
    parse_offset,
    timing_eligible,
    validate_minutes,
)


def _read_text_safe(path: Path) -> str:
    if path.suffix.lower() == ".gz":
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
            return f.read()
    return path.read_text(encoding="utf-8", errors="replace")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# Share of unparsed log lines that diff accepts by default, in percent.
MAX_UNPARSED_PCT = 2.0
# Releases that share this version's scoring policy and summary layout.
COMPATIBLE_VERSIONS = ("1.4.0", "1.4.1", __version__)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _InputRecord:
    """Hash evidence before parsing, then check that nobody wrote to it meanwhile."""

    def __init__(self, role: str, path: Path) -> None:
        self.path = path
        self.before = self._state()
        self.data: dict[str, Any] = {
            "role": role, "file": str(path), "size_bytes": self.before[0],
            "sha256": _sha256_file(path), "changed_during_analysis": False,
        }

    def _state(self) -> tuple[int, int, int]:
        info = self.path.stat()
        return info.st_size, info.st_mtime_ns, info.st_ino

    def finish(self) -> dict[str, Any]:
        self.data["changed_during_analysis"] = self._state() != self.before
        return self.data


def _counter(text):
    if len(text) > 20 or int(text) >= 2**64:
        raise ValueError("Socket counter out of range.")
    return int(text)


def _parse_ss_summary(path: Path) -> dict[str, Any]:
    text = _read_text_safe(path)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    tcp_lines = [line for line in lines if line.startswith("TCP:")]
    if not lines or len(tcp_lines) != 1 or sum(line.startswith("Total:") for line in lines) != 1:
        raise ValueError("Expected one ss -s snapshot with Total: and TCP: rows.")
    total_line, tcp_line = lines[0], tcp_lines[0]
    total = re.fullmatch(r"Total:\s*([0-9]+)(?:\s+\(kernel\s+[0-9]+\))?", total_line)
    tcp = re.fullmatch(r"TCP:\s*([0-9]+)\s+\(([^()]*)\)", tcp_line)
    if not total or not tcp:
        raise ValueError("Malformed ss -s Total: or TCP: row.")
    total_sockets = _counter(total[1])
    tcp_metrics = {"total_tcp": _counter(tcp[1]), "estab": None, "closed": None,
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
    if any((tcp_metrics[field] or 0) > tcp_metrics["total_tcp"]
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


def _check_outputs(inputs: list[Path], outputs: list[Path], force: bool) -> None:
    """Validate all destinations before writing any part of a run."""
    seen: list[Path] = []
    for dest in outputs:
        if dest.is_symlink():
            raise ValueError(f"Refusing symbolic link as output: {dest}")
        if dest.exists():
            if not dest.is_file():
                raise ValueError(f"Output must be a regular file: {dest}")
            for source in inputs:
                # Compare filesystem identities, including hard links and aliases.
                if dest.samefile(source):
                    raise ValueError(f"Output {dest} refers to input evidence {source}")
            if any(dest.samefile(other) for other in seen):
                raise ValueError(f"Output files refer to the same file: {dest}")
            seen.append(dest)
            if not force:
                raise ValueError(f"Output already exists: {dest} (use --force to overwrite)")


def _write_output(dest: Path, text: str, force: bool) -> None:
    """Never truncate an existing inode. Replace only the destination entry."""
    if not force:
        with dest.open("x", encoding="utf-8") as stream:
            stream.write(text)
        return

    # Stay on the same filesystem so replacement is atomic for this file.
    temp = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=dest.parent, delete=False
        ) as stream:
            temp = Path(stream.name)
            stream.write(text)
        temp.replace(dest)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def cmd_import_stats(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "timezone": "UTC",
        "tool": "webfx",
        "version": __version__,
        "maintainer": __author__,
        "imported_at_utc": _utc_now(),
        "inputs": [],
        "source_sha256": None,
        "buckets": [],
    }

    hashes: list[str] = []
    records: list[_InputRecord] = []
    ss_data: dict[str, Any] | None = None
    pcap_data: dict[str, Any] | None = None

    if args.ss:
        ss_path = Path(args.ss)
        if not ss_path.is_file():
            print(f"Error: ss file not found: {ss_path}", file=sys.stderr)
            return 1
        records.append(_InputRecord("ss", ss_path))
        hashes.append(f"ss:{records[-1].data['sha256']}")
        ss_data = _parse_ss_summary(ss_path)
        payload["socket_statistics"] = ss_data

    if args.pcap:
        pcap_path = Path(args.pcap)
        if not pcap_path.is_file():
            print(f"Error: pcap file not found: {pcap_path}", file=sys.stderr)
            return 1
        records.append(_InputRecord("pcap", pcap_path))
        hashes.append(f"pcap:{records[-1].data['sha256']}")
        pcap_data = _inspect_pcap(pcap_path)
        payload["pcap"] = pcap_data

    has_ss = ss_data is not None
    has_pcap = pcap_data is not None

    if not has_ss and not has_pcap:
        print(
            "Error: provide at least one of --ss or --pcap.",
            file=sys.stderr,
        )
        return 1

    if has_ss and has_pcap:
        payload["source_type"] = "mixed"
        payload["collector_tool"] = "tcpdump+ss"
    elif has_pcap:
        payload["source_type"] = "pcap"
        payload["collector_tool"] = "tcpdump"
    else:
        payload["source_type"] = "ss"
        payload["collector_tool"] = "ss"

    payload["inputs"] = [record.finish() for record in records]
    for record in payload["inputs"]:
        if record["changed_during_analysis"]:
            print(f"Warning: {record['file']} changed while it was read. Import a static copy.", file=sys.stderr)
    payload["source_sha256"] = hashlib.sha256("|".join(hashes).encode("utf-8")).hexdigest()

    buckets = list(pcap_data.get("buckets", [])) if pcap_data else []
    sockets_block = (
        {
            "estab": ss_data["tcp"]["estab"],
            "syn_recv": ss_data["tcp"]["syn_recv"],
            "time_wait": ss_data["tcp"]["time_wait"],
            "total_tcp": ss_data["tcp"]["total_tcp"],
            "closed": ss_data["tcp"]["closed"],
            "orphaned": ss_data["tcp"]["orphaned"],
        }
        if ss_data
        else None
    )
    # Preserve the schema 1.0 bucket layout. This is never a timestamp for ss.
    if sockets_block is not None:
        payload["socket_time_utc"] = None
    if buckets and sockets_block is not None:
        buckets[-1]["sockets"] = sockets_block
    elif sockets_block is not None:
        buckets.append(
            {
                "start_utc": None,
                "end_utc": None,
                "pcap": None,
                "sockets": sockets_block,
                "conntrack": None,
            }
        )
    payload["buckets"] = buckets

    out_path = Path(args.out)
    inputs = [Path(name) for name in (args.ss, args.pcap) if name]
    _check_outputs(inputs, [out_path], args.force)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _write_output(out_path, json.dumps(payload, indent=2) + "\n", args.force)
    print(f"Wrote stats summary -> {out_path}")
    return 0


def _parse_conf(path: Path) -> dict[str, Any]:
    lines = _read_text_safe(path).splitlines()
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
            "risk_flags": _config_flags(directives)}


def _seconds(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]+(?:[.][0-9]+)?(?:ms|s)?", value, re.I):
        return None
    number = float(value.rstrip("mMsS"))
    if math.isfinite(number):
        return number / 1000 if value.lower().endswith("ms") else number
    return None


def _config_flags(directives):
    risk_flags = []
    if (directives.get("KeepAlive") or "").lower() == "on":
        risk_flags.append("keepalive_enabled")
    if (_seconds(directives.get("Timeout")) or 0) >= 60:
        risk_flags.append("high_request_timeout")
    if (_seconds(directives.get("KeepAliveTimeout")) or 0) >= 10:
        risk_flags.append("high_keepalive_timeout")
    return risk_flags


def _collect_top_offenders(artifacts: dict[str, Any], top_n: int) -> dict[str, list[dict[str, Any]]]:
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


def _render_top_offenders_markdown(offenders: dict[str, list[dict[str, Any]]], top_n: int) -> list[str]:
    limit = max(1, top_n)
    lines = [f"## Top {limit} Offenders"]

    def _table(title: str, col: str, key: str, rows: list[dict[str, Any]]) -> None:
        lines.append(f"### {title}")
        if not rows:
            lines.append("- _none_")
            return
        lines.append(f"| {col} | Count |")
        lines.append("| --- | ---: |")
        for row in rows:
            lines.append(f"| `{_cell(row[key])}` | {row['count']} |")

    _table("Source IPs", "IP", "ip", offenders.get("top_source_ips", []))
    _table("Paths", "Path", "path", offenders.get("top_paths", []))
    _table("Error Levels", "Level", "level", offenders.get("top_error_levels", []))
    return lines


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


def _assess_evidence(artifacts: dict[str, Any]) -> dict[str, Any]:
    """Check supplied sources. Coverage counts nonblank log records only."""
    warnings: list[str] = []
    sources: list[str] = []
    logs = {}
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
        logs[name]["eligible_for_scoring"] = eligible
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
    return {"evidence_status": status, "usable_sources": sources,
            "minimum_log_coverage_pct": MIN_LOG_COVERAGE_PCT,
            "logs": logs, "warnings": warnings}


def _eligible(artifacts, quality):
    return {k: v for k, v in artifacts.items()
            if k not in quality["logs"] or quality["logs"][k]["eligible_for_scoring"]}


def _legacy_score(eligible, quality):
    if quality["evidence_status"] == "insufficient_evidence":
        corr = rules.legacy_score({})
        corr.update(dos_score=None, verdict="insufficient evidence")
        return corr
    return rules.legacy_score(eligible)


def _display(value: Any) -> str:
    return "N/A" if value is None else str(value)


def _cell(value):
    """Keep evidence text from breaking the table or hiding control characters."""
    text = str(value).replace("`", "%60").replace("|", "%7C")
    return "".join(c if c.isprintable() else "\N{REPLACEMENT CHARACTER}" for c in text)


def _reading_notes(corr, timeline=None):
    """Plain-language cautions about what the score cannot settle."""
    notes = []
    points = corr["score_points"]
    if rules.VOLUME in points and (points.get(rules.FIVE_XX) or points.get(rules.CAPACITY)):
        notes.append("Heavy traffic coincided with server failures. This could be an attack, or legitimate "
                     "visitors overloading the server. The logs alone cannot settle which.")
    if (corr["dos_score"] or 0) >= 70:
        notes.append("Strong means that the evidence is serious. It does not show that the activity was malicious.")
    if timeline and not {rules.HTTP_TIMEOUT, rules.REQ_TIMEOUT}.intersection(corr["signals"]):
        cutoff = rules.TIMEOUT_THRESHOLD
        for field, label in (("http_408", "HTTP 408 responses"), ("ah01382", "AH01382 timeouts")):
            peak = max((w[field] or 0 for w in timeline["windows"]), default=0)
            if cutoff / 2 <= peak < cutoff:
                notes.append(f"One minute had {peak} {label}, just under the cutoff of {cutoff}, so they earned no "
                             "points. A small slow HTTP attack can look like this.")
    return notes


def _provenance_markdown(summary):
    lines = ["", "## Evidence record", "", f"Analyzed at {summary['analyzed_at_utc']} (UTC, this computer's clock).", "",
             "| Input | File | Bytes | SHA-256 |", "| --- | --- | ---: | --- |"]
    stats = summary["artifacts"].get("pcap_summary", {})
    rows = summary["inputs"] + [
        {**row, "role": f"{row.get('role')} (hashed at import)"}
        for row in (stats.get("inputs") or []) if isinstance(row, dict)
    ]
    for row in rows:
        lines.append(f"| {_cell(row['role'])} | `{_cell(row.get('file'))}` | {_cell(_display(row.get('size_bytes')))} | "
                     f"`{_cell(_display(row.get('sha256')))}` |")
    lines.extend(f"- Warning: {row['role']} changed while it was read. Its hash may not match the analyzed data."
                 for row in rows if row.get("changed_during_analysis"))
    return lines + [""]


def _baseline_markdown(baseline, corr):
    if not baseline:
        return ["- Baseline: none. Points use absolute volume, which cannot separate an attack from a busy site."]
    lines = [f"- Baseline: `{_cell(baseline['run'])}` (score {_display(baseline['dos_score'])})"]
    lines.extend(f"- Baseline warning: {note}" for note in baseline["notes"])
    if corr["within_baseline"]:
        lines.append("- Above a fixed threshold but normal for this baseline, so not scored: "
                     + ", ".join(corr["within_baseline"]))
    return lines


def _measured(detail):
    if not detail:
        return ""
    text = f" Measured {detail['measurement']}: {detail['value']:g}" if isinstance(detail["value"], float) \
        else f" Measured {detail['measurement']}: {detail['value']}"
    if detail["baseline"] is not None:
        text += f", baseline peak {detail['baseline']}"
        if detail["growth"] is not None:
            text += f" ({detail['growth']}x)"
    return text + "."


def _timeline_markdown(timeline, corr, limit):
    lines = ["## Timeline", "", "Windows cover 60 seconds. Missing measurements are N/A.",
             f"- Peak requests per second: {_display(timeline['peak_rps'])}",
             f"- Peak requests per minute: {_display(timeline['peak_requests_per_minute'])}",
             f"- Burst minutes: {_display(timeline['burst_minutes'])}",
             f"- Sustained traffic minutes: {_display(timeline['sustained_minutes'])}",
             f"- Minutes with possible slow HTTP activity: {_display(timeline['slow_http_minutes'])}",
             f"- HTTP 408 responses: {_display(timeline['http_408'])}",
             f"- AH01382 events: {_display(timeline['ah01382'])} "
             f"(header: {_display(timeline['header_timeouts'])}, body: {_display(timeline['body_timeouts'])})",
             f"- Peak timeout observations/min (larger of the two counts): "
             f"{_display(timeline['peak_timeouts_per_minute'])}",
             f"- Apache capacity events (MaxRequestWorkers or full scoreboard): {_display(timeline['capacity_events'])}",
             f"- Entries at crit, alert or emerg level: {_display(timeline['critical_entries'])}"]
    if timeline["slow_http_minutes"]:
        lines.append("- Review AH01382 clusters against normal slow clients, large uploads and network delays. "
                     "Apache can log these events without an HTTP 5xx response.")
    lines.extend(f"- Warning: {w}" for w in timeline["warnings"])
    lines.extend(["", "### Suspicious windows", ""])
    hits = [w for w in timeline["windows"] if w["points"]]
    hits.sort(key=lambda w: -w["activity_score"])
    if hits:
        lines.extend(["| Start | Sources | Peak RPS | 408 | AH01382 | Activity points |",
                      "| --- | --- | ---: | ---: | ---: | ---: |"])
        for w in hits[:limit]:
            lines.append(f"| {w['clock']} {_display(w['start'])} | {', '.join(w['sources'])} | "
                         f"{_display(w['peak_rps'])} | {_display(w['http_408'])} | "
                         f"{_display(w['ah01382'])} | {w['activity_score']} |")
        lines.append("")
        for w in hits[:limit]:
            details = w["patterns"] + list(w["points"])
            if w["top_ip"]:
                details.append(f"top peer `{w['top_ip']}` ({w['top_ip_requests']}/{w['requests']})")
            lines.append(f"- {w['clock']} {_display(w['start'])} — {', '.join(details)}")
            if w["mix_changes"]:
                lines.append("  - Traffic make-up: " + "; ".join(rules.MIX_LABELS[k] for k in w["mix_changes"]) + ".")
                lines.append(f"  - Top path `{_cell(w['top_path'])}` ({w['top_path_requests']}/{w['requests']}), "
                             f"top agent `{_cell(w['top_agent'])}` ({w['top_agent_requests']}/{w['requests']})")
            elif w["usual_mix"]:
                lines.append("  - Paths, user agents and referers match the baseline, which fits a legitimate surge. "
                             "An attacker who copies normal traffic looks the same.")
    else:
        lines.append("No flagged windows in the available observations.")
    lines.extend(["", "### Timeout peers", "",
                  "These are observed addresses. Proxies and NAT can hide the original client. "
                  "Counts from the two logs may overlap."])
    for source, values in timeline["top_timeout_sources"].items():
        label = "HTTP 408" if source == "http_408" else "AH01382"
        listing = ", ".join(f"`{v['ip']}` ({v['count']})" for v in values)
        lines.append(f"- {label}: {listing or 'no attributable entries'}")
    matches = [(w, peer) for w in timeline["windows"] for peer in w["matched_peers"]]
    if matches:
        lines.extend(["", "Same-minute peer matches in UTC (individual requests may differ)"])
        for w, peer in sorted(matches, key=lambda pair: -pair[1]["ah01382"])[:limit]:
            lines.append(f"- {w['start']} `{peer['ip']}` — {peer['requests']} requests, "
                         f"{peer['http_408']} HTTP 408, {peer['ah01382']} AH01382")
    lines.extend(["", "## Scoring rationale", "",
                  "Use the strongest single observation plus any configuration points, capped at 100. "
                  "Points grow with the size of the measurement. "
                  "A high score alone cannot establish an attack.",
                  f"- Selected observation: {_display(corr['score_basis'])}"])
    for name, explanation in corr["explanations"].items():
        points = corr["score_points"].get(name)
        label = f"+{points}" if points else "no extra points"
        lines.append(f"- `{name}` ({label}) — {explanation}{_measured(corr['score_details'].get(name))}")
    if corr["score_limited"] and corr["dos_score"] == rules.UNCORROBORATED_MAX:
        lines.append(f"- Limited to {rules.UNCORROBORATED_MAX}: heavy traffic without a baseline or a sign of server "
                     "distress cannot be rated strong. Supply --baseline.")
    lines.append("")
    return lines


def _result_markdown(diff_data):
    """Lead with the incident judged against a baseline, or say why that is missing."""
    scored, report = diff_data["incident_against_baseline"], diff_data["incident_report"]
    lines = []
    if scored:
        lines.append(f"- Incident scored against this baseline: **{scored['verdict']}** (score: {scored['dos_score']}/100)")
        for name, detail in scored["score_details"].items():
            lines.append(f"  - `{name}` (+{scored['score_points'].get(name, 0)}):{_measured(detail)}")
    elif report:
        which = "this baseline" if report["used_run_a"] else f"a different baseline, `{_cell(report['baseline_run'])}`"
        score = "N/A" if report["dos_score"] is None else f"{report['dos_score']}/100"
        lines.append(f"- Incident scored against {which}, from its own report: **{report['verdict']}** (score: {score})")
    else:
        lines.append("- Incident not scored against this baseline, because the runs are not fully comparable. "
                     "Analyze the incident with `--baseline` for that score.")
    return lines + [f"- **Note:** {note}" for note in diff_data["reading_notes"]]


def _format_diff_markdown(diff_data: dict[str, Any]) -> str:
    baseline = diff_data.get("baseline", {})
    incident = diff_data.get("incident", {})
    deltas = diff_data.get("deltas", {})
    new_signals = diff_data.get("new_signals", [])
    resolved_signals = diff_data.get("resolved_signals", [])

    lines = [
        f"# webfx Diff Summary (v{diff_data.get('version', __version__)})",
        *_result_markdown(diff_data),
        "",
        "Each run on its own, without a baseline:",
        "",
        f"- Baseline: `{_cell(diff_data.get('run_a', ''))}` ({baseline.get('verdict', 'unknown')}, score={_display(baseline['dos_score'])}, evidence={baseline['evidence_status']})",
        f"- Incident: `{_cell(diff_data.get('run_b', ''))}` ({incident.get('verdict', 'unknown')}, score={_display(incident['dos_score'])}, evidence={incident['evidence_status']})",
        "",
        "| Metric | Delta |",
        "| --- | ---: |",
    ]
    for key in sorted(deltas):
        lines.append(f"| `{key}` | {_display(deltas[key])} |")

    lines.append("")
    if diff_data["temporal_deltas"]:
        lines.extend(["### Temporal changes", "", "| Metric | Delta |", "| --- | ---: |"])
        for key, value in diff_data["temporal_deltas"].items():
            lines.append(f"| `{key}` | {_display(value)} |")
        lines.append("")
    lines.append(f"- Comparison: {diff_data['comparison_status']}")
    for warning in diff_data["comparison_notes"]:
        lines.append(f"- {warning}")
    if diff_data["incomplete_logs"]:
        lines.append("- Skipped comparisons for partially parsed logs: " +
                     ", ".join(diff_data["incomplete_logs"]))
    if deltas["dos_score"] is None:
        lines.append("- Change in the scores without a baseline is unavailable: review evidence, timing and scoring policy.")
    if diff_data["unassessable_signals"]:
        skipped = ", ".join(f"`{s}`" for s in diff_data["unassessable_signals"])
        lines.append(f"- Cannot assess change: {skipped}")
    if new_signals is None:
        lines.append("- Signal comparison unavailable: no shared usable activity evidence.")
        return "\n".join(lines) + "\n"
    lines.append("- New signals: " + (", ".join(f"`{s}`" for s in new_signals) if new_signals else "_none_"))
    lines.append("- Resolved signals: " + (", ".join(f"`{s}`" for s in resolved_signals) if resolved_signals else "_none_"))
    return "\n".join(lines) + "\n"


def cmd_analyze(args: argparse.Namespace) -> int:
    if not any((args.access, args.error, args.conf, args.pcap_summary)):
        print(
            "Error: provide at least one of --access, --error, --conf, or --pcap-summary.",
            file=sys.stderr,
        )
        return 1

    top_n = args.top_n
    if top_n < 1:
        raise ValueError("--top-n must be a positive integer.")
    offset = parse_offset(args.log_timezone) if args.log_timezone is not None else None
    baseline_path = Path(args.baseline) / "summary.json" if args.baseline else None
    if baseline_path and not baseline_path.is_file():
        raise ValueError(f"--baseline must be a run directory containing summary.json: {args.baseline}")
    out_dir = Path(args.out)
    summary_path = out_dir / "summary.json"
    report_path = out_dir / "report.md"

    inputs = [
        Path(name) for name in (*(args.access or ()), *(args.error or ()), args.conf, args.pcap_summary) if name
    ]
    _check_outputs(inputs + ([baseline_path] if baseline_path else []), [summary_path, report_path], args.force)

    summary: dict[str, Any] = {
        "tool": "webfx",
        "version": __version__,
        "maintainer": __author__,
        "analyzed_at_utc": _utc_now(),
        "inputs": [],
        "artifacts": {},
    }
    records: list[_InputRecord] = []

    summary["top_n"] = top_n
    summary["log_timezone"] = args.log_timezone
    # Read error peers first to retain same-minute access counts for these peers.
    artifacts = summary["artifacts"]
    baseline, known_networks = _baseline_record(baseline_path) if baseline_path else (None, None)
    for name, values in (("error_log", args.error), ("access_log", args.access)):
        if values:
            paths = [Path(value) for value in values]
            digests = set()
            for p in paths:
                if not p.is_file():
                    raise ValueError(f"{name} file not found: {p}")
                records.append(_InputRecord(name, p))
                digests.add(records[-1].data["sha256"])
            if len(digests) < len(paths):
                raise ValueError(f"The same {name} content was supplied twice. Its records would be counted twice.")
            artifacts[name] = parse_log(paths, access=name == "access_log", offset=offset,
                                        error_log=artifacts.get("error_log"), limit=max(10, top_n),
                                        known_networks=known_networks)

    if args.conf:
        p = Path(args.conf)
        if not p.is_file():
            print(f"Error: Apache config not found: {p}", file=sys.stderr)
            return 1
        records.append(_InputRecord("apache_conf", p))
        summary["artifacts"]["apache_conf"] = _parse_conf(p)

    if args.pcap_summary:
        p = Path(args.pcap_summary)
        if not p.is_file():
            print(f"Error: pcap summary not found: {p}", file=sys.stderr)
            return 1
        records.append(_InputRecord("pcap_summary", p))
        summary["artifacts"]["pcap_summary"] = json.loads(
            _read_text_safe(p), object_pairs_hook=_unique_fields, parse_constant=_invalid_number, parse_float=_finite
        )

    summary["inputs"] = [record.finish() for record in records]
    summary["baseline"] = baseline
    quality = _assess_evidence(summary["artifacts"])
    summary["data_quality"] = quality
    status = quality["evidence_status"]
    eligible_artifacts = _eligible(artifacts, quality)
    correlation, timeline = rules.correlate(
        eligible_artifacts, quality["usable_sources"], top_n, baseline["metrics"] if baseline else None)
    summary["timeline"] = timeline
    score = correlation["dos_score"]
    score_text = "N/A" if score is None else f"{score}/100"
    summary["correlation"] = correlation
    summary["reading_notes"] = _reading_notes(correlation, timeline)

    top_offenders = _collect_top_offenders(eligible_artifacts, top_n=top_n)
    summary["top_offenders"] = top_offenders

    unparsed_errors = summary["artifacts"].get("error_log", {}).get("unparsed_sample", [])
    unparsed_access = summary["artifacts"].get("access_log", {}).get("unparsed_sample", [])
    summary["unparsed_error_lines"] = unparsed_errors
    summary["unparsed_access_lines"] = unparsed_access

    access_info = summary["artifacts"].get("access_log", {})
    error_info = summary["artifacts"].get("error_log", {})
    pcap_sum = summary["artifacts"].get("pcap_summary", {})

    report_lines = [
        f"# webfx Triage Summary (v{__version__})",
        f"- Maintainer: {__author__}",
        f"- Evidence status: **{status}**",
        *[f"- Warning: {warning}" for warning in quality["warnings"]],
        *[f"- {name} coverage: {_display(info['coverage_pct'])}" +
          ("%" if info["coverage_pct"] is not None else "")
          for name, info in quality["logs"].items()],
        f"- Verdict: **{correlation['verdict']}** (score: {score_text})",
        *[f"- **Note:** {note}" for note in summary["reading_notes"]],
        f"- Scoring policy: `{correlation['policy']}`",
        *_baseline_markdown(baseline, correlation),
        f"- Offset for unzoned dates: `{args.log_timezone or 'local to each log'}`",
        f"- Signals: {', '.join(correlation['signals']) or 'none'}",
        f"- Access log lines: {_display(access_info.get('total_lines'))} (parsed requests: {_display(access_info.get('parsed_requests'))})",
        f"- Error log lines: {_display(error_info.get('total_lines'))} (unparsed: {_display(error_info.get('unparsed_count'))})",
    ]
    peaks = correlation["telemetry_peaks"]
    if "sockets" in quality["usable_sources"]:
        report_lines.append(
            f"- Peak TCP established: {_display(peaks['max_established_tcp'])} | "
            f"TIME_WAIT: {_display(peaks['max_time_wait_tcp'])} | SYN_RECV: {_display(peaks['max_syn_recv_tcp'])}"
        )
    if "pcap" in quality["usable_sources"]:
        report_lines.append(
            f"- Peak SYN rate/sec: {_display(peaks['peak_syn_rate_per_sec'])} | "
            f"Peak pkt rate/sec: {_display(peaks['peak_pkt_rate_per_sec'])}"
        )
        capture = pcap_sum.get("pcap") or {}
        if capture.get("syn_unclassified_pct") is not None:
            report_lines.append(
                f"- Packets unreadable for SYN analysis: {capture['syn_unclassified_pct']}% "
                f"({capture.get('syn_unclassified_packets')} of {capture.get('packets')})."
                + (" The SYN rate counts readable packets only, so it is a minimum."
                   if capture.get("syn_unclassified_packets") else "")
            )
    report_lines.extend(_provenance_markdown(summary))
    report_lines.extend(_timeline_markdown(timeline, correlation, top_n))
    report_lines.extend(_render_top_offenders_markdown(top_offenders, top_n=top_n))
    out_dir.mkdir(parents=True, exist_ok=True)
    summary_text = json.dumps(summary, indent=2) + "\n"
    _write_output(summary_path, summary_text, args.force)
    _write_output(report_path, "\n".join(report_lines) + "\n", args.force)

    print(f"Analysis complete -> {summary_path} [{correlation['verdict']}, score={score_text}, evidence={status}]")
    print(f"summary.json SHA-256: {hashlib.sha256(summary_text.encode('utf-8')).hexdigest()}")
    return 0


def _observable_signals(artifacts: dict[str, Any], quality: dict[str, Any]) -> set[str]:
    """Return rules we can evaluate, whether or not they fired."""
    if quality["evidence_status"] == "insufficient_evidence":
        return set()
    sources = set(quality["usable_sources"])
    observable = set()
    if "access_log" in sources:
        observable.update((rules.VOLUME, rules.CONCENTRATION, rules.FIVE_XX))
    if "error_log" in sources:
        observable.add(rules.ERRORS)

    # Inspect original measurements for compatibility with older zero-filled summaries.
    stats = artifacts.get("pcap_summary", {})
    buckets = stats.get("buckets") or []
    sockets = [b.get("sockets") or {} for b in buckets]
    captures = [b["pcap"] for b in buckets if (b.get("pcap") or {}).get("packets")]
    if not buckets:
        sockets = [(stats.get("socket_statistics") or {}).get("tcp") or {}]
        captures = [stats.get("pcap") or {}]
    if "sockets" in sources:
        for field, (signal, _, _) in rules.SOCKET_RULES.items():
            if any(row.get(field) is not None for row in sockets):
                observable.add(signal)
    if "pcap" in sources:
        if any(row.get("syn_rate_per_sec") is not None for row in captures):
            observable.add("elevated_syn_rate")
        if buckets and any(row.get("packets") is not None for row in captures):
            observable.add("high_packet_rate")
    return observable


def _unparsed_pct(quality: dict[str, Any]) -> dict[str, float]:
    # Exact shares, so rounding cannot move a log across the tolerance.
    return {name: 100 * info["unparsed_lines"] / (info["parsed_lines"] + info["unparsed_lines"])
            for name, info in quality["logs"].items() if info["unparsed_lines"]}


def _timeout_fields(artifacts: dict[str, Any]) -> set[str]:
    directives = artifacts.get("apache_conf", {}).get("directives", {})
    return {name for name in ("Timeout", "KeepAliveTimeout")
            if _seconds(directives.get(name)) is not None}


def _count(value):
    if type(value) is not int or value < 0:
        raise ValueError("Expected a nonnegative integer count.")
    return value


def _validate_log(log, access):
    parsed = _count(log["parsed_requests" if access else "parsed_lines"])
    if parsed + _count(log["unparsed_count"]) > _count(log["total_lines"]):
        raise ValueError("Inconsistent log totals.")
    counts = log["status_counts" if access else "level_counts"]
    if not isinstance(counts, dict) or sum(_count(n) for n in counts.values()) != parsed:
        raise ValueError("Inconsistent parsed record counts.")
    if access:
        errors = sum(n for key, n in counts.items() if key.startswith("5"))
        share = log["top_ip_share"]
        if (_count(log["error_5xx_count"]) != errors or type(share) not in (float, int)
                or not 0 <= share <= 1):
            raise ValueError("Invalid access log metrics.")


def _partial_network_rules(artifacts, sources):
    """Never infer a resolution from a metric absent in some observations."""
    rows = artifacts.get("pcap_summary", {}).get("buckets") or []
    partial = set()
    if "sockets" in sources:
        snapshots = [r["sockets"] for r in rows if r.get("sockets") is not None]
        for field, (signal, _, _) in rules.SOCKET_RULES.items():
            measured = sum(s.get(field) is not None for s in snapshots)
            if 0 < measured < len(snapshots):
                partial.add(signal)
    if "pcap" in sources:
        captures = [r["pcap"] for r in rows if (r.get("pcap") or {}).get("packets")]
        if any(c.get("syn_rate_per_sec") is not None for c in captures) and any(map(rules.syn_undecided, captures)):
            partial.add("elevated_syn_rate")
    return partial


@dataclass
class _Run:
    metrics: dict[str, Any]
    observable: set[str]
    timeout_fields: set[str]
    signals: set[str]
    incomplete_logs: set[str]
    timeline: dict[str, Any]
    missing_ips: set[str]
    partial_network: set[str]
    unparsed_pct: dict[str, float] = dc_field(default_factory=dict)
    unparsed_lines: dict[str, int] = dc_field(default_factory=dict)
    eligible: dict[str, Any] = dc_field(default_factory=dict)
    sources: list[str] = dc_field(default_factory=list)
    baseline_sha256: str | None = None
    report: dict[str, Any] | None = None  # The run's own result, when it used --baseline.


def _diff_run(data: dict[str, Any]) -> _Run:
    artifacts = data["artifacts"]
    corr = data["correlation"]
    known = {"access_log", "error_log", "apache_conf", "pcap_summary"}
    if (data.get("tool") != "webfx" or not isinstance(artifacts, dict)
            or not known.intersection(artifacts) or not isinstance(corr, dict)):
        raise ValueError("Expected a WebFX analysis summary.")
    for name in known.intersection(artifacts):
        if not isinstance(artifacts[name], dict):
            raise ValueError(f"Invalid {name} object.")
        if name in ("access_log", "error_log"):
            _validate_log(artifacts[name], name == "access_log")
    config = artifacts.get("apache_conf")
    if config is not None:
        if (not isinstance(config["directives"], dict)
                or any(v is not None and not isinstance(v, str) for v in config["directives"].values())
                or not isinstance(config["risk_flags"], list)
                or not all(isinstance(x, str) for x in config["risk_flags"])):
            raise ValueError("Invalid Apache configuration summary.")
    quality = _assess_evidence(artifacts)
    # Rebuild eligibility and scores from the evidence, including for older runs.
    if "data_quality" in data:
        saved = data["data_quality"]
        if not isinstance(saved, dict) or any(
            json.dumps(saved[k], sort_keys=True) != json.dumps(quality[k], sort_keys=True)
            for k in ("evidence_status", "usable_sources", "logs", "minimum_log_coverage_pct")
        ):
            raise ValueError("Evidence quality does not match the recorded artifacts.")
    eligible = _eligible(artifacts, quality)
    observable = _observable_signals(artifacts, quality)
    fields = _timeout_fields(artifacts)
    status = quality["evidence_status"]
    version = data.get("version")
    incomplete = {name for name, info in quality["logs"].items()
                  if info["eligible_for_scoring"] and info["unparsed_lines"]}
    missing_ips = set()
    timeline = {}
    if version in COMPATIBLE_VERSIONS:
        limit = _count(data["top_n"])
        if not limit:
            raise ValueError("Invalid ranking limit.")
        if data["log_timezone"] is not None:
            parse_offset(data["log_timezone"])
            if any(row["start"] and not row["start"].endswith("Z")
                   for name in ("access_log", "error_log")
                   for row in artifacts.get(name, {}).get("minutes", [])):
                raise ValueError("Unnormalized times with a supplied log offset.")
        if config is not None and _config_flags(config["directives"]) != config["risk_flags"]:
            raise ValueError("Configuration flags do not match directives.")
        for name, signals in (("access_log", rules.ACCESS_RULES), ("error_log", rules.ERROR_RULES)):
            if name in artifacts:
                validate_minutes(artifacts[name], name == "access_log")
            if name in eligible:
                observable.update(signals)
                if eligible[name]["missing_client_ips"]:
                    missing_ips.add(name)
        saved_baseline = data["baseline"]
        normal = rules.validate_baseline(saved_baseline["metrics"]) if saved_baseline is not None else None
        expected, timeline = rules.correlate(eligible, quality["usable_sources"], limit, normal)
        if json.dumps(data["timeline"], sort_keys=True) != json.dumps(timeline, sort_keys=True):
            raise ValueError("Timeline does not match observations.")
    elif (version == "1.1.2" and "timeline" not in data and "policy" not in corr
          and not any("minutes" in artifacts.get(k, {}) for k in ("error_log", "access_log"))):
        expected = _legacy_score(eligible, quality)
    else:
        raise ValueError("Unsupported summary version or scoring policy. Re-analyze the evidence.")
    if json.dumps(corr, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("Inconsistent score, verdict or signals. Regenerate the summary.")
    report = None
    if version in COMPATIBLE_VERSIONS and data["baseline"] is not None:
        report = {**{k: corr[k] for k in ("dos_score", "verdict", "score_points", "signals")},
                  "baseline_run": str(data["baseline"]["run"])}
        # Judge both runs on the same basis. diff supplies its own baseline.
        corr, timeline = rules.correlate(eligible, quality["usable_sources"], data["top_n"])
    if status == "insufficient_evidence":
        fields.clear()
    access = artifacts.get("access_log", {})
    error = artifacts.get("error_log", {})
    metrics = {
        "evidence_status": status,
        "access_total_lines": access.get("total_lines"),
        "access_parsed_requests": access.get("parsed_requests"),
        "error_total_lines": error.get("total_lines"),
        "dos_score": corr["dos_score"],
        "verdict": corr["verdict"],
        "policy": corr.get("policy", "aggregate-1.1.2"),
    }
    return _Run(metrics, observable, fields, set(corr["signals"]), incomplete, timeline,
                missing_ips, _partial_network_rules(artifacts, quality["usable_sources"]),
                _unparsed_pct(quality), {k: v["unparsed_lines"] for k, v in quality["logs"].items()},
                eligible, quality["usable_sources"], (data.get("baseline") or {}).get("summary_sha256"), report)


def _baseline_record(path: Path) -> tuple[dict[str, Any], frozenset[str] | None]:
    """Read the normal activity levels from an earlier run."""
    digest = _sha256_file(path)
    run = _load_run(path)
    if run.metrics["policy"] != rules.POLICY:
        raise ValueError(f"Re-analyze the --baseline evidence with v{__version__}.")
    metrics = rules.baseline_metrics(run.eligible, run.sources)
    networks = run.eligible.get("access_log", {}).get("networks", ())
    if all(metrics[name] is None for name in rules.BASELINE_FIELDS):
        raise ValueError("The --baseline run has no usable timed activity to compare with.")
    notes = []
    if (run.metrics["dos_score"] or 0) >= 40:
        notes.append("the baseline itself shows DoS signals, so an attack may be hidden. Choose a quieter period.")
    minutes = sum(1 for r in run.eligible.get("access_log", {}).get("minutes", []) if r["start"])
    if metrics["requests"] is not None and minutes < 10:
        notes.append(f"only {minutes} minute(s) of access log. A short sample can miss normal peaks.")
    for name, pct in run.unparsed_pct.items():
        if pct > MAX_UNPARSED_PCT:
            notes.append(f"{pct:.1f}% of {name} was not parsed, so normal levels may be understated.")
    return {"run": str(path.parent), "summary_sha256": digest, "dos_score": run.metrics["dos_score"],
            "notes": notes, "metrics": metrics}, frozenset(networks) or None


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _finite(token):
    value = float(token)
    if not math.isfinite(value):
        _invalid_number(token)
    return value


def _invalid_number(token):
    raise ValueError(f"Non-finite JSON value: {token}")


def _load_run(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_fields,
                          parse_constant=_invalid_number, parse_float=_finite)
        if not isinstance(data, dict):
            raise ValueError("Expected a summary object.")
        return _diff_run(data)
    except (KeyError, IndexError, AttributeError, TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise ValueError(f"Invalid summary {path}: {exc}") from exc


def cmd_diff(args: argparse.Namespace) -> int:
    run_a = Path(args.run_a)
    run_b = Path(args.run_b)
    sum_a_path = run_a / "summary.json"
    sum_b_path = run_b / "summary.json"

    if not sum_a_path.is_file() or not sum_b_path.is_file():
        print("Error: both --run-a and --run-b must contain summary.json.", file=sys.stderr)
        return 1

    left, right = _load_run(sum_a_path), _load_run(sum_b_path)
    a, b = left.metrics, right.metrics
    ta, tb = left.timeline, right.timeline
    rules_a, rules_b = left.observable, right.observable
    fields_a, fields_b = left.timeout_fields, right.timeout_fields
    sig_a, sig_b = left.signals, right.signals
    missing_ips = left.missing_ips | right.missing_ips
    partial_network = left.partial_network | right.partial_network
    shared = rules_a & rules_b
    notes = []
    limit = getattr(args, "max_unparsed", MAX_UNPARSED_PCT)
    if not 0 <= limit <= 50:
        raise ValueError("--max-unparsed must be between 0 and 50.")
    affected = left.incomplete_logs | right.incomplete_logs
    incomplete = {name for name in affected
                  if not left.unparsed_pct and not right.unparsed_pct
                  or max(r.unparsed_pct.get(name, 0) for r in (left, right)) > limit}
    for name in sorted(affected - incomplete):
        counts = ", ".join(f"{label} {r.unparsed_lines.get(name, 0)} ({r.unparsed_pct.get(name, 0):.2f}%)"
                           for label, r in (("baseline", left), ("incident", right)))
        notes.append(f"{name}: unparsed lines within the {limit:g}% tolerance and left out: {counts}.")
    unaligned = set(ta.get("incomplete_sources", ())) | set(tb.get("incomplete_sources", ()))
    same_policy = a["policy"] == b["policy"]
    if not same_policy:
        notes.append("Different scoring policies. Re-analyze both runs with the same version.")
        shared.clear()
    for name, dependent in (("access_log", rules.ACCESS_RULES), ("error_log", rules.ERROR_RULES)):
        clock_a, clock_b = (t.get("clocks", {}).get(name) for t in (ta, tb))
        if clock_a is not None and clock_b is not None and clock_a != clock_b:
            unaligned.add(name)
        if name in incomplete or name in unaligned:
            shared.difference_update(dependent)
    if "pcap" in unaligned:
        shared.difference_update(rules.PCAP_RULES)
    if unaligned:
        notes.append("Missing or incompatible timing for " + ", ".join(sorted(unaligned)) + ".")
    if partial_network:
        notes.append("Some network counters were only recorded for part of a run.")
        shared.difference_update(partial_network)
    if missing_ips:
        notes.append("Some peer addresses are unavailable. Related signals cannot be compared.")
        if "access_log" in missing_ips:
            shared.difference_update({rules.CONCENTRATION, rules.IP_408})
        if "error_log" in missing_ips:
            shared.discard(rules.IP_ERROR)
    # A shared configuration alone cannot establish comparable activity.
    comparable = bool(shared)
    if comparable and fields_a and fields_a == fields_b:
        shared.add(rules.CONFIG)
    excluded = sorted((sig_a ^ sig_b) - shared)
    same_basis = (comparable and not incomplete and not unaligned and not missing_ips and not partial_network
                  and rules_a == rules_b and fields_a == fields_b and not (sig_a | sig_b) - shared)
    status = "comparable" if same_basis else "partial" if comparable else "not_comparable"

    # Runs analyzed with different --baseline values are judged alike here: both
    # were rescored without one, and the incident is then scored against run A.
    against = None
    report = right.report
    if report:
        report = {**report, "used_run_a": right.baseline_sha256 == _sha256_file(sum_a_path)}
    if same_basis and left.eligible and a["policy"] == rules.POLICY:
        normal = rules.baseline_metrics(left.eligible, left.sources)
        if any(normal[name] is not None for name in rules.BASELINE_FIELDS):
            digest = _sha256_file(sum_a_path)
            if right.baseline_sha256 != digest and "access_log" in right.eligible:
                # New networks were counted against another run, or not at all.
                log = right.eligible["access_log"]
                minutes = [{**row, "new_network_requests": None} for row in log["minutes"]]
                right.eligible["access_log"] = {**log, "minutes": minutes}
            against, _ = rules.correlate(right.eligible, right.sources, 1, normal)
            against = {k: against[k] for k in ("dos_score", "verdict", "signals", "within_baseline",
                                                "score_basis", "score_points", "score_details")}

    def delta(key, rule, left=a, right=b):
        if rule not in shared or left.get(key) is None or right.get(key) is None:
            return None
        return right[key] - left[key]

    temporal = {}
    if ta or tb:
        for key in ("peak_rps", "peak_requests_per_minute", "burst_minutes", "sustained_minutes", "http_408"):
            temporal[key] = delta(key, rules.VOLUME, ta, tb)
        for key in ("header_timeouts", "body_timeouts", "ah01382", "slow_http_minutes"):
            temporal[key] = delta(key, rules.REQ_TIMEOUT, ta, tb)
        measured = {rules.HTTP_TIMEOUT, rules.REQ_TIMEOUT}.intersection(rules_a | rules_b)
        temporal["peak_timeouts_per_minute"] = (
            tb["peak_timeouts_per_minute"] - ta["peak_timeouts_per_minute"]
            if measured and measured <= shared else None
        )
    diff_data = {
        "tool": "webfx",
        "version": __version__,
        "maintainer": __author__,
        "run_a": str(run_a),
        "run_b": str(run_b),
        "run_a_summary_sha256": _sha256_file(sum_a_path),
        "run_b_summary_sha256": _sha256_file(sum_b_path),
        "baseline": a,
        "incident": b,
        "incident_against_baseline": against,
        "incident_report": report,
        "reading_notes": _reading_notes(against or report) if against or report else [],
        "max_unparsed_pct": limit,
        "comparison_status": status,
        "comparison_notes": notes,
        "incomplete_logs": sorted(incomplete),
        "comparable_signals": sorted(shared) if comparable else [],
        "unassessable_signals": excluded,
        "deltas": {
            "access_total_lines": delta("access_total_lines", rules.VOLUME),
            "access_parsed_requests": delta("access_parsed_requests", rules.VOLUME),
            "error_total_lines": delta("error_total_lines", rules.ERRORS),
            "dos_score": b["dos_score"] - a["dos_score"] if same_basis else None,
        },
        "temporal_deltas": temporal,
        "new_signals": sorted((sig_b - sig_a) & shared) if comparable else None,
        "resolved_signals": sorted((sig_a - sig_b) & shared) if comparable else None,
    }

    if getattr(args, "format", "json") == "md":
        print(_format_diff_markdown(diff_data), end="")
    else:
        print(json.dumps(diff_data, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    epilog_text = f"""command options & workflow:
  import-stats
    --ss PATH               Path to a single ss -s snapshot
    --pcap PATH             Capture in PCAP or PCAPNG format, optionally gzipped
    --out PATH              Output path for stats.json (required)
    --force                 Replace existing output file (never an input)

  analyze
    --access PATH           Apache access log. Repeat for rotated files
    --error PATH            Apache error log. Repeat for rotated files
    --conf PATH             Path to Apache apache2.conf
    --pcap-summary PATH     Path to stats.json produced by import-stats
    --out DIR               Write summary.json and report.md here (required)
    --force                 Replace summary.json / report.md (never inputs)
    --log-timezone OFFSET   Offset for unzoned log dates (e.g. +07:00, UTC)
    --top-n N               Positive ranking and visible window limit (default: 5)
    --baseline DIR          Earlier run of normal traffic to score against (recommended)

  diff
    --run-a DIR             Baseline run directory containing summary.json (required)
    --run-b DIR             Incident run directory containing summary.json (required)
    --format {{json,md}}      Output format for diff (default: json)
    --max-unparsed PCT      Unparsed log share to tolerate, 0 to 50 (default: 2)

A low score does not rule out an attack, and a strong score does not prove one.
Always review the logs. The examples/ directory has sample evidence to try.

examples:
  webfx analyze --access normal/access.log --error normal/error.log --log-timezone +07:00 --out runs/baseline
  webfx import-stats --ss incident/ss.txt --pcap incident/capture.pcap --out incident/stats.json
  webfx analyze --access incident/access.log.1 --access incident/access.log --error incident/error.log --pcap-summary incident/stats.json --log-timezone +07:00 --baseline runs/baseline --out runs/incident
  webfx diff --run-a runs/baseline --run-b runs/incident --format md

Maintained by {__author__} (v{__version__})
"""

    parser = argparse.ArgumentParser(
        prog="webfx",
        description=f"Apache HTTP DoS & triage correlator (read-only forensic CLI)\nMaintained by {__author__}",
        epilog=epilog_text,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        "-v",
        action="version",
        version=f"%(prog)s {__version__} (Maintained by {__author__})",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_import = subparsers.add_parser(
        "import-stats",
        help="Merge ss -s and/or capture telemetry into stats.json",
        description="Provide at least one ss -s snapshot or capture in PCAP or PCAPNG format.",
    )
    p_import.add_argument("--ss", help="Path to ss -s output file")
    p_import.add_argument("--pcap", help="Path to a .pcap or .pcapng capture, optionally gzipped")
    p_import.add_argument("--out", required=True, help="Output path for stats.json")
    p_import.add_argument("--force", action="store_true", help="Replace existing output file (never an input)")
    p_import.set_defaults(func=cmd_import_stats)

    p_analyze = subparsers.add_parser(
        "analyze",
        help="Correlate Apache logs and network evidence in 60-second windows",
        description="Check HTTP bursts, HTTP 408 and AH01382 timeouts, TCP and PCAP evidence. "
                    "Writes summary.json and report.md. Use a known offset to align unzoned times.",
    )
    p_analyze.add_argument("--access", action="append", metavar="FILE",
                           help="Apache access log. Repeat for rotated files of the same log")
    p_analyze.add_argument("--error", action="append", metavar="FILE",
                           help="Apache error log. Repeat for rotated files of the same log")
    p_analyze.add_argument("--conf", help="Path to Apache apache2.conf")
    p_analyze.add_argument("--pcap-summary", help="Path to stats.json produced by import-stats")
    p_analyze.add_argument("--out", required=True, help="Output directory for analysis artifacts")
    p_analyze.add_argument("--force", action="store_true", help="Replace existing analysis outputs (never inputs)")
    p_analyze.add_argument("--top-n", type=int, default=5,
                           help="Positive ranking and report window limit (default: 5)")
    p_analyze.add_argument("--log-timezone", metavar="OFFSET",
                           help="Offset for unzoned dates (UTC, +07:00, --log-timezone=-0500). "
                                "By default, local times stay separate for each log.")
    p_analyze.add_argument("--baseline", metavar="DIR",
                           help="Run directory for normal traffic. Points then depend on growth over its peaks.")
    p_analyze.set_defaults(func=cmd_analyze)

    p_diff = subparsers.add_parser(
        "diff",
        help="Compare baseline and incident runs, including timed signals",
        description="Compare two summary.json files. Incompatible scores are shown as N/A. "
                    f"Re-analyze v1.1.2, v1.2.x and v1.3.0 evidence for comparisons with v{__version__}. Earlier v1.4.x runs can be used as they are.",
    )
    p_diff.add_argument("--run-a", required=True, help="Baseline run directory containing summary.json")
    p_diff.add_argument("--run-b", required=True, help="Incident run directory containing summary.json")
    p_diff.add_argument("--format", choices=["json", "md"], default="json", help="Diff output format (default: json)")
    p_diff.add_argument("--max-unparsed", type=float, default=MAX_UNPARSED_PCT, metavar="PCT",
                        help="Largest share of unparsed log lines to tolerate, 0 to 50 (default: 2)")
    p_diff.set_defaults(func=cmd_diff)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        code = args.func(args)
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # The reader, such as head, closed early. Stop the interpreter complaining at exit.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except (ValueError, OSError, EOFError, zlib.error, OverflowError, RecursionError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())