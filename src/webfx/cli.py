"""CLI entrypoint and DoS/incident correlator for webfx."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __author__, __version__


def _read_text_safe(path: Path) -> str:
    if path.suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
            return f.read()
    return path.read_text(encoding="utf-8", errors="replace")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_pcap_classic(path: Path, magic_hex: str) -> dict[str, Any]:
    data = path.read_bytes()
    if len(data) < 24:
        return {"packets": 0, "bytes": len(data), "buckets": []}

    endian = "<" if magic_hex in {"d4c3b2a1", "4d3cb2a1"} else ">"
    nano = magic_hex in {"4d3cb2a1", "3c4d5e6f"}
    _, _, _, _, _, snaplen, _ = struct.unpack(endian + "IHHiIII", data[:24])

    offset = 24
    total_packets = 0
    total_bytes = 0
    syn_packets = 0
    buckets_map: dict[int, dict[str, Any]] = {}
    min_ts: float | None = None
    max_ts: float | None = None

    while offset + 16 <= len(data):
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack(endian + "IIII", data[offset : offset + 16])
        offset += 16
        if offset + incl_len > len(data):
            break
        pkt = data[offset : offset + incl_len]
        offset += incl_len

        ts = ts_sec + (ts_sub / 1e9 if nano else ts_sub / 1e6)
        if min_ts is None or ts < min_ts:
            min_ts = ts
        if max_ts is None or ts > max_ts:
            max_ts = ts

        total_packets += 1
        total_bytes += orig_len

        is_syn = False
        if len(pkt) >= 14:
            eth_type = struct.unpack("!H", pkt[12:14])[0]
            ip_off = 14
            if eth_type == 0x8100 and len(pkt) >= 18:
                eth_type = struct.unpack("!H", pkt[16:18])[0]
                ip_off = 18
            if eth_type == 0x0800 and len(pkt) >= ip_off + 20:
                ihl = (pkt[ip_off] & 0x0F) * 4
                proto = pkt[ip_off + 9]
                tcp_off = ip_off + ihl
                if proto == 6 and len(pkt) >= tcp_off + 14:
                    flags = pkt[tcp_off + 13]
                    if (flags & 0x02) and not (flags & 0x10):
                        is_syn = True
                        syn_packets += 1

        bucket_sec = int(ts_sec // 60) * 60
        b = buckets_map.setdefault(
            bucket_sec,
            {
                "start_utc": datetime.fromtimestamp(bucket_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "end_utc": datetime.fromtimestamp(bucket_sec + 60, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "packets": 0,
                "bytes": 0,
                "syn_count": 0,
            },
        )
        b["packets"] += 1
        b["bytes"] += orig_len
        if is_syn:
            b["syn_count"] += 1

    buckets = []
    for k in sorted(buckets_map.keys()):
        b = buckets_map[k]
        buckets.append(
            {
                "start_utc": b["start_utc"],
                "end_utc": b["end_utc"],
                "pcap": {
                    "packets": b["packets"],
                    "bytes": b["bytes"],
                    "syn_rate_per_sec": round(b["syn_count"] / 60.0, 4),
                    "new_conn_rate_per_sec": round(b["packets"] / 60.0, 4),
                    "retrans_rate_per_sec": None,
                },
                "sockets": None,
                "conntrack": None,
            }
        )

    duration = max((max_ts - min_ts), 1.0) if (min_ts is not None and max_ts is not None) else 1.0
    return {
        "snaplen": snaplen,
        "packets": total_packets,
        "bytes": total_bytes,
        "syn_packets": syn_packets,
        "syn_rate_per_sec": round(syn_packets / duration, 4),
        "buckets": buckets,
    }


def _parse_ss_summary(path: Path) -> dict[str, Any]:
    text = _read_text_safe(path)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    total_line = lines[0] if lines else ""
    tcp_line = next((ln for ln in lines if ln.startswith("TCP:")), "")

    total_match = re.search(r"Total:\s*(\d+)", total_line)
    total_sockets = int(total_match.group(1)) if total_match else None

    tcp_metrics: dict[str, int | None] = {
        "total_tcp": None,
        "estab": None,
        "closed": None,
        "orphaned": None,
        "time_wait": None,
        "syn_recv": None,
    }
    if tcp_line:
        m_tot = re.search(r"TCP:\s*(\d+)", tcp_line)
        if m_tot:
            tcp_metrics["total_tcp"] = int(m_tot.group(1))
        for key, pat in (
            ("estab", r"estab\s+(\d+)"),
            ("closed", r"closed\s+(\d+)"),
            ("orphaned", r"orphaned\s+(\d+)"),
            ("time_wait", r"timewait\s+(\d+)"),
            ("syn_recv", r"synrecv\s+(\d+)"),
        ):
            m = re.search(pat, tcp_line, re.IGNORECASE)
            if m:
                tcp_metrics[key] = int(m.group(1))

    return {
        "file": str(path),
        "total_summary": total_line,
        "total_sockets": total_sockets,
        "tcp_summary": tcp_line,
        "line_count": len(lines),
        "tcp": tcp_metrics,
    }


def _inspect_pcap(path: Path) -> dict[str, Any]:
    stat_info = path.stat()
    header = path.read_bytes()[:24]
    magic_hex = header[:4].hex()
    pcap_type = "unknown"
    parsed: dict[str, Any] = {}
    if magic_hex in {"d4c3b2a1", "a1b2c3d4", "3c4d5e6f", "4d3cb2a1"}:
        pcap_type = "pcap-classic"
        parsed = _parse_pcap_classic(path, magic_hex)
    elif magic_hex == "0a0d0d0a":
        pcap_type = "pcapng"

    info: dict[str, Any] = {
        "file": str(path),
        "size_bytes": stat_info.st_size,
        "format": pcap_type,
        "magic_hex": magic_hex,
    }
    info.update(parsed)
    return info


def cmd_import_stats(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "source_type": "mixed",
        "collector_tool": "tcpdump+ss",
        "timezone": "UTC",
        "tool": "webfx",
        "version": __version__,
        "maintainer": __author__,
        "source_sha256": None,
        "buckets": [],
    }

    hashes: list[str] = []
    ss_data: dict[str, Any] | None = None
    pcap_data: dict[str, Any] | None = None

    if args.ss:
        ss_path = Path(args.ss)
        if not ss_path.is_file():
            print(f"Error: ss file not found: {ss_path}", file=sys.stderr)
            return 1
        hashes.append(f"ss:{_sha256_file(ss_path)}")
        ss_data = _parse_ss_summary(ss_path)
        payload["socket_statistics"] = ss_data

    if args.pcap:
        pcap_path = Path(args.pcap)
        if not pcap_path.is_file():
            print(f"Error: pcap file not found: {pcap_path}", file=sys.stderr)
            return 1
        hashes.append(f"pcap:{_sha256_file(pcap_path)}")
        pcap_data = _inspect_pcap(pcap_path)
        payload["pcap"] = pcap_data

    if ss_data is None and pcap_data is None:
        print("Error: provide at least one of --ss or --pcap.", file=sys.stderr)
        return 1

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
    if out_path.exists() and not args.force:
        print(f"Error: output file already exists: {out_path} (use --force to overwrite)", file=sys.stderr)
        return 1

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote stats summary -> {out_path}")
    return 0


def _parse_access_log(path: Path) -> dict[str, Any]:
    lines = _read_text_safe(path).splitlines()
    status_counts: dict[str, int] = {}
    ip_counts: dict[str, int] = {}
    path_counts: dict[str, int] = {}
    method_counts: dict[str, int] = {}
    unparsed: list[dict[str, Any]] = []

    log_re = re.compile(
        r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?P<method>\S+)\s+(?P<uri>\S+)(?:\s+\S+)?"\s+(?P<status>\d{3})\b'
    )
    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        m = log_re.match(line)
        if not m:
            unparsed.append({"file": path.name, "line": idx, "reason": "unparsed_access_line"})
            continue
        ip = m.group("ip")
        uri = m.group("uri")
        method = m.group("method")
        status = m.group("status")
        ip_counts[ip] = ip_counts.get(ip, 0) + 1
        path_counts[uri] = path_counts.get(uri, 0) + 1
        method_counts[method] = method_counts.get(method, 0) + 1
        status_counts[status] = status_counts.get(status, 0) + 1

    total_parsed = sum(status_counts.values())
    error_4xx = sum(v for k, v in status_counts.items() if k.startswith("4"))
    error_5xx = sum(v for k, v in status_counts.items() if k.startswith("5"))
    top_ip_share = (max(ip_counts.values()) / total_parsed) if (ip_counts and total_parsed) else 0.0

    return {
        "file": str(path),
        "total_lines": len(lines),
        "parsed_requests": total_parsed,
        "status_counts": dict(sorted(status_counts.items())),
        "method_counts": dict(sorted(method_counts.items())),
        "error_4xx_count": error_4xx,
        "error_5xx_count": error_5xx,
        "unique_ips": len(ip_counts),
        "top_ip_share": round(top_ip_share, 4),
        "top_ips": sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10],
        "top_paths": sorted(path_counts.items(), key=lambda x: x[1], reverse=True)[:10],
        "unparsed_count": len(unparsed),
        "unparsed_sample": unparsed[:20],
    }


def _parse_error_log(path: Path) -> dict[str, Any]:
    lines = _read_text_safe(path).splitlines()
    level_counts: dict[str, int] = {}
    unparsed: list[dict[str, Any]] = []
    level_re = re.compile(r"\[[^\]:]+:(?P<level>[a-zA-Z0-9_-]+)\]")

    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        m = level_re.search(line)
        if m:
            lvl = m.group("level").lower()
            level_counts[lvl] = level_counts.get(lvl, 0) + 1
        else:
            unparsed.append({"file": path.name, "line": idx, "reason": "unparsed_error_line"})

    return {
        "file": str(path),
        "total_lines": len(lines),
        "parsed_lines": sum(level_counts.values()),
        "level_counts": dict(sorted(level_counts.items())),
        "unparsed_count": len(unparsed),
        "unparsed_sample": unparsed[:20],
    }


def _parse_conf(path: Path) -> dict[str, Any]:
    lines = _read_text_safe(path).splitlines()
    directives: dict[str, str | None] = {
        "KeepAlive": None,
        "MaxKeepAliveRequests": None,
        "KeepAliveTimeout": None,
        "Timeout": None,
    }
    risk_flags: list[str] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0] in directives:
            directives[parts[0]] = parts[1]

    if directives["KeepAlive"] and directives["KeepAlive"].lower() == "on":
        risk_flags.append("keepalive_enabled")
    try:
        if directives["Timeout"] is not None and float(directives["Timeout"]) >= 60:
            risk_flags.append("high_request_timeout")
    except ValueError:
        pass
    try:
        if directives["KeepAliveTimeout"] is not None and float(directives["KeepAliveTimeout"]) >= 10:
            risk_flags.append("high_keepalive_timeout")
    except ValueError:
        pass

    return {
        "file": str(path),
        "total_lines": len(lines),
        "directives": directives,
        "risk_flags": risk_flags,
    }


def _compute_dos_correlation(artifacts: dict[str, Any]) -> dict[str, Any]:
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

    max_estab = 0
    max_time_wait = 0
    max_syn_recv = 0
    max_syn_rate = 0.0
    max_pkt_rate = 0.0

    buckets = pcap_sum.get("buckets", []) if isinstance(pcap_sum, dict) else []
    for b in buckets:
        sock = b.get("sockets") or {}
        estab = sock.get("estab")
        tw = sock.get("time_wait")
        syn_recv = sock.get("syn_recv")
        if isinstance(estab, int):
            max_estab = max(max_estab, estab)
        if isinstance(tw, int):
            max_time_wait = max(max_time_wait, tw)
        if isinstance(syn_recv, int):
            max_syn_recv = max(max_syn_recv, syn_recv)
        p = b.get("pcap") or {}
        syn_r = p.get("syn_rate_per_sec")
        pkts = p.get("packets")
        if isinstance(syn_r, (int, float)):
            max_syn_rate = max(max_syn_rate, float(syn_r))
        if isinstance(pkts, int):
            max_pkt_rate = max(max_pkt_rate, pkts / 60.0)

    if not buckets and isinstance(pcap_sum, dict):
        sock = (pcap_sum.get("socket_statistics") or {}).get("tcp") or {}
        if isinstance(sock.get("estab"), int):
            max_estab = sock["estab"]
        if isinstance(sock.get("time_wait"), int):
            max_time_wait = sock["time_wait"]
        if isinstance(sock.get("syn_recv"), int):
            max_syn_recv = sock["syn_recv"]
        pcap_meta = pcap_sum.get("pcap") or {}
        if isinstance(pcap_meta.get("syn_rate_per_sec"), (int, float)):
            max_syn_rate = float(pcap_meta["syn_rate_per_sec"])

    if max_estab >= 300:
        score += 20
        signals.append("high_established_tcp_sockets")
    if max_time_wait >= 150:
        score += 10
        signals.append("elevated_time_wait_sockets")
    if max_syn_recv >= 50:
        score += 20
        signals.append("elevated_syn_recv_sockets")
    if max_syn_rate >= 50.0:
        score += 20
        signals.append("elevated_syn_rate")
    if max_pkt_rate >= 250.0:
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
            "peak_syn_rate_per_sec": round(max_syn_rate, 4),
            "peak_pkt_rate_per_sec": round(max_pkt_rate, 4),
        },
    }


def cmd_analyze(args: argparse.Namespace) -> int:
    out_dir = Path(args.out)
    summary_path = out_dir / "summary.json"
    report_path = out_dir / "report.md"

    if (summary_path.exists() or report_path.exists()) and not args.force:
        print(f"Error: output already exists in {out_dir} (use --force to overwrite)", file=sys.stderr)
        return 1

    out_dir.mkdir(parents=True, exist_ok=True)

    summary: dict[str, Any] = {
        "tool": "webfx",
        "version": __version__,
        "maintainer": __author__,
        "artifacts": {},
    }

    if args.access:
        p = Path(args.access)
        if not p.is_file():
            print(f"Error: access log not found: {p}", file=sys.stderr)
            return 1
        summary["artifacts"]["access_log"] = _parse_access_log(p)

    if args.error:
        p = Path(args.error)
        if not p.is_file():
            print(f"Error: error log not found: {p}", file=sys.stderr)
            return 1
        summary["artifacts"]["error_log"] = _parse_error_log(p)

    if args.conf:
        p = Path(args.conf)
        if not p.is_file():
            print(f"Error: Apache config not found: {p}", file=sys.stderr)
            return 1
        summary["artifacts"]["apache_conf"] = _parse_conf(p)

    if args.pcap_summary:
        p = Path(args.pcap_summary)
        if not p.is_file():
            print(f"Error: pcap summary not found: {p}", file=sys.stderr)
            return 1
        summary["artifacts"]["pcap_summary"] = json.loads(_read_text_safe(p))

    correlation = _compute_dos_correlation(summary["artifacts"])
    summary["correlation"] = correlation

    unparsed_errors = summary["artifacts"].get("error_log", {}).get("unparsed_sample", [])
    unparsed_access = summary["artifacts"].get("access_log", {}).get("unparsed_sample", [])
    summary["unparsed_error_lines"] = unparsed_errors
    summary["unparsed_access_lines"] = unparsed_access

    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    access_info = summary["artifacts"].get("access_log", {})
    error_info = summary["artifacts"].get("error_log", {})
    pcap_sum = summary["artifacts"].get("pcap_summary", {})
    pcap_fmt = pcap_sum.get("pcap", {}).get("format") if isinstance(pcap_sum, dict) else None

    report_lines = [
        f"# webfx Triage Summary (v{__version__})",
        f"- Maintainer: {__author__}",
        f"- Verdict: **{correlation['verdict']}** (score: {correlation['dos_score']}/100)",
        f"- Signals: {', '.join(correlation['signals']) or 'none'}",
        f"- Access log lines: {access_info.get('total_lines', 0)} (parsed requests: {access_info.get('parsed_requests', 0)})",
        f"- Error log lines: {error_info.get('total_lines', 0)} (unparsed: {error_info.get('unparsed_count', 0)})",
        f"- Peak TCP established: {correlation['telemetry_peaks']['max_established_tcp']} | TIME_WAIT: {correlation['telemetry_peaks']['max_time_wait_tcp']} | SYN_RECV: {correlation['telemetry_peaks']['max_syn_recv_tcp']}",
        f"- Peak SYN rate/sec: {correlation['telemetry_peaks']['peak_syn_rate_per_sec']} | Peak pkt rate/sec: {correlation['telemetry_peaks']['peak_pkt_rate_per_sec']}",
    ]
    if pcap_fmt == "pcapng":
        report_lines.append("- Warning: PCAP format is `pcapng`; packet rate telemetry was skipped in triage.")
    report_path.write_text("\n".join(report_lines) + "\n", encoding="utf-8")

    print(f"Analysis complete -> {summary_path} [{correlation['verdict']}, score={correlation['dos_score']}]")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    run_a = Path(args.run_a)
    run_b = Path(args.run_b)
    sum_a_path = run_a / "summary.json"
    sum_b_path = run_b / "summary.json"

    if not sum_a_path.is_file() or not sum_b_path.is_file():
        print("Error: both --run-a and --run-b must contain summary.json.", file=sys.stderr)
        return 1

    sum_a = json.loads(_read_text_safe(sum_a_path))
    sum_b = json.loads(_read_text_safe(sum_b_path))

    acc_a = sum_a.get("artifacts", {}).get("access_log", {})
    acc_b = sum_b.get("artifacts", {}).get("access_log", {})
    err_a = sum_a.get("artifacts", {}).get("error_log", {})
    err_b = sum_b.get("artifacts", {}).get("error_log", {})
    corr_a = sum_a.get("correlation", {})
    corr_b = sum_b.get("correlation", {})

    sig_a = set(corr_a.get("signals", []))
    sig_b = set(corr_b.get("signals", []))

    diff_data = {
        "tool": "webfx",
        "version": __version__,
        "maintainer": __author__,
        "run_a": str(run_a),
        "run_b": str(run_b),
        "baseline": {
            "access_total_lines": acc_a.get("total_lines", 0),
            "access_parsed_requests": acc_a.get("parsed_requests", 0),
            "error_total_lines": err_a.get("total_lines", 0),
            "dos_score": corr_a.get("dos_score", 0),
            "verdict": corr_a.get("verdict", "unknown"),
        },
        "incident": {
            "access_total_lines": acc_b.get("total_lines", 0),
            "access_parsed_requests": acc_b.get("parsed_requests", 0),
            "error_total_lines": err_b.get("total_lines", 0),
            "dos_score": corr_b.get("dos_score", 0),
            "verdict": corr_b.get("verdict", "unknown"),
        },
        "deltas": {
            "access_total_lines": acc_b.get("total_lines", 0) - acc_a.get("total_lines", 0),
            "access_parsed_requests": acc_b.get("parsed_requests", 0) - acc_a.get("parsed_requests", 0),
            "error_total_lines": err_b.get("total_lines", 0) - err_a.get("total_lines", 0),
            "dos_score": corr_b.get("dos_score", 0) - corr_a.get("dos_score", 0),
        },
        "new_signals": sorted(sig_b - sig_a),
        "resolved_signals": sorted(sig_a - sig_b),
    }

    print(json.dumps(diff_data, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    epilog_text = f"""command options & workflow:
  import-stats
    --ss PATH               Path to ss -s output file
    --pcap PATH             Path to captured .pcap / .pcapng file
    --out PATH              Output path for stats.json (required)
    --force                 Overwrite existing output file

  analyze
    --access PATH           Path to Apache access.log
    --error PATH            Path to Apache error.log
    --conf PATH             Path to Apache apache2.conf
    --pcap-summary PATH     Path to stats.json produced by import-stats
    --out DIR               Output directory for analysis artifacts (required)
    --force                 Overwrite existing summary.json / report.md

  diff
    --run-a DIR             Baseline run directory containing summary.json (required)
    --run-b DIR             Incident run directory containing summary.json (required)

examples:
  webfx import-stats --ss evidence_baseline/socket_statistics.txt --pcap evidence_baseline/baseline.pcap --out evidence_baseline/stats.json
  webfx analyze --access evidence_baseline/access.log --error evidence_baseline/error.log --conf evidence_baseline/apache2.conf --pcap-summary evidence_baseline/stats.json --out runs/baseline
  webfx diff --run-a runs/baseline --run-b runs/incident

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
        help="Merge ss -s and/or pcap telemetry/buckets into stats.json",
    )
    p_import.add_argument("--ss", help="Path to ss -s output file")
    p_import.add_argument("--pcap", help="Path to captured .pcap / .pcapng file")
    p_import.add_argument("--out", required=True, help="Output path for stats.json")
    p_import.add_argument("--force", action="store_true", help="Overwrite existing output file")
    p_import.set_defaults(func=cmd_import_stats)

    p_analyze = subparsers.add_parser(
        "analyze",
        help="Correlate Apache logs, config, and network stats with DoS scoring",
    )
    p_analyze.add_argument("--access", help="Path to Apache access.log")
    p_analyze.add_argument("--error", help="Path to Apache error.log")
    p_analyze.add_argument("--conf", help="Path to Apache apache2.conf")
    p_analyze.add_argument("--pcap-summary", help="Path to stats.json produced by import-stats")
    p_analyze.add_argument("--out", required=True, help="Output directory for analysis artifacts")
    p_analyze.add_argument("--force", action="store_true", help="Overwrite existing analysis output files")
    p_analyze.set_defaults(func=cmd_analyze)

    p_diff = subparsers.add_parser(
        "diff",
        help="Compare baseline vs incident runs including DoS score and signals",
    )
    p_diff.add_argument("--run-a", required=True, help="Baseline run directory containing summary.json")
    p_diff.add_argument("--run-b", required=True, help="Incident run directory containing summary.json")
    p_diff.set_defaults(func=cmd_diff)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())