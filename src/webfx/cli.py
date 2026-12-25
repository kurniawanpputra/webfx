"""CLI entrypoint and DoS/incident correlator for webfx."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import struct
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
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


# Classic PCAP byte order and timestamp units per second.
_PCAP_TYPES = {
    "d4c3b2a1": ("<", 1_000_000), "a1b2c3d4": (">", 1_000_000),
    "4d3cb2a1": ("<", 1_000_000_000), "a1b23c4d": (">", 1_000_000_000),
}


def _parse_pcap_classic(data: bytes, magic_hex: str) -> dict[str, Any]:
    if len(data) < 24:
        raise ValueError("Truncated PCAP global header.")
    endian, units = _PCAP_TYPES[magic_hex]
    _, major, minor, _, _, snaplen, link = struct.unpack_from(endian + "IHHiIII", data)
    if (major, minor) != (2, 4) or not snaplen:
        raise ValueError("Expected classic PCAP 2.4 with a positive snap length.")
    ethernet = (link & 0xffff) == 1

    offset = 24
    total_packets = 0
    total_bytes = 0
    syn_packets = 0
    buckets_map: dict[int, dict[str, Any]] = {}
    min_ts: float | None = None
    max_ts: float | None = None

    while offset < len(data):
        if len(data) - offset < 16:
            raise ValueError(f"Truncated PCAP record header at byte {offset}.")
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack(endian + "IIII", data[offset : offset + 16])
        offset += 16
        if ts_sub >= units or not 0 < incl_len <= min(snaplen, orig_len):
            raise ValueError(f"Invalid PCAP record at byte {offset - 16}.")
        if offset + incl_len > len(data):
            raise ValueError(f"Truncated PCAP packet at byte {offset}.")
        pkt = data[offset : offset + incl_len]
        offset += incl_len

        ts = ts_sec + (ts_sub / units)
        if min_ts is None or ts < min_ts:
            min_ts = ts
        if max_ts is None or ts > max_ts:
            max_ts = ts

        total_packets += 1
        total_bytes += orig_len

        is_syn = False
        if ethernet and len(pkt) >= 14:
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

    if not total_packets:
        raise ValueError("PCAP contains no packet records.")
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
                    "syn_rate_per_sec": round(b["syn_count"] / 60.0, 4) if ethernet else None,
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
        "syn_packets": syn_packets if ethernet else None,
        "syn_rate_per_sec": round(syn_packets / duration, 4) if ethernet else None,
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


def _validate_pcapng(data: bytes) -> None:
    """Check framing and packet extents. PCAPNG remains metadata-only."""
    offset = packets = 0
    endian = None
    interfaces: list[int] = []
    section_end = None
    while offset < len(data):
        if len(data) - offset < 12:
            raise ValueError("Truncated PCAPNG block header.")
        if data[offset:offset+4] == b"\x0a\x0d\x0d\x0a":
            if section_end is not None and section_end != offset:
                raise ValueError("Invalid PCAPNG section length.")
            endian = {"4d3c2b1a": "<", "1a2b3c4d": ">"}.get(data[offset+8:offset+12].hex())
            interfaces.clear()
        if not endian:
            raise ValueError("Invalid PCAPNG byte order.")
        kind, size = struct.unpack_from(endian + "II", data, offset)
        end = offset + size
        if size < 12 or size % 4 or end > len(data):
            raise ValueError("Invalid or truncated PCAPNG block.")
        if struct.unpack_from(endian + "I", data, end-4)[0] != size:
            raise ValueError("Mismatched PCAPNG block lengths.")
        if kind == 0x0a0d0d0a:
            if size < 28:
                raise ValueError("Short PCAPNG section.")
            major, _, length = struct.unpack_from(endian + "HHq", data, offset+12)
            if major != 1 or length < -1:
                raise ValueError("Unsupported PCAPNG section.")
            section_end = None if length == -1 else end + length
        elif kind == 1:
            if size < 20:
                raise ValueError("Short PCAPNG interface block.")
            interfaces.append(struct.unpack_from(endian + "I", data, offset+12)[0])
        elif kind in (2, 3, 6):
            simple = kind == 3
            fixed = 16 if simple else 32
            if size < fixed or not interfaces:
                raise ValueError("Invalid PCAPNG packet block.")
            if simple:
                original = struct.unpack_from(endian + "I", data, offset+8)[0]
                index, captured = 0, min(original, interfaces[0] or original)
            else:
                index = struct.unpack_from(endian + ("H" if kind == 2 else "I"), data, offset+8)[0]
                captured, original = struct.unpack_from(endian + "II", data, offset+20)
            required = fixed + ((captured + 3) & ~3)
            if (index >= len(interfaces) or not 0 < captured <= original
                    or captured > (interfaces[index] or original)
                    or required > size or (simple and required != size)):
                raise ValueError("Invalid PCAPNG captured length or interface.")
            packets += 1
        offset = end
    if not packets or section_end not in (None, offset):
        raise ValueError("Empty or incomplete PCAPNG capture.")


def _inspect_pcap(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    magic_hex = data[:4].hex()
    parsed: dict[str, Any] = {}
    if magic_hex in _PCAP_TYPES:
        pcap_type = "pcap-classic"
        parsed = _parse_pcap_classic(data, magic_hex)
    elif magic_hex == "0a0d0d0a":
        _validate_pcapng(data)
        pcap_type = "pcapng"
    else:
        raise ValueError("Invalid or unsupported PCAP magic number.")

    info: dict[str, Any] = {
        "file": str(path),
        "size_bytes": len(data),
        "format": pcap_type,
        "magic_hex": magic_hex,
    }
    info.update(parsed)
    return info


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
    inputs = [Path(name) for name in (args.ss, args.pcap) if name]
    _check_outputs(inputs, [out_path], args.force)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _write_output(out_path, json.dumps(payload, indent=2) + "\n", args.force)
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
            lines.append(f"| `{row[key]}` | {row['count']} |")

    _table("Source IPs", "IP", "ip", offenders.get("top_source_ips", []))
    _table("Paths", "Path", "path", offenders.get("top_paths", []))
    _table("Error Levels", "Level", "level", offenders.get("top_error_levels", []))
    return lines


# Provisional policy for each supplied log, measured over nonblank records.
MIN_LOG_COVERAGE_PCT = 50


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

    if "apache_conf" in artifacts:
        if not any(artifacts["apache_conf"]["directives"].values()):
            warnings.append("No supported Apache directives found.")

    if "pcap_summary" in artifacts:
        stats = artifacts["pcap_summary"]
        if not isinstance(stats, dict):
            raise ValueError("Expected a JSON object for network statistics.")
        buckets = stats.get("buckets", [])
        if not isinstance(buckets, list):
            raise ValueError("Expected a list of telemetry buckets.")
        # A missing or null source was not supplied. Reject other non-object values.
        ss = stats.get("socket_statistics")
        cap = stats.get("pcap")
        if ss is None:
            ss = {}
        if cap is None:
            cap = {}
        if not isinstance(ss, dict) or not isinstance(cap, dict):
            raise ValueError("Invalid socket or PCAP metadata.")
        if not buckets:
            buckets = [{"sockets": ss.get("tcp"), "pcap": cap}]
        socket_ok = capture_ok = False
        for bucket in buckets:
            if not isinstance(bucket, dict):
                raise ValueError("Invalid telemetry bucket.")
            for key, fields in (("sockets", ("estab", "time_wait", "syn_recv")),
                                ("pcap", ("packets", "syn_rate_per_sec"))):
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
                    if type(value) not in types or not 0 <= value < float("inf"):
                        raise ValueError(f"Invalid telemetry value for {field}.")
                if key == "sockets":
                    socket_ok |= any(row.get(f) is not None for f in fields)
                elif cap.get("format", "pcap-classic") == "pcap-classic":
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
        elif stats.get("pcap") is not None:
            warnings.append("No usable classic PCAP packet telemetry.")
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


def _score_evidence(artifacts, quality):
    status = quality["evidence_status"]
    # Keep the raw evidence and parse diagnostics in summary.json.
    eligible_artifacts = artifacts.copy()
    for name, info in quality["logs"].items():
        if not info["eligible_for_scoring"]:
            eligible_artifacts.pop(name)
    if status == "insufficient_evidence":
        correlation = _compute_dos_correlation({})
        correlation.update(dos_score=None, verdict="insufficient evidence")
    else:
        correlation = _compute_dos_correlation(eligible_artifacts)
    return eligible_artifacts, correlation


def _display(value: Any) -> str:
    return "N/A" if value is None else str(value)


def _format_diff_markdown(diff_data: dict[str, Any]) -> str:
    baseline = diff_data.get("baseline", {})
    incident = diff_data.get("incident", {})
    deltas = diff_data.get("deltas", {})
    new_signals = diff_data.get("new_signals", [])
    resolved_signals = diff_data.get("resolved_signals", [])

    lines = [
        f"# webfx Diff Summary (v{diff_data.get('version', __version__)})",
        f"- Baseline: `{diff_data.get('run_a', '')}` ({baseline.get('verdict', 'unknown')}, score={_display(baseline['dos_score'])}, evidence={baseline['evidence_status']})",
        f"- Incident: `{diff_data.get('run_b', '')}` ({incident.get('verdict', 'unknown')}, score={_display(incident['dos_score'])}, evidence={incident['evidence_status']})",
        "",
        "| Metric | Delta |",
        "| --- | ---: |",
    ]
    for key in sorted(deltas):
        lines.append(f"| `{key}` | {_display(deltas[key])} |")

    lines.append("")
    lines.append(f"- Comparison: {diff_data['comparison_status']}")
    if diff_data["incomplete_logs"]:
        lines.append("- Skipped comparisons for partially parsed logs: " +
                     ", ".join(diff_data["incomplete_logs"]))
    if deltas["dos_score"] is None:
        lines.append("- Score delta unavailable: the runs lack matching usable evidence.")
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

    out_dir = Path(args.out)
    summary_path = out_dir / "summary.json"
    report_path = out_dir / "report.md"

    inputs = [
        Path(name) for name in (args.access, args.error, args.conf, args.pcap_summary) if name
    ]
    _check_outputs(inputs, [summary_path, report_path], args.force)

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

    quality = _assess_evidence(summary["artifacts"])
    summary["data_quality"] = quality
    status = quality["evidence_status"]
    eligible_artifacts, correlation = _score_evidence(summary["artifacts"], quality)
    score = correlation["dos_score"]
    score_text = "N/A" if score is None else f"{score}/100"
    summary["correlation"] = correlation

    top_n = max(1, int(getattr(args, "top_n", 5)))
    top_offenders = _collect_top_offenders(eligible_artifacts, top_n=top_n)
    summary["top_offenders"] = top_offenders

    unparsed_errors = summary["artifacts"].get("error_log", {}).get("unparsed_sample", [])
    unparsed_access = summary["artifacts"].get("access_log", {}).get("unparsed_sample", [])
    summary["unparsed_error_lines"] = unparsed_errors
    summary["unparsed_access_lines"] = unparsed_access

    access_info = summary["artifacts"].get("access_log", {})
    error_info = summary["artifacts"].get("error_log", {})
    pcap_sum = summary["artifacts"].get("pcap_summary", {})
    pcap_fmt = (pcap_sum.get("pcap") or {}).get("format")

    report_lines = [
        f"# webfx Triage Summary (v{__version__})",
        f"- Maintainer: {__author__}",
        f"- Evidence status: **{status}**",
        *[f"- Warning: {warning}" for warning in quality["warnings"]],
        *[f"- {name} coverage: {_display(info['coverage_pct'])}" +
          ("%" if info["coverage_pct"] is not None else "")
          for name, info in quality["logs"].items()],
        f"- Verdict: **{correlation['verdict']}** (score: {score_text})",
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
    if pcap_fmt == "pcapng":
        report_lines.append("- Warning: PCAP format is `pcapng`; packet rate telemetry was skipped in triage.")
    report_lines.append("")
    report_lines.extend(_render_top_offenders_markdown(top_offenders, top_n=top_n))
    out_dir.mkdir(parents=True, exist_ok=True)
    _write_output(summary_path, json.dumps(summary, indent=2) + "\n", args.force)
    _write_output(report_path, "\n".join(report_lines) + "\n", args.force)

    print(f"Analysis complete -> {summary_path} [{correlation['verdict']}, score={score_text}, evidence={status}]")
    return 0


def _observable_signals(artifacts: dict[str, Any], quality: dict[str, Any]) -> set[str]:
    """Return rules we can evaluate, whether or not they fired."""
    if quality["evidence_status"] == "insufficient_evidence":
        return set()
    sources = set(quality["usable_sources"])
    rules = set()
    if "access_log" in sources:
        rules.update(("high_http_request_volume", "concentrated_source_ip", "elevated_http_5xx"))
    if "error_log" in sources:
        rules.add("elevated_error_log_entries")

    # Inspect original measurements for compatibility with older zero-filled summaries.
    stats = artifacts.get("pcap_summary", {})
    buckets = stats.get("buckets") or []
    sockets = [b.get("sockets") or {} for b in buckets]
    captures = [b.get("pcap") or {} for b in buckets]
    if not buckets:
        sockets = [(stats.get("socket_statistics") or {}).get("tcp") or {}]
        captures = [stats.get("pcap") or {}]
    if "sockets" in sources:
        for field, signal in (
            ("estab", "high_established_tcp_sockets"),
            ("time_wait", "elevated_time_wait_sockets"),
            ("syn_recv", "elevated_syn_recv_sockets"),
        ):
            if any(row.get(field) is not None for row in sockets):
                rules.add(signal)
    if "pcap" in sources:
        if any(row.get("syn_rate_per_sec") is not None for row in captures):
            rules.add("elevated_syn_rate")
        if buckets and any(row.get("packets") is not None for row in captures):
            rules.add("high_packet_rate")
    return rules


def _timeout_fields(artifacts: dict[str, Any]) -> set[str]:
    directives = artifacts.get("apache_conf", {}).get("directives", {})
    fields = set()
    for name in ("Timeout", "KeepAliveTimeout"):
        try:
            float(directives.get(name))
        except (TypeError, ValueError):
            continue
        fields.add(name)
    return fields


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


def _diff_run(data: dict[str, Any]):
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
    if "apache_conf" in artifacts:
        config = artifacts["apache_conf"]
        if (not isinstance(config["directives"], dict)
                or not isinstance(config["risk_flags"], list)
                or not all(isinstance(x, str) for x in config["risk_flags"])):
            raise ValueError("Invalid Apache configuration summary.")
    quality = _assess_evidence(artifacts)
    # Older summaries omit data_quality. Never trust supplied eligibility blindly.
    if "data_quality" in data:
        saved = data["data_quality"]
        if not isinstance(saved, dict) or any(
            json.dumps(saved[k], sort_keys=True) != json.dumps(quality[k], sort_keys=True)
            for k in ("evidence_status", "usable_sources", "logs", "minimum_log_coverage_pct")
        ):
            raise ValueError("Evidence quality does not match the recorded artifacts.")
    status = quality["evidence_status"]
    score = corr["dos_score"]
    signals = corr["signals"]
    _, expected = _score_evidence(artifacts, quality)
    if ((score is not None and type(score) is not int) or score != expected["dos_score"]
            or corr["verdict"] != expected["verdict"] or not isinstance(signals, list)
            or not all(isinstance(x, str) for x in signals)
            or sorted(signals) != sorted(expected["signals"])):
        raise ValueError("Inconsistent score, verdict or signals. Regenerate the summary.")
    rules = _observable_signals(artifacts, quality)
    fields = _timeout_fields(artifacts)
    if status == "insufficient_evidence" or score is None or not rules:
        status, score, signals, rules, fields = "insufficient_evidence", None, [], set(), set()
    access = artifacts.get("access_log", {})
    error = artifacts.get("error_log", {})
    metrics = {
        "evidence_status": status,
        "access_total_lines": access.get("total_lines"),
        "access_parsed_requests": access.get("parsed_requests"),
        "error_total_lines": error.get("total_lines"),
        "dos_score": score,
        "verdict": corr.get("verdict", "unknown") if score is not None else "insufficient evidence",
    }
    incomplete = {name for name, info in quality["logs"].items()
                  if info["eligible_for_scoring"] and info["unparsed_lines"]}
    return metrics, rules, fields, set(signals), incomplete


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _invalid_number(token):
    raise ValueError(f"Non-finite JSON value: {token}")


def _load_run(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_fields,
                          parse_constant=_invalid_number)
        if not isinstance(data, dict):
            raise ValueError("Expected a summary object.")
        return _diff_run(data)
    except (KeyError, AttributeError, TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise ValueError(f"Invalid summary {path}: {exc}") from exc


def cmd_diff(args: argparse.Namespace) -> int:
    run_a = Path(args.run_a)
    run_b = Path(args.run_b)
    sum_a_path = run_a / "summary.json"
    sum_b_path = run_b / "summary.json"

    if not sum_a_path.is_file() or not sum_b_path.is_file():
        print("Error: both --run-a and --run-b must contain summary.json.", file=sys.stderr)
        return 1

    a, rules_a, fields_a, sig_a, missing_a = _load_run(sum_a_path)
    b, rules_b, fields_b, sig_b, missing_b = _load_run(sum_b_path)
    shared = rules_a & rules_b
    # A skipped line on either side can hide a threshold crossing.
    incomplete = missing_a | missing_b
    if "access_log" in incomplete:
        shared.difference_update(("high_http_request_volume", "concentrated_source_ip",
                                  "elevated_http_5xx"))
    if "error_log" in incomplete:
        shared.discard("elevated_error_log_entries")
    # A configuration match alone cannot establish comparable traffic.
    comparable = bool(shared)
    if comparable and fields_a and fields_a == fields_b:
        shared.add("slow_read_vulnerable_timeout_config")
    changed = sig_a ^ sig_b
    excluded = sorted(changed - shared)
    same_basis = (comparable and not incomplete and rules_a == rules_b and fields_a == fields_b
                  and not (sig_a | sig_b) - shared)
    status = "comparable" if same_basis else "partial" if comparable else "not_comparable"

    def delta(key: str, rule: str) -> int | None:
        if rule not in shared or a[key] is None or b[key] is None:
            return None
        return b[key] - a[key]

    diff_data = {
        "tool": "webfx",
        "version": __version__,
        "maintainer": __author__,
        "run_a": str(run_a),
        "run_b": str(run_b),
        "baseline": a,
        "incident": b,
        "comparison_status": status,
        "incomplete_logs": sorted(incomplete),
        "comparable_signals": sorted(shared) if comparable else [],
        "unassessable_signals": excluded,
        "deltas": {
            "access_total_lines": delta("access_total_lines", "high_http_request_volume"),
            "access_parsed_requests": delta("access_parsed_requests", "high_http_request_volume"),
            "error_total_lines": delta("error_total_lines", "elevated_error_log_entries"),
            "dos_score": b["dos_score"] - a["dos_score"] if same_basis else None,
        },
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
    --ss PATH               Path to ss -s output file
    --pcap PATH             Path to captured .pcap / .pcapng file
    --out PATH              Output path for stats.json (required)
    --force                 Replace existing output file (never an input)

  analyze
    --access PATH           Path to Apache access.log
    --error PATH            Path to Apache error.log
    --conf PATH             Path to Apache apache2.conf
    --pcap-summary PATH     Path to stats.json produced by import-stats
    --out DIR               Output directory for analysis artifacts (required)
    --force                 Replace summary.json / report.md (never inputs)
    --top-n N               Number of top offenders to include in report/summary (default: 5)

  diff
    --run-a DIR             Baseline run directory containing summary.json (required)
    --run-b DIR             Incident run directory containing summary.json (required)
    --format {{json,md}}      Output format for diff (default: json)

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
    p_import.add_argument("--force", action="store_true", help="Replace existing output file (never an input)")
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
    p_analyze.add_argument("--force", action="store_true", help="Replace existing analysis outputs (never inputs)")
    p_analyze.add_argument("--top-n", type=int, default=5, help="Number of top offenders in report/summary (default: 5)")
    p_analyze.set_defaults(func=cmd_analyze)

    p_diff = subparsers.add_parser(
        "diff",
        help="Compare baseline vs incident runs including DoS score and signals",
    )
    p_diff.add_argument("--run-a", required=True, help="Baseline run directory containing summary.json")
    p_diff.add_argument("--run-b", required=True, help="Incident run directory containing summary.json")
    p_diff.add_argument("--format", choices=["json", "md"], default="json", help="Diff output format (default: json)")
    p_diff.set_defaults(func=cmd_diff)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, OSError, EOFError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())