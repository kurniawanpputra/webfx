"""Command line entry point: import-stats and analyze."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import zlib
from pathlib import Path
from typing import Any

from . import __author__, __version__
from . import correlation as rules
from .capture import inspect_pcap
from .compare import cmd_diff
from .evidence import assess_evidence, collect_top_offenders, parse_conf, parse_ss_summary, usable_logs
from .files import (
    InputRecord,
    check_outputs,
    finite,
    invalid_number,
    read_text,
    unique_fields,
    utc_now,
    write_output,
)
from .report import format_report, reading_notes
from .runs import MAX_UNPARSED_PCT, baseline_record
from .timeline import parse_log, parse_offset


def cmd_import_stats(args: argparse.Namespace) -> int:
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "timezone": "UTC",
        "tool": "webfx",
        "version": __version__,
        "maintainer": __author__,
        "imported_at_utc": utc_now(),
        "inputs": [],
        "source_sha256": None,
        "buckets": [],
    }

    hashes: list[str] = []
    records: list[InputRecord] = []
    ss_data: dict[str, Any] | None = None
    pcap_data: dict[str, Any] | None = None

    if args.ss:
        ss_path = Path(args.ss)
        if not ss_path.is_file():
            print(f"Error: ss file not found: {ss_path}", file=sys.stderr)
            return 1
        records.append(InputRecord("ss", ss_path))
        hashes.append(f"ss:{records[-1].data['sha256']}")
        ss_data = parse_ss_summary(ss_path)
        payload["socket_statistics"] = ss_data

    if args.pcap:
        pcap_path = Path(args.pcap)
        if not pcap_path.is_file():
            print(f"Error: pcap file not found: {pcap_path}", file=sys.stderr)
            return 1
        records.append(InputRecord("pcap", pcap_path))
        hashes.append(f"pcap:{records[-1].data['sha256']}")
        pcap_data = inspect_pcap(pcap_path)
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
    check_outputs(inputs, [out_path], args.force)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    write_output(out_path, json.dumps(payload, indent=2) + "\n", args.force)
    print(f"Wrote stats summary -> {out_path}")
    return 0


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
    check_outputs(inputs + ([baseline_path] if baseline_path else []), [summary_path, report_path], args.force)

    summary: dict[str, Any] = {
        "tool": "webfx",
        "version": __version__,
        "maintainer": __author__,
        "analyzed_at_utc": utc_now(),
        "inputs": [],
        "artifacts": {},
    }
    records: list[InputRecord] = []

    summary["top_n"] = top_n
    summary["log_timezone"] = args.log_timezone
    # Read error peers first to retain same-minute access counts for these peers.
    artifacts = summary["artifacts"]
    baseline, known_networks = baseline_record(baseline_path) if baseline_path else (None, None)
    for name, values in (("error_log", args.error), ("access_log", args.access)):
        if values:
            paths = [Path(value) for value in values]
            digests = set()
            for p in paths:
                if not p.is_file():
                    raise ValueError(f"{name} file not found: {p}")
                records.append(InputRecord(name, p))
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
        records.append(InputRecord("apache_conf", p))
        summary["artifacts"]["apache_conf"] = parse_conf(p)

    if args.pcap_summary:
        p = Path(args.pcap_summary)
        if not p.is_file():
            print(f"Error: pcap summary not found: {p}", file=sys.stderr)
            return 1
        records.append(InputRecord("pcap_summary", p))
        summary["artifacts"]["pcap_summary"] = json.loads(
            read_text(p), object_pairs_hook=unique_fields, parse_constant=invalid_number, parse_float=finite
        )

    summary["inputs"] = [record.finish() for record in records]
    summary["baseline"] = baseline
    quality = assess_evidence(summary["artifacts"])
    summary["data_quality"] = quality
    usable = usable_logs(artifacts, quality)
    correlation, timeline = rules.correlate(usable, quality["usable_sources"], top_n,
                                            baseline["metrics"] if baseline else None, quality["unassessed_sources"])
    summary["timeline"] = timeline
    summary["correlation"] = correlation
    summary["reading_notes"] = reading_notes(correlation, timeline)
    summary["top_offenders"] = collect_top_offenders(usable, top_n=top_n)
    summary["unparsed_error_lines"] = artifacts.get("error_log", {}).get("unparsed_sample", [])
    summary["unparsed_access_lines"] = artifacts.get("access_log", {}).get("unparsed_sample", [])

    out_dir.mkdir(parents=True, exist_ok=True)
    summary_text = json.dumps(summary, indent=2) + "\n"
    write_output(summary_path, summary_text, args.force)
    write_output(report_path, format_report(summary), args.force)

    score = "N/A" if correlation["dos_score"] is None else f"{correlation['dos_score']}/100"
    print(f"Analysis complete -> {summary_path} [{correlation['verdict']}, score={score}, "
          f"evidence={quality['evidence_status']}]")
    print(f"summary.json SHA-256: {hashlib.sha256(summary_text.encode('utf-8')).hexdigest()}")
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
                    "Both must come from releases with the same scoring policy.",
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
