"""The diff command: compare a baseline run with an incident run."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __author__, __version__
from . import correlation as rules
from .files import sha256_file
from .report import format_diff_markdown, reading_notes
from .runs import MAX_UNPARSED_PCT, Run, load_run

AGAINST_FIELDS = ("dos_score", "verdict", "signals", "within_baseline", "score_basis", "score_points",
                  "score_details", "crawler")


def _too_many_unparsed(left: Run, right: Run, limit: float, notes: list[str]) -> set[str]:
    """Logs whose unparsed lines exceed the tolerance. Smaller gaps are only noted."""
    affected = left.incomplete_logs | right.incomplete_logs
    incomplete = {name for name in affected
                  if not left.unparsed_pct and not right.unparsed_pct
                  or max(run.unparsed_pct.get(name, 0) for run in (left, right)) > limit}
    for name in sorted(affected - incomplete):
        counts = ", ".join(f"{label} {run.unparsed_lines.get(name, 0)} ({run.unparsed_pct.get(name, 0):.2f}%)"
                           for label, run in (("baseline", left), ("incident", right)))
        notes.append(f"{name}: unparsed lines within the {limit:g}% tolerance and left out: {counts}.")
    return incomplete


def _shared_rules(left: Run, right: Run, incomplete: set[str], notes: list[str]) -> tuple[set[str], bool]:
    """Return the rules both runs can answer, and whether nothing at all stood in the way."""
    shared = left.observable & right.observable
    ta, tb = left.timeline, right.timeline
    missing_ips = left.missing_ips | right.missing_ips
    partial_network = left.partial_network | right.partial_network
    unassessed = left.unassessed | right.unassessed
    unaligned = set(ta.get("incomplete_sources", ())) | set(tb.get("incomplete_sources", ()))
    for name, dependent in (("access_log", rules.ACCESS_RULES), ("error_log", rules.ERROR_RULES)):
        clock_a, clock_b = (t.get("clocks", {}).get(name) for t in (ta, tb))
        if clock_a is not None and clock_b is not None and clock_a != clock_b:
            unaligned.add(name)
        if name in incomplete | unaligned | unassessed:
            shared.difference_update(dependent)
    if "pcap" in unaligned | unassessed:
        shared.difference_update(rules.PCAP_RULES)
    if unaligned:
        notes.append("Missing or incompatible timing for " + ", ".join(sorted(unaligned)) + ".")
    if unassessed:
        notes.append("Damaged, unreadable or untimed evidence in " + ", ".join(sorted(unassessed))
                     + ". Activity may be missing, so related signals are not compared.")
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
    if shared and left.timeout_fields and left.timeout_fields == right.timeout_fields:
        shared.add(rules.CONFIG)
    unhindered = not (incomplete or unaligned or unassessed or missing_ips or partial_network)
    return shared, unhindered


def _score_against_baseline(left: Run, right: Run, baseline_sha256: str) -> dict[str, Any] | None:
    """Judge the incident against run A, whatever baseline its own report used."""
    if not left.eligible:
        return None
    normal = rules.baseline_metrics(left.eligible, left.sources)
    if all(normal[name] is None for name in rules.BASELINE_FIELDS):
        return None
    incident = dict(right.eligible)
    if right.baseline_sha256 != baseline_sha256 and "access_log" in incident:
        # New networks were counted against another run, or not at all.
        log = incident["access_log"]
        minutes = [{**row, "new_network_requests": None} for row in log["minutes"]]
        incident["access_log"] = {**log, "minutes": minutes}
    scored, _ = rules.correlate(incident, right.sources, 1, normal)
    return {k: scored[k] for k in AGAINST_FIELDS}


def _delta(shared: set[str], rule: str, key: str, before: dict[str, Any], after: dict[str, Any]) -> Any:
    if rule not in shared or before.get(key) is None or after.get(key) is None:
        return None
    return after[key] - before[key]


def _temporal_deltas(left: Run, right: Run, shared: set[str]) -> dict[str, Any]:
    ta, tb = left.timeline, right.timeline
    if not ta and not tb:
        return {}
    result = {}
    for rule, keys in (
        (rules.VOLUME, ("peak_rps", "peak_requests_per_minute", "burst_minutes", "sustained_minutes", "http_408")),
        (rules.REQ_TIMEOUT, ("header_timeouts", "body_timeouts", "ah01382", "slow_http_minutes")),
    ):
        for key in keys:
            result[key] = _delta(shared, rule, key, ta, tb)
    measured = {rules.HTTP_TIMEOUT, rules.REQ_TIMEOUT} & (left.observable | right.observable)
    result["peak_timeouts_per_minute"] = (
        tb["peak_timeouts_per_minute"] - ta["peak_timeouts_per_minute"] if measured and measured <= shared else None)
    return result


def cmd_diff(args: argparse.Namespace) -> int:
    run_a, run_b = Path(args.run_a), Path(args.run_b)
    path_a, path_b = run_a / "summary.json", run_b / "summary.json"
    if not path_a.is_file() or not path_b.is_file():
        print("Error: both --run-a and --run-b must contain summary.json.", file=sys.stderr)
        return 1
    limit = getattr(args, "max_unparsed", MAX_UNPARSED_PCT)
    if not 0 <= limit <= 50:
        raise ValueError("--max-unparsed must be between 0 and 50.")

    left, right = load_run(path_a), load_run(path_b)
    sha_a, sha_b = sha256_file(path_a), sha256_file(path_b)
    a, b = left.metrics, right.metrics
    notes: list[str] = []
    incomplete = _too_many_unparsed(left, right, limit, notes)
    shared, unhindered = _shared_rules(left, right, incomplete, notes)
    comparable = bool(shared)
    same_basis = (comparable and unhindered and left.observable == right.observable
                  and left.timeout_fields == right.timeout_fields
                  and not (left.signals | right.signals) - shared)
    # Runs analyzed with different --baseline values are judged alike here: both
    # were rescored without one, and the incident is then scored against run A.
    against = _score_against_baseline(left, right, sha_a) if same_basis else None
    report = {**right.report, "used_run_a": right.baseline_sha256 == sha_a} if right.report else None
    result = {
        "tool": "webfx",
        "version": __version__,
        "maintainer": __author__,
        "run_a": str(run_a),
        "run_b": str(run_b),
        "run_a_summary_sha256": sha_a,
        "run_b_summary_sha256": sha_b,
        "baseline": a,
        "incident": b,
        "incident_against_baseline": against,
        "incident_report": report,
        "reading_notes": reading_notes(against or report) if against or report else [],
        "max_unparsed_pct": limit,
        "comparison_status": "comparable" if same_basis else "partial" if comparable else "not_comparable",
        "comparison_notes": notes,
        "incomplete_logs": sorted(incomplete),
        "comparable_signals": sorted(shared),
        "unassessable_signals": sorted((left.signals ^ right.signals) - shared),
        "deltas": {
            "access_total_lines": _delta(shared, rules.VOLUME, "access_total_lines", a, b),
            "access_parsed_requests": _delta(shared, rules.VOLUME, "access_parsed_requests", a, b),
            "error_total_lines": _delta(shared, rules.ERRORS, "error_total_lines", a, b),
            "dos_score": b["dos_score"] - a["dos_score"] if same_basis else None,
        },
        "temporal_deltas": _temporal_deltas(left, right, shared),
        "new_signals": sorted((right.signals - left.signals) & shared) if comparable else None,
        "resolved_signals": sorted((left.signals - right.signals) & shared) if comparable else None,
    }
    if getattr(args, "format", "json") == "md":
        print(format_diff_markdown(result), end="")
    else:
        print(json.dumps(result, indent=2))
    return 0
