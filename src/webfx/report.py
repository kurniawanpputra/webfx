"""Markdown reports and the cautions that go with a score."""

from __future__ import annotations

from typing import Any

from . import __author__, __version__
from . import correlation as rules


def display(value: Any) -> str:
    return "N/A" if value is None else str(value)


def _cell(value):
    """Keep evidence text from breaking the table or hiding control characters."""
    text = str(value).replace("`", "%60").replace("|", "%7C")
    return "".join(c if c.isprintable() else "\N{REPLACEMENT CHARACTER}" for c in text)


def reading_notes(corr, timeline=None):
    """Plain-language cautions about what the score cannot settle."""
    notes = []
    points = corr["score_points"]
    if rules.VOLUME in points and (points.get(rules.FIVE_XX) or points.get(rules.CAPACITY)):
        notes.append("Heavy traffic coincided with server failures. This could be an attack, or legitimate "
                     "visitors overloading the server. The logs alone cannot settle which.")
    if (corr["dos_score"] or 0) >= 70:
        notes.append("Strong means that the evidence is serious. It does not show that the activity was malicious.")
    if corr["crawler"]:
        limited = corr["dos_score"] == rules.UNCORROBORATED_MAX
        notes.append(f"Most requests in the scored minute claim to be {corr['crawler']}. This can be a routine crawl"
                     + (f", so the score was held at {rules.UNCORROBORATED_MAX}" if limited else "")
                     + ". Anyone can copy a crawler's name. "
                       "Check the addresses with the method its operator publishes.")
    if corr.get("withheld_score") is not None:
        notes.append(f"No score is given because {', '.join(corr['unassessed_sources'])} could not be assessed in full."
                     f" The rest scored {corr['withheld_score']}/100, but the missing part could hold the attack.")
    if (timeline and timeline["peak_rps"] is not None and not corr["compared_with_baseline"]
            and (corr["dos_score"] or 0) < 70):
        notes.append("No baseline was used, so this score can miss an attack that is large for this server but small "
                     "in absolute terms. If this is the incident, analyze a normal day and pass it with --baseline.")
    if timeline and not {rules.HTTP_TIMEOUT, rules.REQ_TIMEOUT}.intersection(corr["signals"]):
        cutoff = rules.TIMEOUT_THRESHOLD
        for field, label in (("http_408", "HTTP 408 responses"), ("ah01382", "AH01382 timeouts")):
            peak = max((w[field] or 0 for w in timeline["windows"]), default=0)
            if cutoff / 2 <= peak < cutoff:
                notes.append(f"One minute had {peak} {label}, just under the cutoff of {cutoff}, so they earned no "
                             "points. A small slow HTTP attack can look like this.")
    return notes


def _provenance_markdown(summary):
    lines = ["", "## Evidence record", "",
             f"Analyzed at {summary['analyzed_at_utc']} (UTC, this computer's clock).", "",
             "| Input | File | Bytes | SHA-256 |", "| --- | --- | ---: | --- |"]
    stats = summary["artifacts"].get("pcap_summary", {})
    rows = summary["inputs"] + [
        {**row, "role": f"{row.get('role')} (hashed at import)"}
        for row in (stats.get("inputs") or []) if isinstance(row, dict)
    ]
    for row in rows:
        lines.append(f"| {_cell(row['role'])} | `{_cell(row.get('file'))}` | {_cell(display(row.get('size_bytes')))} | "
                     f"`{_cell(display(row.get('sha256')))}` |")
    lines.extend(f"- Warning: {row['role']} changed while it was read. Its hash may not match the analyzed data."
                 for row in rows if row.get("changed_during_analysis"))
    return lines + [""]


def _baseline_markdown(baseline, corr):
    if not baseline:
        return ["- Baseline: none. Points use absolute volume, which cannot separate an attack from a busy site."]
    lines = [f"- Baseline: `{_cell(baseline['run'])}` (score {display(baseline['dos_score'])})"]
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
             f"- Peak requests per second: {display(timeline['peak_rps'])}",
             f"- Peak requests per minute: {display(timeline['peak_requests_per_minute'])}",
             f"- Burst minutes: {display(timeline['burst_minutes'])}",
             f"- Sustained traffic minutes: {display(timeline['sustained_minutes'])}",
             f"- Minutes with possible slow HTTP activity: {display(timeline['slow_http_minutes'])}",
             f"- HTTP 408 responses: {display(timeline['http_408'])}",
             f"- AH01382 events: {display(timeline['ah01382'])} "
             f"(header: {display(timeline['header_timeouts'])}, body: {display(timeline['body_timeouts'])})",
             f"- Peak timeout observations/min (larger of the two counts): "
             f"{display(timeline['peak_timeouts_per_minute'])}",
             f"- Apache capacity events (MaxRequestWorkers or full scoreboard): {display(timeline['capacity_events'])}",
             f"- Apache near-capacity events (AH10159): {display(timeline['near_capacity_events'])}",
             f"- Entries at crit, alert or emerg level: {display(timeline['critical_entries'])}"]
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
            lines.append(f"| {w['clock']} {display(w['start'])} | {', '.join(w['sources'])} | "
                         f"{display(w['peak_rps'])} | {display(w['http_408'])} | "
                         f"{display(w['ah01382'])} | {w['activity_score']} |")
        lines.append("")
        for w in hits[:limit]:
            details = w["patterns"] + list(w["points"])
            if w["top_ip"]:
                details.append(f"top peer `{w['top_ip']}` ({w['top_ip_requests']}/{w['requests']})")
            lines.append(f"- {w['clock']} {display(w['start'])} — {', '.join(details)}")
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
                  f"- Selected observation: {display(corr['score_basis'])}"])
    for name, explanation in corr["explanations"].items():
        points = corr["score_points"].get(name)
        label = f"+{points}" if points else "no extra points"
        lines.append(f"- `{name}` ({label}) — {explanation}{_measured(corr['score_details'].get(name))}")
    if corr["score_limited"] and corr["dos_score"] == rules.UNCORROBORATED_MAX:
        lines.append(f"- Limited to {rules.UNCORROBORATED_MAX}: the traffic claims to be a known crawler and shows no "
                     "sign of server distress." if corr["crawler"] and corr["compared_with_baseline"] else
                     f"- Limited to {rules.UNCORROBORATED_MAX}: heavy traffic without a baseline or a sign of server "
                     "distress cannot be rated strong. Supply --baseline.")
    lines.append("")
    return lines


def _top_offenders_markdown(offenders: dict[str, list[dict[str, Any]]], top_n: int) -> list[str]:
    lines = [f"## Top {top_n} Offenders"]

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


def _network_markdown(peaks, capture, sources):
    lines = []
    if "sockets" in sources:
        lines.append(f"- Peak TCP established: {display(peaks['max_established_tcp'])} | "
                     f"TIME_WAIT: {display(peaks['max_time_wait_tcp'])} | "
                     f"SYN_RECV: {display(peaks['max_syn_recv_tcp'])}")
    if "pcap" in sources:
        lines.append(f"- Peak SYN rate/sec: {display(peaks['peak_syn_rate_per_sec'])} | "
                     f"Peak pkt rate/sec: {display(peaks['peak_pkt_rate_per_sec'])}")
        if capture.get("syn_unclassified_pct") is not None:
            missed = capture.get("syn_unclassified_packets")
            lines.append(f"- Packets unreadable for SYN analysis: {capture['syn_unclassified_pct']}% "
                         f"({missed} of {capture.get('packets')})."
                         + (" The SYN rate counts readable packets only, so it is a minimum." if missed else ""))
    return lines


def format_report(summary: dict[str, Any]) -> str:
    """The full report.md for one analysis."""
    quality, corr, artifacts = summary["data_quality"], summary["correlation"], summary["artifacts"]
    access, error = artifacts.get("access_log", {}), artifacts.get("error_log", {})
    score = "N/A" if corr["dos_score"] is None else f"{corr['dos_score']}/100"
    lines = [
        f"# webfx Triage Summary (v{__version__})",
        f"- Maintainer: {__author__}",
        f"- Evidence status: **{quality['evidence_status']}**",
        *[f"- Warning: {_cell(warning)}" for warning in quality["warnings"]],
        *[f"- {name} coverage: {display(info['coverage_pct'])}" + ("%" if info["coverage_pct"] is not None else "")
          for name, info in quality["logs"].items()],
        f"- Verdict: **{corr['verdict']}** (score: {score})",
        *[f"- **Note:** {note}" for note in summary["reading_notes"]],
        f"- Scoring policy: `{corr['policy']}`",
        *_baseline_markdown(summary["baseline"], corr),
        f"- Offset for unzoned dates: `{summary['log_timezone'] or 'local to each log'}`",
        f"- Signals: {', '.join(corr['signals']) or 'none'}",
        f"- Access log lines: {display(access.get('total_lines'))} "
        f"(parsed requests: {display(access.get('parsed_requests'))})",
        f"- Error log lines: {display(error.get('total_lines'))} (unparsed: {display(error.get('unparsed_count'))})",
        *_network_markdown(corr["telemetry_peaks"], artifacts.get("pcap_summary", {}).get("pcap") or {},
                           quality["usable_sources"]),
        *_provenance_markdown(summary),
        *_timeline_markdown(summary["timeline"], corr, summary["top_n"]),
        *_top_offenders_markdown(summary["top_offenders"], summary["top_n"]),
    ]
    return "\n".join(lines) + "\n"


def _result_markdown(diff_data):
    """Lead with the incident judged against a baseline, or say why that is missing."""
    scored, report = diff_data["incident_against_baseline"], diff_data["incident_report"]
    lines = []
    if scored:
        lines.append(f"- Incident scored against this baseline: **{scored['verdict']}** "
                     f"(score: {scored['dos_score']}/100)")
        for name, detail in scored["score_details"].items():
            lines.append(f"  - `{name}` (+{scored['score_points'].get(name, 0)}):{_measured(detail)}")
    elif report:
        which = "this baseline" if report["used_run_a"] else f"a different baseline, `{_cell(report['baseline_run'])}`"
        score = "N/A" if report["dos_score"] is None else f"{report['dos_score']}/100"
        lines.append(f"- Incident scored against {which}, from its own report: **{report['verdict']}** "
                     f"(score: {score})")
    else:
        lines.append("- Incident not scored against this baseline, because the runs are not fully comparable. "
                     "Analyze the incident with `--baseline` for that score.")
    return lines + [f"- **Note:** {note}" for note in diff_data["reading_notes"]]


def _run_line(label, path, metrics):
    return (f"- {label}: `{_cell(path)}` ({metrics['verdict']}, score={display(metrics['dos_score'])}, "
            f"evidence={metrics['evidence_status']})")


def format_diff_markdown(diff_data: dict[str, Any]) -> str:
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
        _run_line("Baseline", diff_data["run_a"], baseline),
        _run_line("Incident", diff_data["run_b"], incident),
        "",
        "| Metric | Delta |",
        "| --- | ---: |",
    ]
    for key in sorted(deltas):
        lines.append(f"| `{key}` | {display(deltas[key])} |")

    lines.append("")
    if diff_data["temporal_deltas"]:
        lines.extend(["### Temporal changes", "", "| Metric | Delta |", "| --- | ---: |"])
        for key, value in diff_data["temporal_deltas"].items():
            lines.append(f"| `{key}` | {display(value)} |")
        lines.append("")
    lines.append(f"- Comparison: {diff_data['comparison_status']}")
    for warning in diff_data["comparison_notes"]:
        lines.append(f"- {warning}")
    if diff_data["incomplete_logs"]:
        lines.append("- Skipped comparisons for partially parsed logs: " +
                     ", ".join(diff_data["incomplete_logs"]))
    if deltas["dos_score"] is None:
        lines.append("- Change in the scores without a baseline is unavailable: "
                     "review evidence, timing and scoring policy.")
    if diff_data["unassessable_signals"]:
        skipped = ", ".join(f"`{s}`" for s in diff_data["unassessable_signals"])
        lines.append(f"- Cannot assess change: {skipped}")
    if new_signals is None:
        lines.append("- Signal comparison unavailable: no shared usable activity evidence.")
        return "\n".join(lines) + "\n"
    for label, names in (("New", new_signals), ("Resolved", resolved_signals)):
        lines.append(f"- {label} signals: " + (", ".join(f"`{name}`" for name in names) or "_none_"))
    return "\n".join(lines) + "\n"
