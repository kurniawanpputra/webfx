"""Load earlier runs and check them against their own evidence."""

from __future__ import annotations

import json
from dataclasses import dataclass
from dataclasses import field as dc_field
from pathlib import Path
from typing import Any

from . import __version__
from . import correlation as rules
from .evidence import assess_evidence, config_flags, parse_duration, usable_logs
from .files import finite, invalid_number, sha256_file, unique_fields
from .timeline import parse_offset, validate_minutes

# Share of unparsed log lines that diff accepts by default, in percent.
MAX_UNPARSED_PCT = 2.0


def _observable_signals(artifacts: dict[str, Any], quality: dict[str, Any]) -> set[str]:
    """Return rules we can evaluate, whether or not they fired."""
    if quality["evidence_status"] == "insufficient_evidence":
        return set()
    sources = set(quality["usable_sources"])
    observable: set[str] = set()
    if "access_log" in sources:
        observable.update((rules.VOLUME, rules.CONCENTRATION, rules.FIVE_XX))
    if "error_log" in sources:
        observable.add(rules.ERRORS)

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
            if parse_duration(directives.get(name)) is not None}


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
class Run:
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
    unassessed: set[str] = dc_field(default_factory=set)
    report: dict[str, Any] | None = None  # The run's own result, when it used --baseline.


def _same(saved, rebuilt):
    """Compare as JSON, so 1, 1.0 and true stay different."""
    return json.dumps(saved, sort_keys=True) == json.dumps(rebuilt, sort_keys=True)


def _diff_run(data: dict[str, Any]) -> Run:
    artifacts = data["artifacts"]
    corr = data["correlation"]
    known = {"access_log", "error_log", "apache_conf", "pcap_summary"}
    if (data.get("tool") != "webfx" or not isinstance(artifacts, dict)
            or not known.intersection(artifacts) or not isinstance(corr, dict)):
        raise ValueError("Expected a WebFX analysis summary.")
    if corr.get("policy") != rules.POLICY:
        raise ValueError(f"It uses scoring policy {corr.get('policy', 'aggregate-1.1.2')}, but webfx {__version__} "
                         f"uses {rules.POLICY}. Analyze the original evidence again with this version.")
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
    quality = assess_evidence(artifacts)
    # Rebuild eligibility, timeline and score from the evidence instead of trusting the file.
    saved = data["data_quality"]
    if not isinstance(saved, dict) or any(
        not _same(saved[k], quality[k])
        for k in ("evidence_status", "usable_sources", "unassessed_sources", "logs", "minimum_log_coverage_pct")
    ):
        raise ValueError("Evidence quality does not match the recorded artifacts.")
    limit = _count(data["top_n"])
    if not limit:
        raise ValueError("Invalid ranking limit.")
    if data["log_timezone"] is not None:
        parse_offset(data["log_timezone"])
        if any(row["start"] and not row["start"].endswith("Z")
               for name in ("access_log", "error_log")
               for row in artifacts.get(name, {}).get("minutes", [])):
            raise ValueError("Unnormalized times with a supplied log offset.")
    if config is not None and config_flags(config["directives"]) != config["risk_flags"]:
        raise ValueError("Configuration flags do not match directives.")

    eligible = usable_logs(artifacts, quality)
    sources, unassessed = quality["usable_sources"], quality["unassessed_sources"]
    observable = _observable_signals(artifacts, quality)
    missing_ips = set()
    for name, signals in (("access_log", rules.ACCESS_RULES), ("error_log", rules.ERROR_RULES)):
        if name in artifacts:
            validate_minutes(artifacts[name], name == "access_log")
        if name in eligible:
            observable.update(signals)
            if eligible[name]["missing_client_ips"]:
                missing_ips.add(name)
    saved_baseline = data["baseline"]
    normal = rules.validate_baseline(saved_baseline["metrics"]) if saved_baseline is not None else None
    expected, timeline = rules.correlate(eligible, sources, limit, normal, unassessed)
    if not _same(data["timeline"], timeline):
        raise ValueError("Timeline does not match observations.")
    if not _same(corr, expected):
        raise ValueError("Inconsistent score, verdict or signals. Regenerate the summary.")
    report = None
    if saved_baseline is not None:
        report = {**{k: corr[k] for k in ("dos_score", "verdict", "score_points", "signals", "crawler")},
                  "baseline_run": str(saved_baseline["run"])}
        # Judge both runs on the same basis. diff supplies its own baseline.
        corr, timeline = rules.correlate(eligible, sources, limit, None, unassessed)
    access = artifacts.get("access_log", {})
    metrics = {
        "evidence_status": quality["evidence_status"],
        "access_total_lines": access.get("total_lines"),
        "access_parsed_requests": access.get("parsed_requests"),
        "error_total_lines": artifacts.get("error_log", {}).get("total_lines"),
        "dos_score": corr["dos_score"],
        "verdict": corr["verdict"],
        "policy": corr["policy"],
    }
    return Run(
        metrics=metrics,
        observable=observable,
        timeout_fields=set() if quality["evidence_status"] == "insufficient_evidence" else _timeout_fields(artifacts),
        signals=set(corr["signals"]),
        incomplete_logs={name for name, info in quality["logs"].items()
                         if info["eligible_for_scoring"] and info["unparsed_lines"]},
        timeline=timeline,
        missing_ips=missing_ips,
        partial_network=_partial_network_rules(artifacts, sources),
        unparsed_pct=_unparsed_pct(quality),
        unparsed_lines={name: info["unparsed_lines"] for name, info in quality["logs"].items()},
        eligible=eligible,
        sources=sources,
        baseline_sha256=(saved_baseline or {}).get("summary_sha256"),
        unassessed=set(unassessed),
        report=report,
    )


def baseline_record(path: Path) -> tuple[dict[str, Any], frozenset[str] | None]:
    """Read the normal activity levels from an earlier run."""
    digest = sha256_file(path)
    run = load_run(path)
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
    if run.unassessed:
        notes.append(f"{', '.join(sorted(run.unassessed))} could not be assessed in full, so normal levels may be "
                     "understated.")
    for name, pct in run.unparsed_pct.items():
        if pct > MAX_UNPARSED_PCT:
            notes.append(f"{pct:.1f}% of {name} was not parsed, so normal levels may be understated.")
    return {"run": str(path.parent), "summary_sha256": digest, "dos_score": run.metrics["dos_score"],
            "notes": notes, "metrics": metrics}, frozenset(networks) or None


def load_run(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields,
                          parse_constant=invalid_number, parse_float=finite)
        if not isinstance(data, dict):
            raise ValueError("Expected a summary object.")
        return _diff_run(data)
    except (KeyError, IndexError, AttributeError, TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise ValueError(f"Invalid summary {path}: {exc}") from exc
