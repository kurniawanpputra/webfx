# webfx

Read-only Linux incident triage CLI for correlating Apache HTTP artifacts (`access.log`, `error.log`, `apache2.conf`) with network capture and socket snapshots. Zero external dependencies (Python standard library only) with deterministic, reproducible scoring.

Maintained by **Kurniawan Pratama Putra**.

## What's New in v1.1.2

**Evidence Integrity & Forensic Reliability** — a maintenance release focused on preventing misleading comparisons, preserving source evidence, and validating capture inputs without changing the existing CLI workflow.

- **Evidence-aware comparisons:** `diff` no longer treats unavailable evidence as proof that a signal has resolved. Comparisons report `comparable`, `partial`, or `not_comparable`, with `unassessable_signals` and unavailable deltas represented explicitly.
- **Partial-log comparison safety:** Even one skipped nonblank log record prevents comparison of signals dependent on that log and suppresses the overall score delta. Independent comparable signals remain available.
- **Missing telemetry:** Unobserved socket and packet measurements remain `null` in JSON and `N/A` in Markdown instead of being treated as measured zero.
- **Input-output collision protection:** Rejects output paths that alias input evidence, including symbolic and hard links, even with `--force`. Forced output replacement uses atomic file replacement.
- **Capture validation:** Rejects malformed, empty or structurally incomplete classic PCAP and PCAPNG inputs before replacing outputs. Valid snaplen-limited packet records remain supported.
- **Comparison summary validation:** Rejects malformed or inconsistent run summaries instead of silently producing misleading comparisons. Regenerate incompatible older summaries from original evidence when necessary.
- **PCAP compatibility:** Corrects recognition of big-endian nanosecond classic PCAP captures.
- **Regression coverage:** Expanded from 55 to 164 passing tests in the release candidate, retaining the original four test modules.

## Features

- **Log triage (plain & rotated `.gz`):** Parses Apache `access.log` and `error.log` (including `.gz`) and records unparsed line samples.
- **Evidence integrity & coverage gating:** Rejects zero-evidence `analyze` runs, requires at least one source in `import-stats` with input-derived `source_type` and `collector_tool` metadata, excludes logs below 50% nonblank parse coverage from scoring and rankings, normalizes `null` socket/PCAP sections, and guards `diff` comparisons involving `insufficient_evidence` runs.
- **Top-N offender summary (`--top-n`):** Highlights the top source IPs, request paths, and `error.log` levels during `analyze`, stored additively under `top_offenders` in `summary.json` and rendered as Markdown tables in `report.md` (default: `5`; access log IPs/paths capped at `10`).
- **Decoupled DoS scoring:** Tracks HTTP `5xx` counts (`elevated_http_5xx`) separately from `error.log` error entries (`elevated_error_log_entries`), alongside socket and PCAP telemetry.
- **Socket & PCAP correlation:** Merges `ss -s` summaries (`estab`, `timewait`, `synrecv` when reported) and classic `.pcap` rates into `stats.json` with SHA-256 source hashing.
- **Safe forensic outputs:** Reads source evidence without modifying it; blocks existing output overwrites unless `--force` is passed, and rejects input-output collisions regardless of `--force`.
- **Run comparison (`--format json|md`):** Compares baseline vs. incident runs via `webfx diff` to report comparable score deltas, `new_signals`, `resolved_signals`, `unassessable_signals`, and comparison status in JSON (default) or Markdown table format (`--format md`).

## Installation

Requires Python 3.9 or later on Linux. No third-party runtime Python dependencies are required.

**Ubuntu / Debian prerequisites:** If `./install.sh` fails while creating `/opt/webfx-venv` (`ensurepip`) or building package metadata (`bdist_wheel`), install the venv package and `pip` first:

```bash
sudo apt update && sudo apt install -y python3-venv python3-pip
```

```bash
git clone https://github.com/kurniawanpputra/webfx.git
cd webfx
./install.sh
webfx -v
webfx -h
```

## Uninstallation

```bash
./uninstall.sh
```

## Usage Workflow

```bash
mkdir -p evidence_baseline evidence_incident runs/baseline runs/incident
webfx import-stats --ss evidence_baseline/socket_statistics.txt --pcap evidence_baseline/baseline.pcap --out evidence_baseline/stats.json
webfx analyze --access evidence_baseline/access.log --error evidence_baseline/error.log --conf evidence_baseline/apache2.conf --pcap-summary evidence_baseline/stats.json --out runs/baseline --top-n 5
webfx import-stats --ss evidence_incident/socket_statistics.txt --pcap evidence_incident/incident.pcap --out evidence_incident/stats.json
webfx analyze --access evidence_incident/access.log --error evidence_incident/error.log --conf evidence_incident/apache2.conf --pcap-summary evidence_incident/stats.json --out runs/incident --top-n 5
webfx diff --run-a runs/baseline --run-b runs/incident
webfx diff --run-a runs/baseline --run-b runs/incident --format md
```

Add `--force` to `import-stats` or `analyze` when intentionally overwriting existing outputs. This never authorizes overwriting source evidence.

### Interpreting results

- `stats.json`: imported network/socket telemetry and source hashing metadata.
- `summary.json`: structured artifacts, evidence quality, heuristic DoS score, signals and offender rankings.
- `report.md`: human-readable triage summary.
- `diff`: baseline/incident comparison in JSON or Markdown. A `null` delta means it cannot be reliably assessed, not that there was no change. `unassessable_signals` are not confirmed resolved or newly detected.

Check evidence coverage and warnings before interpreting any score. A standalone `analyze` run may still score partially parsed logs that meet the 50% coverage threshold; `diff` applies stricter comparison rules. A low score is not proof that an attack did not occur.

## Development & Tests

Run the regression suite from the repository root with `pytest` installed (development dependency only):

```bash
PYTHONPATH=src python3 -m pytest -v tests/
```

The v1.1.2 merged candidate passed **164/164 regression tests** across `test_cli.py`, `test_evidence_quality.py`, `test_log_coverage.py`, and `test_socket_summary.py`. Passing tests do not establish production detection accuracy or guarantee the absence of defects.

## Limitations

- **Scope & validation:** Designed for rapid lab and incident triage, not formally validated for evidentiary or court use. Read-only by design (no mitigation or full payload reconstruction).
- **Heuristic correlation:** DoS scoring highlights patterns without time-bucketed burst correlation; confirming a Layer 4 SYN flood vs. a Layer 7 HTTP DoS still requires inspecting raw packet flags (`SYN`/`ACK`) and live socket states (`SYN-RECV`).
- **Telemetry & format gaps:** `pcapng` captures are flagged with a warning in `report.md` and skip packet/SYN rate bucketing (convert to classic `.pcap` if needed). `synrecv` visibility depends on kernel/`ss -s` formatting (omitted measurements remain `null` / `N/A`), and reverse proxies/CDNs or sub-second spikes may not be fully visible in logs and snapshots.

- **Capture validation limits:** Structural validation cannot detect missing whole records at valid file boundaries or establish capture authenticity. PCAPNG remains metadata-only; classic PCAP packet/SYN telemetry has protocol and link-layer limitations.
- **Known outstanding issues:** Empty or invalid socket summaries, nonpositive `--top-n` values, Apache directive case sensitivity, and rounding near the source-IP concentration threshold remain areas for future fixes.
- **Comparison limits:** Comparable evidence types do not establish identical collection periods, capture completeness or equivalent network conditions. Source hashes support integrity checks but do not establish chain of custody or authenticity on their own.

## License

MIT — see [LICENSE.md](LICENSE.md).

## Releases & Feedback

- Releases: [GitHub Releases](https://github.com/kurniawanpputra/webfx/releases)
- Issues / Feedback: [GitHub Issues](https://github.com/kurniawanpputra/webfx/issues)