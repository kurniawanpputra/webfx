# webfx

Read-only Linux incident triage CLI for correlating Apache HTTP artifacts (`access.log`, `error.log`, `apache2.conf`) with network capture and socket snapshots. Zero external dependencies (Python standard library only) with deterministic, reproducible scoring.

Maintained by **Kurniawan Pratama Putra**.

## Features (v1.1.1)

- **Log triage (plain & rotated `.gz`):** Parses Apache `access.log` and `error.log` (including `.gz`) and records unparsed line samples.
- **Evidence integrity & coverage gating:** Rejects zero-evidence `analyze` runs, requires at least one source in `import-stats` with input-derived `source_type` and `collector_tool` metadata, excludes logs below 50% nonblank parse coverage from scoring and rankings, normalizes `null` socket/PCAP sections, and guards `diff` comparisons involving `insufficient_evidence` runs.
- **Top-N offender summary (`--top-n`):** Highlights the top source IPs, request paths, and `error.log` levels during `analyze`, stored additively under `top_offenders` in `summary.json` and rendered as Markdown tables in `report.md` (default: `5`; access log IPs/paths capped at `10`).
- **Decoupled DoS scoring:** Tracks HTTP `5xx` counts (`elevated_http_5xx`) separately from `error.log` error entries (`elevated_error_log_entries`), alongside socket and PCAP telemetry.
- **Socket & PCAP correlation:** Merges `ss -s` summaries (`estab`, `timewait`, `synrecv` when reported) and classic `.pcap` rates into `stats.json` with SHA-256 source hashing.
- **Safe forensic outputs:** Leaves evidence untouched and blocks accidental overwrites on `import-stats` and `analyze` unless `--force` is passed.
- **Run comparison (`--format json|md`):** Compares baseline vs. incident runs via `webfx diff` to report score deltas, `new_signals`, and `resolved_signals` in JSON (default) or Markdown table format (`--format md`).

## Installation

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

Add `--force` to `import-stats` or `analyze` when intentionally overwriting existing outputs.

## Development & Tests

Run the smoke test suite from the repository root:

```bash
PYTHONPATH=src pytest -v tests/test_cli.py
```

## Limitations

- **Scope & validation:** Designed for rapid lab and incident triage, not formally validated for evidentiary or court use. Read-only by design (no mitigation or full payload reconstruction).
- **Heuristic correlation:** DoS scoring highlights patterns without time-bucketed burst correlation; confirming a Layer 4 SYN flood vs. a Layer 7 HTTP DoS still requires inspecting raw packet flags (`SYN`/`ACK`) and live socket states (`SYN-RECV`).
- **Telemetry & format gaps:** `pcapng` captures are flagged with a warning in `report.md` and skip packet/SYN rate bucketing (convert to classic `.pcap` if needed). `synrecv` visibility depends on kernel/`ss -s` formatting (omitted fields default to `None` / `0`), and reverse proxies/CDNs or sub-second spikes may not be fully visible in logs and snapshots.

## Releases & Feedback

- Releases: [GitHub Releases](https://github.com/kurniawanpputra/webfx/releases)
- Issues / Feedback: [GitHub Issues](https://github.com/kurniawanpputra/webfx/issues)