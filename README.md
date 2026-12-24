# webfx

Read-only Linux incident triage CLI for correlating Apache HTTP artifacts (`access.log`, `error.log`, `apache2.conf`) with network capture and socket snapshots.

Maintained by **Kurniawan Pratama Putra**.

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
webfx import-stats --ss evidence_baseline/sockets_statistics.txt --pcap evidence_baseline/baseline.pcap --out evidence_baseline/stats.json
webfx analyze --access evidence_baseline/access.log --error evidence_baseline/error.log --conf evidence_baseline/apache2.conf --pcap-summary evidence_baseline/stats.json --out runs/baseline
webfx import-stats --ss evidence_incident/sockets_statistics.txt --pcap evidence_incident/incident.pcap --out evidence_incident/stats.json
webfx analyze --access evidence_incident/access.log --error evidence_incident/error.log --conf evidence_incident/apache2.conf --pcap-summary evidence_incident/stats.json --out runs/incident
webfx diff --run-a runs/baseline --run-b runs/incident
```

## Limitations

- **Triage prototype:** Designed for quick lab and incident triage, not yet validated for formal evidentiary or court use.
- **Heuristic correlation:** DoS scoring helps highlight patterns, but confirming a Layer 4 SYN flood vs. a Layer 7 HTTP DoS still requires inspecting raw packet flags (`SYN`/`ACK`) and live socket states (`SYN-RECV`).
- **Log & snapshot scope:** Relies on Apache logs (`access.log`, `error.log`), `ss -s` snapshots, and PCAP telemetry, so reverse proxies/CDNs or brief sub-second spikes may not be fully visible.
- **Read-only by design:** Focuses on analysis and reporting rather than mitigation or full payload reconstruction.
