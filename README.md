# webfx

Read-only Linux incident triage CLI for correlating Apache HTTP artifacts (`access.log`, `error.log`, `apache2.conf`) with network capture and socket snapshots.

Maintained by **Kurniawan Pratama Putra**.

## Installation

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
webfx import-stats --ss evidence_baseline/sockets_statistics.txt --pcap evidence_baseline/baseline.pcap --out evidence_baseline/stats.json --force
webfx analyze --access evidence_baseline/access.log --error evidence_baseline/error.log --conf evidence_baseline/apache2.conf --pcap-summary evidence_baseline/stats.json --out runs/baseline --force
webfx diff --run-a runs/baseline --run-b runs/incident
```
