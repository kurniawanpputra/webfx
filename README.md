# webfx

**Read-only Linux incident triage CLI**

WebFX helps you investigate possible denial-of-service (DoS) incidents on Apache servers. It reads logs, socket snapshots and packet captures, points to the minutes that matter, and shows what changed since normal traffic. It runs offline with the Python standard library.

> **The score is not proof.** Small, slow or well-disguised attacks can score low. A strong score means that something serious happened, not that it was malicious: legitimate visitors overloading a server can score strong too. Use the score to decide where to look, then review the logs.

## Install

Linux and Python 3.9 or later. On Debian or Ubuntu:

```bash
sudo apt update && sudo apt install -y git python3-venv python3-pip python3-setuptools python3-wheel
git clone https://github.com/kurniawanpputra/webfx.git
cd webfx
./install.sh
webfx -v
```

The installer works offline with the packages above. If your `python3` does not come from the distribution, it may download setuptools. To update, run `git pull && ./install.sh`. To remove it, run `./uninstall.sh`.

## Try it with sample evidence

The [examples](examples/) directory has an invented normal morning and an attack. Its README lists the commands and the result to expect.

## Quick start

Work on copies of the evidence, not on live files.

```bash
# 1. A normal day, at least a few hours including the usual peak
webfx analyze --access normal/access.log --error normal/error.log \
  --log-timezone +07:00 --out runs/baseline

# 2. The incident, scored against it
webfx analyze --access incident/access.log --error incident/error.log \
  --log-timezone +07:00 --baseline runs/baseline --out runs/incident

# 3. What changed
webfx diff --run-a runs/baseline --run-b runs/incident --format md
```

Read `runs/incident/report.md` first. `summary.json` holds the full data.

Set `--log-timezone` to the server's UTC offset at the time, or leave it out if unknown. No baseline? Step 2 works without `--baseline`, but the result is less reliable.

**Rotated logs:** repeat the option, for example `--access access.log.1 --access access.log.2.gz`.

**Network evidence:** import it, then add `--pcap-summary incident/stats.json` to `analyze`.

```bash
webfx import-stats --ss incident/ss.txt --pcap incident/capture.pcap --out incident/stats.json
```

`ss.txt` is the saved output of `ss -s`. Run `webfx -h` for all options.

## What it reads

| Evidence | Formats |
| --- | --- |
| Access log | Common, combined and Debian `vhost:port` formats, plain or gzipped |
| Error log | Apache 2.2 and 2.4, plain or gzipped |
| Configuration | `Timeout` and `KeepAlive` settings in the file you supply. Includes are not followed |
| Capture | PCAP and PCAPNG, plain or gzipped, IPv4 and IPv6, including `tcpdump -i any` |
| Sockets | One `ss -s` snapshot |

## What it looks for

- Request volume, bursts and growth over the baseline
- Traffic that looks automated: a change in paths, user agents, referers and source networks
- One dominant source
- Slow HTTP activity: HTTP 408 responses and `AH01382` timeouts
- Server distress: 5xx responses, critical errors, `MaxRequestWorkers` reached or nearly reached
- SYN and packet rates, and socket counts

Apache logs `AH01382` only with `LogLevel reqtimeout:info` or a more verbose level.

## Read the score

| Score | Verdict |
| --- | --- |
| 0–39 | Low / baseline signal |
| 40–69 | Moderate DoS signal |
| 70–100 | Strong DoS signal |
| N/A | Inconclusive or insufficient evidence |

The score comes from the strongest single minute or snapshot. It is a priority, not a probability. Without a baseline, heavy traffic alone stays below 70. The report adds notes where a result is easy to misread. Check the evidence status and warnings before the score: `partial` means that something could not be read or compared. `inconclusive` means that the usable evidence looks quiet, but the part that could not be assessed may hold the attack.

[Scoring and output reference](docs/scoring.md) explains every rule, JSON field, comparison status and limitation.

## Evidence handling

WebFX never writes to its inputs. It records the SHA-256 and size of each input and the analysis time, and prints the SHA-256 of `summary.json`. Note that value with your case records, because WebFX cannot detect every later edit to its own output. This does not replace hashing evidence at collection or a chain of custody. Reports can contain IP addresses and request paths.

## Development

```bash
python3 -m pip install pytest ruff mypy
pytest
ruff check .
mypy
```

The version is set in `src/webfx/__init__.py`. Results can be compared when they share a scoring policy, which each report names. Change `POLICY` in `correlation.py` with every change to scoring or to the layout of `summary.json`.

[Changelog](CHANGELOG.md) · [Releases](https://github.com/kurniawanpputra/webfx/releases) · [Issues](https://github.com/kurniawanpputra/webfx/issues) · [MIT License](LICENSE.md)

Maintained by **Kurniawan Pratama Putra**.
