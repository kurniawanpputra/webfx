# webfx

**Read-only Linux incident triage CLI · v1.3.0**

WebFX helps you investigate possible denial-of-service (DoS) incidents on Apache servers. It reads existing evidence, highlights busy minutes and request timeouts, and shows what changed between a baseline and an incident. It runs offline with the Python standard library.

Maintained by **Kurniawan Pratama Putra**.

## What's new in v1.3.0

- **Points scale.** Larger measurements earn more points. `analyze --baseline DIR` scores growth over your own normal traffic, and `diff` always scores the incident against run A. Without a baseline or a sign of server distress, heavy traffic is limited to 69, below the strong band.
- **SYN rates survive unreadable packets.** The rate counts readable packets, and `syn_unclassified_pct` reports the unreadable share. The rate is `null` only when no packet in the minute was readable.
- **`diff` tolerates a few unparsed lines.** The default is 2% per log. Change it with `--max-unparsed`.
- **Evidence record.** `analyze` and `import-stats` save the SHA-256 and size of each input and the UTC analysis time. WebFX warns if a file changes while it is read.
- **Apache distress.** WebFX flags `MaxRequestWorkers` or scoreboard exhaustion and any `crit`, `alert` or `emerg` entry.
- **Timezone check.** WebFX warns when `--log-timezone` disagrees with the offset recorded in the other log.

The scoring policy is now `minute-v2`. **Re-analyze v1.2.x evidence before comparing it.** Re-import PCAP evidence too, since older `stats.json` files lack the unreadable share. Two runs on the same evidence now differ in `analyzed_at_utc`.

## What's new in v1.2.1

- Keep classic-PCAP SYN measurements unknown (`null`) whenever any packet in a time bucket lacks supported headers needed to classify its TCP flags. Packet and byte counts remain available.
- Record `syn_observation_complete` and `syn_unclassified_packets` at capture and bucket level so investigators can see when SYN visibility is incomplete.
- Set `new_conn_rate_per_sec` to `null`; packet counts alone cannot establish how many new TCP connections were created.
- Prevent `diff` from treating an unobservable SYN signal as resolved or assigning a numeric score delta when SYN measurement completeness differs between runs.
- Clarify PCAP measurement semantics and normalize this README as UTF-8 text.

No CLI commands, arguments or scoring thresholds changed in this maintenance release. **Re-import PCAP evidence and re-analyze both periods with v1.2.1 before comparing them.** Older v1.2.0 `stats.json` files may contain zero-filled SYN measurements and cannot recover packet-header visibility from the original capture.

## What's new in v1.2.0

- Compare traffic by minute and see peak requests per second. A burst of 1,200 requests in one second now produces a different result from 1,200 requests spread over a day.
- Investigate possible slow HTTP activity through Apache `AH01382` header and body read timeouts, even without HTTP 5xx responses. Review HTTP 408 counts separately.
- See which client IPs appear in both logs during the same UTC minute. Inspect the exact observation and points behind the score.
- Compare peak request rates, timeout totals and flagged minutes across runs. WebFX withholds score changes across incompatible policies.
- Reject malformed or empty `ss -s` snapshots and nonpositive `--top-n` values. Read supported Apache directives regardless of case. Compare the 60% concentration threshold using exact counts.

The three commands remain unchanged. The optional `--log-timezone` argument was introduced in v1.2.0. Use the correct server offset when aligning unzoned log timestamps.

## Installation

Use Linux and Python 3.9 or later. The installer creates a virtual environment under `/opt/webfx-venv` and links the CLI into `/usr/local/bin`. On Debian or Ubuntu, install the required Python packaging tools if needed.

```bash
sudo apt update && sudo apt install -y python3-venv python3-pip python3-setuptools python3-wheel
```

```bash
git clone https://github.com/kurniawanpputra/webfx.git
cd webfx
./install.sh
webfx -v
webfx -h
```

For an existing checkout, update the source and rerun `./install.sh`. Confirm that `webfx -v` reports 1.3.0. To remove the installation, run `./uninstall.sh`.

## First analysis

Work from copies. Keep a separate directory for each observation period. The following example assumes you have permission to read the Apache files on the source server. Use a fresh directory each time.

```bash
mkdir evidence_incident
cp -p /var/log/apache2/access.log evidence_incident/
cp -p /var/log/apache2/error.log evidence_incident/
cp -p /etc/apache2/apache2.conf evidence_incident/
webfx analyze --access evidence_incident/access.log \
  --error evidence_incident/error.log --conf evidence_incident/apache2.conf \
  --log-timezone +07:00 --out runs/first
```

Use `+07:00` only if that was the server's UTC offset during the incident. Omit the option if unknown. Review `runs/first/report.md` and retain `runs/first/summary.json` for comparisons. Either log can be used on its own. The CLI also reads gzip-compressed logs ending in `.gz`.

## Full workflow

1. Prepare two separate sets of evidence from comparable periods. Each directory in this example contains the three Apache files, a saved `ss -s` snapshot named `socket_statistics.txt` and a previously collected classic PCAP. An `ss -s` snapshot taken later describes that later moment.
2. Import either or both network files for each period. Skip this step for log-only analysis and omit `--pcap-summary` in step 3.
3. Analyze both periods with their correct server offsets. The example assumes UTC+07:00 for both.
4. Compare the results. All deltas equal run B minus run A.

```bash
webfx import-stats --ss evidence_baseline/socket_statistics.txt \
  --pcap evidence_baseline/baseline.pcap --out evidence_baseline/stats.json

webfx import-stats --ss evidence_incident/socket_statistics.txt \
  --pcap evidence_incident/incident.pcap --out evidence_incident/stats.json

webfx analyze --access evidence_baseline/access.log --error evidence_baseline/error.log \
  --conf evidence_baseline/apache2.conf --pcap-summary evidence_baseline/stats.json \
  --log-timezone +07:00 --out runs/baseline --top-n 5

webfx analyze --access evidence_incident/access.log --error evidence_incident/error.log \
  --conf evidence_incident/apache2.conf --pcap-summary evidence_incident/stats.json \
  --log-timezone +07:00 --baseline runs/baseline --out runs/incident --top-n 5

webfx diff --run-a runs/baseline --run-b runs/incident
webfx diff --run-a runs/baseline --run-b runs/incident --format md
```

| Command | Inputs | Output |
| --- | --- | --- |
| `import-stats` | At least one of `--ss` and `--pcap` | Network statistics and source hash metadata in `stats.json` |
| `analyze` | At least one of `--access`, `--error`, `--conf`, `--pcap-summary` | `report.md` for review and `summary.json` for automation |
| `diff` | `--run-a` and `--run-b` directories containing summaries | JSON on stdout, or Markdown with `--format md` |

Use `--top-n` with a positive integer to control ranked entries and the number of suspicious windows shown in the report. The default is 5. `--baseline` is optional and takes the directory of an earlier run of normal traffic. The JSON timeline retains all eligible windows. The ranking limit never changes the score.

Existing outputs are protected by default. `--force` allows intentional output replacement. WebFX rejects output aliases of input evidence, including hard links and symbolic links. Each forced replacement is atomic per file. Use fresh run directories to preserve previous reports.

## Read the evidence first

- **Coverage.** WebFX calculates parse coverage for each log using nonblank records. A log needs at least one parsed record and at least 50% coverage to contribute to scoring or rankings. Time-based rules also require valid timestamps on at least 50% of nonblank records. The raw counts determine eligibility before rounding. Check `data_quality.logs`, `eligible_for_scoring`, `eligible_for_timing` and `timeline.warnings` together.
- **Status.** `ok`, `partial` and `insufficient_evidence` describe the supplied evidence. A successful command can produce an unscored report. Configuration alone cannot establish activity. Missing measurements appear as `null` in JSON and `N/A` in Markdown.
- **Time.** WebFX reads common Apache access dates, Apache error timestamps with optional fractions and ISO-style dates. A recorded offset takes precedence. `--log-timezone` accepts `UTC`, `+07:00` or a fixed negative offset such as `--log-timezone=-0500`. Without an offset, each unzoned log has its own local clock. Such entries can reveal bursts within that log but cannot be joined to a different source.
- **Windows.** Seconds and minutes use fixed calendar boundaries. A minute includes second 00 through 59. Out-of-order entries are grouped by their timestamps. The peak request rate is the largest number observed in any single second. Missing minutes are left unknown. Fixed boundaries can split a burst.
- **Attribution.** WebFX uses the access log's first field and the Apache error log's client field. It normalizes IPv4, IPv6 and IPv4-mapped IPv6 addresses. Bracketed IPv6 disambiguates ports. An ambiguous bare value that is itself valid IPv6 is treated as an address. Peer matches indicate the same address and UTC minute. They cannot establish a person's identity or a one-to-one request match. Proxies, CDNs and NAT can pool many users behind one address.
- **Network time.** Only aligned UTC PCAP buckets join timed logs. The schema 1.0 layout can store socket counts in the last packet bucket. WebFX always evaluates each `ss -s` snapshot separately because it lacks a capture timestamp. Unaligned packet measurements are also evaluated separately.

### Reading a timeout investigation

Suppose one minute contains 35 header and 65 body read timeouts logged by `reqtimeout` under `AH01382`. The access log has 40 HTTP 408 responses and no 5xx responses. WebFX shows all three counts, flags possible slow HTTP activity and awards **54 timeout points once**, for the larger count. The peak timeout metric takes the larger count, 100. This is an observation count. The exact number of distinct requests is unknown.

HTTP 408 alone can flag a timeout spike. Only a qualifying `AH01382` cluster marks a possible slow HTTP minute. Transport delays, slow clients and large uploads can produce similar evidence. Check [Apache mod_reqtimeout](https://httpd.apache.org/docs/2.4/mod/mod_reqtimeout.html) and the server's [logging configuration](https://httpd.apache.org/docs/2.4/logs.html). An error log that omits `reqtimeout:info` may hide these events.

## Scoring policy

WebFX calculates a separate activity score for each observed minute, each untimed packet measurement and each socket snapshot. It uses the strongest single observation, adds any applicable configuration points once, then caps the total at 100. Signals in other minutes are still listed. Their points do not stack across time.

| Observation | Trigger | Points without a baseline |
| --- | --- | ---: |
| HTTP volume | At least 1,000 requests in a minute, 100 in one second, or 600 in a minute with at least 30 active seconds | 10 to 50 (at 50 times the trigger) |
| Concentrated requests | At least 100 requests in a minute and at least 60% from one peer | 5 to 20 |
| HTTP server errors | At least 20 HTTP 5xx responses in a minute | 15 to 30 |
| Apache errors | At least 20 error-level entries in a minute, excluding recognized request timeouts | 10 to 20 |
| Critical Apache errors | At least 1 `crit`, `alert` or `emerg` entry in a minute | 10 to 20 |
| Apache capacity | `MaxRequestWorkers` reached or scoreboard full | 25 |
| Request timeouts | At least 20 HTTP 408 responses or 20 combined AH01382 header and body timeouts in a minute | 40 to 60 once |
| Initial TCP SYN rate | At least 50 per second among readable packets | 20 to 50 (at 1,000 per second) |
| Packet rate | At least 15,000 packets per 60-second bucket | 10 to 20 |
| Established TCP sockets | At least 300 in one snapshot | 20 to 35 |
| TIME_WAIT | At least 150 in one snapshot | 10 to 20 |
| SYN_RECV | At least 50 in one snapshot | 20 to 50 |
| Apache configuration | `Timeout` at least 60 seconds or `KeepAliveTimeout` at least 10 seconds, with activity evidence | 10 once |

Points grow with the logarithm of the measurement, so each doubling adds the same amount.

### Scoring against a baseline

With `--baseline`, each measurement is compared with the busiest baseline minute or snapshot.

- Below twice the baseline peak, a signal earns nothing and is listed under `within_baseline`.
- At twice the peak it earns the minimum, and at 20 times or more the maximum. HTTP volume then ranges from 15 to 70 and SYN rate from 20 to 70.
- HTTP volume is assessed from 300 requests in a minute or 50 in one second. The other triggers above still apply.
- A peer that already dominated the baseline, such as your reverse proxy, is not treated as a concentrated source.
- A measurement missing from the baseline is scored by its absolute size.

Use a period of normal traffic that includes a usual peak. Attack traffic in the baseline hides later attacks, so WebFX warns when the baseline scores 40 or more or covers fewer than 10 minutes. A legitimate surge, such as a campaign, looks the same as a flood.

### The limit without corroboration

An observation stays at 69 or lower unless it grew over a baseline or includes a symptom: HTTP 5xx responses, request timeouts, Apache capacity events or SYN_RECV sockets. Heavy traffic alone cannot separate an attack from a popular site.

When time coverage fails, a separate count of at least 20 untimed generic error entries can contribute 10 points. Untimed critical and capacity entries are also kept. That count cannot be joined to another observation. Untimed-only errors are labeled separately. An access or timeout log with insufficient timing and no other usable observation cannot establish a baseline.

The standard verdict bands are **0–39** low / baseline signal, **40–69** moderate DoS signal and **70–100** strong DoS signal. These are provisional triage thresholds. A score of 80 does not mean an 80% probability of attack. Validate each finding against the server's normal workload, collection period and operational context.

### JSON fields for analysts

| Field | What to inspect |
| --- | --- |
| `data_quality` | Usable evidence, warnings and per-log coverage |
| `timeline.windows` | Minute, clock, sources, rates, timeout counts, matched peers, patterns and points |
| `timeline.top_timeout_sources` | Separate IP rankings for HTTP 408 and AH01382 |
| `timeline.peak_rps`, `burst_minutes`, `sustained_minutes`, `slow_http_minutes` | Peak and counts of flagged minutes |
| `pcap_summary.pcap.syn_observation_complete`, `syn_unclassified_packets`, `syn_unclassified_pct` | Capture-wide SYN visibility and the number and share of unreadable packets |
| `pcap_summary.buckets[].pcap.syn_observation_complete`, `syn_unclassified_packets` | Whether SYN flags could be classified in every packet in that minute |
| `pcap_summary.buckets[].pcap.new_conn_rate_per_sec` | `null`; packet counts alone do not identify new TCP connections |
| `correlation.score_basis`, `score_points`, `score_details`, `explanations` | Which observation determined the score, the measured values, the baseline values and why |
| `correlation.score_limited`, `within_baseline` | Whether the 69-point limit applied, and signals that are normal for the baseline |
| `inputs`, `analyzed_at_utc` | SHA-256, size and role of each input, and when the analysis ran |
| `baseline` | The run used, the SHA-256 of its summary, its peak measurements and any warnings |
| `timeline.capacity_events`, `critical_entries` | Apache capacity exhaustion and `crit`, `alert` or `emerg` entries |
| `top_offenders` | Frequent request peers, paths and error levels. Frequency alone cannot establish responsibility |
| `incident_against_baseline` | From `diff`: run B scored against run A, when the runs are `comparable` |
| `deltas`, `temporal_deltas` | Comparable changes from the baseline to the incident |

## Comparisons and compatibility

- Supported v1.1.2 summaries can be read with their legacy aggregate scoring policy. v1.3.0 summaries use `minute-v2`. v1.2.x summaries must be regenerated from the original evidence. Different scoring policies are not score-comparable.
- `deltas.dos_score` compares both runs without a baseline, even if either was analyzed with one. `incident_against_baseline` holds the score of run B measured against run A.
- Unparsed lines up to `--max-unparsed` (default 2% per log) are left out and reported in `comparison_notes`. Check them if they are numerous: 20 lines can be enough to trigger some signals.
- `comparable` means the runs share the required evidence and scoring basis. `partial` reports independent changes only. `not_comparable` means no shared activity can be assessed. Review `comparison_notes` and `unassessable_signals` before interpreting `new_signals` or `resolved_signals`.
- Unparsed lines above the tolerance, a missing timestamp or incompatible clock suppresses dependent comparisons and the overall score delta. Missing IPs or network fields can also prevent comparisons. An unavailable observation cannot prove a signal resolved.
- `diff` checks the stored evidence, minute totals, policy, timeline, score and verdict for consistency. It cannot authenticate the files or establish that the collection periods were equivalent.

## Limitations

- Standard Apache access and module-level error formats are supported. Custom or virtual-host-prefixed formats may reduce coverage. The configuration reader checks selected directives in the supplied file. It does not expand includes or model virtual hosts.
- A fixed UTC offset cannot reconstruct daylight-saving transitions or correct clock drift. Account for server clock differences before combining evidence.
- Classic PCAP provides packet counts and byte totals. The SYN rate counts packets with readable Ethernet/IPv4/TCP headers, so it is a minimum when others were unreadable. IPv6 packets and captures from `tcpdump -i any` are unreadable for this purpose. `syn_unclassified_pct` reports the unreadable share. When unreadable packets could hide a rate above the threshold, WebFX warns and `diff` does not compare the SYN signal. `new_conn_rate_per_sec` is `null` because packet counts alone cannot establish new TCP connections. PCAPNG is structurally checked and used for metadata only. Validate large captures separately since capture import reads the file into memory.
- The combined network source hash is derived from the SHA-256 digests of the supplied network files. Individual hashes are listed under `inputs`. Hash and preserve original evidence at collection too, since these hashes only describe the files WebFX read. The analysis time comes from the computer's own clock. Summary validation and hashes alone cannot establish chain of custody.
- WebFX supports investigation. It cannot confirm intent, perform mitigation or rule out an attack from a low score. Archived runs can contain sensitive IP addresses and request paths.

## Development and tests

Run the suite from the project root with pytest installed as a development dependency.

```bash
PYTHONPATH=src pytest -v tests/
```

The tests cover the CLI, evidence quality, coverage thresholds, socket summaries, timing, timeout attribution, comparisons, baselines, input hashes and Apache distress signals. They use synthetic inputs. No live attack traffic is required.

## License and feedback

[MIT License](LICENSE.md) · [GitHub releases](https://github.com/kurniawanpputra/webfx/releases) · [Report an issue](https://github.com/kurniawanpputra/webfx/issues)