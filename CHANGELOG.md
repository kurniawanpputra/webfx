# Changelog

## 1.4.2

Scoring is unchanged, and results from earlier 1.4.x releases can be used as they are.

- **Clearer `diff`.** The Markdown output now starts with the incident's score against a baseline. If the runs are only partly comparable, it shows the score from the incident's own report instead of leaving it out. The scores of each run without a baseline are labeled as such.
- `diff` JSON adds `incident_report`, the incident's own result when it was analyzed with `--baseline`.
- GitHub tests use Ubuntu 24.04, which still provides Python 3.9.

## 1.4.1

Scoring is unchanged, and v1.4.0 results can be used with `diff` and `--baseline` as they are.

- **Reading notes.** The report, `summary.json` and `diff` point out when a surge with a failing server could be legitimate traffic, that a strong score does not show intent, and when timeout counts fell just under the cutoff.
- **Sample evidence** in `examples/`, with commands and the expected result.
- **Fixes.** Damaged input records in `stats.json` give an error message instead of a traceback. Control characters in log text are replaced in the report. Closing the output early, for example with `head`, and Ctrl+C no longer print misleading errors.
- **Tests** are grouped by topic and run on GitHub for each push.

## 1.4.0

- **Traffic make-up.** WebFX compares paths, user agents, referers and source networks with normal traffic. Two or more changes at once raise `automated_traffic_pattern`. A surge that looks like the usual visitors earns fewer points.
- **Smaller attacks.** Volume scoring against a baseline starts at 200 requests per minute instead of 300.
- **Fewer inflated scores.** Requests and their SYN packets are scored once. HTTP 5xx and 408 responses that only rise along with traffic are not scored, and 5xx responses must reach 1% of requests.
- **Captures.** PCAPNG, IPv6, `tcpdump -i any`, raw IP, loopback and gzipped captures are now analyzed. A capture cut off mid-packet keeps its complete packets, with a warning.
- **Logs.** Debian's `vhost:port` prefix, malformed requests, escaped quotes and Apache 2.2 error logs are now parsed. Repeat `--access` or `--error` for rotated files.
- **Paths.** `top_paths` groups requests without their query string.
- **Provenance.** `analyze` prints the SHA-256 of `summary.json`, and `diff` records it for both runs.
- **Memory.** A 411 MB log needed about 0.4 GB instead of 1 GB.

The scoring policy is now `minute-v3`. Re-import captures and re-analyze v1.3.0 evidence before comparing it.

## 1.3.0

- **Points scale.** Larger measurements earn more points. `analyze --baseline DIR` scores growth over your own normal traffic, and `diff` always scores the incident against run A. Without a baseline or a sign of server distress, heavy traffic is limited to 69, below the strong band.
- **SYN rates survive unreadable packets.** The rate counts readable packets, and `syn_unclassified_pct` reports the unreadable share. The rate is `null` only when no packet in the minute was readable.
- **`diff` tolerates a few unparsed lines.** The default is 2% per log. Change it with `--max-unparsed`.
- **Evidence record.** `analyze` and `import-stats` save the SHA-256 and size of each input and the UTC analysis time. WebFX warns if a file changes while it is read.
- **Apache distress.** WebFX flags `MaxRequestWorkers` or scoreboard exhaustion and any `crit`, `alert` or `emerg` entry.
- **Timezone check.** WebFX warns when `--log-timezone` disagrees with the offset recorded in the other log.

The scoring policy is now `minute-v2`. **Re-analyze v1.2.x evidence before comparing it.** Re-import PCAP evidence too, since older `stats.json` files lack the unreadable share. Two runs on the same evidence now differ in `analyzed_at_utc`.

## 1.2.1

- Keep classic-PCAP SYN measurements unknown (`null`) whenever any packet in a time bucket lacks supported headers needed to classify its TCP flags. Packet and byte counts remain available.
- Record `syn_observation_complete` and `syn_unclassified_packets` at capture and bucket level so investigators can see when SYN visibility is incomplete.
- Set `new_conn_rate_per_sec` to `null`; packet counts alone cannot establish how many new TCP connections were created.
- Prevent `diff` from treating an unobservable SYN signal as resolved or assigning a numeric score delta when SYN measurement completeness differs between runs.
- Clarify PCAP measurement semantics and normalize this README as UTF-8 text.

No CLI commands, arguments or scoring thresholds changed in this maintenance release. **Re-import PCAP evidence and re-analyze both periods with v1.2.1 before comparing them.** Older v1.2.0 `stats.json` files may contain zero-filled SYN measurements and cannot recover packet-header visibility from the original capture.

## 1.2.0

- Compare traffic by minute and see peak requests per second. A burst of 1,200 requests in one second now produces a different result from 1,200 requests spread over a day.
- Investigate possible slow HTTP activity through Apache `AH01382` header and body read timeouts, even without HTTP 5xx responses. Review HTTP 408 counts separately.
- See which client IPs appear in both logs during the same UTC minute. Inspect the exact observation and points behind the score.
- Compare peak request rates, timeout totals and flagged minutes across runs. WebFX withholds score changes across incompatible policies.
- Reject malformed or empty `ss -s` snapshots and nonpositive `--top-n` values. Read supported Apache directives regardless of case. Compare the 60% concentration threshold using exact counts.

The three commands remain unchanged. The optional `--log-timezone` argument was introduced in v1.2.0. Use the correct server offset when aligning unzoned log timestamps.

## Earlier versions

Versions 1.0.0 to 1.1.2 are not described here. See the [releases page](https://github.com/kurniawanpputra/webfx/releases) or the Git tags.