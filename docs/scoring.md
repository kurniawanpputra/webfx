# Scoring and output reference

WebFX calculates a separate activity score for each observed minute, each untimed packet measurement and each socket snapshot. It uses the strongest single observation, adds any applicable configuration points once, then caps the total at 100. Signals in other minutes are still listed. Their points do not stack across time.

| Observation | Trigger | Points without a baseline |
| --- | --- | ---: |
| HTTP volume | At least 1,000 requests in a minute, 100 in one second, or 600 in a minute with at least 30 active seconds | 10 to 50 (at 50 times the trigger) |
| Concentrated requests | At least 100 requests in a minute and at least 60% from one peer | 5 to 20 |
| HTTP server errors | At least 20 HTTP 5xx responses in a minute and at least 1% of requests | 15 to 30 |
| Apache errors | At least 20 error-level entries in a minute, excluding recognized request timeouts | 10 to 20 |
| Automated traffic | At least 200 requests in a minute whose make-up changed in 2, 3 or 4 ways | 20, 40 or 50 |
| New networks | Volume grew, and the only change is an unusual share from networks absent from the baseline | 10, baseline only |
| Critical Apache errors | At least 1 `crit`, `alert` or `emerg` entry in a minute | 10 to 20 |
| Apache capacity | `MaxRequestWorkers` reached or scoreboard full | 25 |
| Apache near capacity | `AH10159`, within `MinSpareThreads` of `MaxRequestWorkers`. Not added when the limit was reached | 10 |
| Request timeouts | At least 20 HTTP 408 responses or 20 combined AH01382 header and body timeouts in a minute | 40 to 60 once |
| Initial TCP SYN rate | At least 50 per second among readable packets | 20 to 50 (at 1,000 per second) |
| Packet rate | At least 15,000 packets per 60-second bucket | 10 to 20 |
| Established TCP sockets | At least 300 in one snapshot | 20 to 35 |
| TIME_WAIT | At least 150 in one snapshot | 10 to 20 |
| SYN_RECV | At least 50 in one snapshot | 20 to 50 |
| Apache configuration | `Timeout` above 60 seconds, Apache's default, or `KeepAliveTimeout` at least 10 seconds, with activity evidence | 10 once |

Points grow with the logarithm of the measurement, so each doubling adds the same amount.

## Scoring against a baseline

With `--baseline`, each measurement is compared with the busiest baseline minute or snapshot.

- Below twice the baseline peak, a signal earns nothing and is listed under `within_baseline`.
- At twice the peak it earns the minimum, and at 20 times or more the maximum. HTTP volume then ranges from 15 to 70 and SYN rate from 20 to 70.
- HTTP volume is assessed from 200 requests in a minute or 50 in one second. The other triggers above still apply.
- A peer that already dominated the baseline, such as your reverse proxy, is not treated as a concentrated source.
- A measurement missing from the baseline is scored by its absolute size.

Use a period of normal traffic that includes a usual peak. Attack traffic in the baseline hides later attacks, so WebFX warns when the baseline scores 40 or more or covers fewer than 10 minutes.

## Traffic make-up

For each minute WebFX compares four things with normal traffic:

| Change | Compared shares |
| --- | --- |
| `path` | Most requested path, or distinct paths per request. Query strings are ignored |
| `agent` | Most common user agent |
| `referer` | Requests without a referer |
| `networks` | Requests from IPv4 /16 or IPv6 /32 networks absent from the baseline |

Normal is the 99th percentile minute of the baseline. Without a baseline, a log with at least 60 minutes of traffic is compared with its own median minute, except for networks. `agent` and `referer` need the combined log format. A share that is normally 90% or more is skipped, because it cannot change much.

If volume grew less than 10 times and at least three kinds were measured with no change, WebFX lowers the volume points by 40% and sets `usual_mix`. Errors, timeouts or one dominant source prevent that.

This is a heuristic. Crawlers, uptime monitors and app campaigns can look automated. An attacker who copies normal paths, browsers, referers and networks looks like a surge.

## Counting once

A request and its SYN packets are one event. When SYNs are explained by the logged requests, only the larger score counts and the packet rate earns nothing. SYNs well above the request count, as in a SYN flood, are scored in full. HTTP 5xx and 408 responses at less than twice their usual share are listed under `within_baseline`.

## The limit without corroboration

An observation stays at 69 or lower unless it grew over a baseline, shows three or more changes in its make-up, or includes a symptom: HTTP 5xx responses, request timeouts, Apache capacity events or SYN_RECV sockets. Heavy traffic alone cannot separate an attack from a popular site.

## Crawlers

When at least half of the requests in a minute name a well-known crawler as their user agent, `crawler` records the name. The observation then stays at 69 or lower, unless volume grew at least 10 times over the baseline or a symptom is present. All signals remain listed. Anyone can copy a crawler's name, so check the addresses with the method that its operator publishes, usually a reverse and forward DNS lookup.

## Evidence that could not be assessed

A log below 50% coverage, an access log without usable times, an error log with timeouts but without usable times, a damaged gzip file and a capture with a corrupt record are listed in `unassessed_sources`. The attack may be in the missing part. If the rest scores below 40, the verdict is `inconclusive`, `dos_score` is `null` and `withheld_score` holds the number. Scores of 40 and above are shown, because missing evidence does not weaken what was found. An empty log is not treated as missing.

## Untimed errors

When time coverage fails, a separate count of at least 20 untimed generic error entries can contribute 10 points. Untimed critical and capacity entries are also kept. That count cannot be joined to another observation. Untimed-only errors are labeled separately. An access or timeout log with insufficient timing and no other usable observation cannot establish a baseline.

The standard verdict bands are **0–39** low / baseline signal, **40–69** moderate DoS signal and **70–100** strong DoS signal. These are provisional triage thresholds. A score of 80 does not mean an 80% probability of attack, and a strong score does not show intent. Real visitors who overload a server produce volume and 5xx errors too. Validate each finding against the server's normal workload, collection period and operational context.

## JSON fields for analysts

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
| `correlation.withheld_score`, `unassessed_sources` | The score that was withheld, and the sources that could not be assessed in full |
| `correlation.crawler` | The crawler that most requests in the scored minute claim to be |
| `artifacts.*.damaged_files`, `pcap.damaged_at_byte` | Damaged gzip logs, and where the readable part of a capture ends |
| `correlation.score_limited`, `within_baseline` | Whether the 69-point limit applied, and signals that are normal for the baseline |
| `reading_notes` | Cautions about this result, such as a surge that may be legitimate |
| `inputs`, `analyzed_at_utc` | SHA-256, size and role of each input, and when the analysis ran |
| `timeline.windows[].mix_changes`, `top_path`, `top_agent` | What changed in the traffic, and its main path and user agent |
| `baseline` | The run used, the SHA-256 of its summary, its peak measurements and any warnings |
| `timeline.capacity_events`, `near_capacity_events`, `critical_entries` | Apache capacity exhaustion, `AH10159` and `crit`, `alert` or `emerg` entries |
| `top_offenders` | Frequent request peers, paths and error levels. Frequency alone cannot establish responsibility |
| `incident_against_baseline` | From `diff`: run B scored against run A, when the runs are `comparable` |
| `incident_report` | From `diff`: the score in the incident's own report if it used `--baseline`. `used_run_a` tells whether that baseline was run A |
| `deltas`, `temporal_deltas` | Comparable changes from the baseline to the incident |

## Read the evidence first

- **Coverage.** WebFX calculates parse coverage for each log using nonblank records. A log needs at least one parsed record and at least 50% coverage to contribute to scoring or rankings. Time-based rules also require valid timestamps on at least 50% of nonblank records. The raw counts determine eligibility before rounding. Check `data_quality.logs`, `eligible_for_scoring`, `eligible_for_timing` and `timeline.warnings` together.
- **Status.** `ok`, `partial` and `insufficient_evidence` describe the supplied evidence. A successful command can produce an unscored report. Configuration alone cannot establish activity. Missing measurements appear as `null` in JSON and `N/A` in Markdown.
- **Time.** WebFX reads common Apache access dates, Apache error timestamps with optional fractions and ISO-style dates. A recorded offset takes precedence. `--log-timezone` accepts `UTC`, `+07:00` or a fixed negative offset such as `--log-timezone=-0500`. Without an offset, each unzoned log has its own local clock. Such entries can reveal bursts within that log but cannot be joined to a different source.
- **Windows.** Seconds and minutes use fixed calendar boundaries. A minute includes second 00 through 59. Out-of-order entries are grouped by their timestamps. The peak request rate is the largest number observed in any single second. Missing minutes are left unknown. Fixed boundaries can split a burst.
- **Attribution.** WebFX uses the access log's first field and the Apache error log's client field. It normalizes IPv4, IPv6 and IPv4-mapped IPv6 addresses. Bracketed IPv6 disambiguates ports. An ambiguous bare value that is itself valid IPv6 is treated as an address. Peer matches indicate the same address and UTC minute. They cannot establish a person's identity or a one-to-one request match. Proxies, CDNs and NAT can pool many users behind one address.
- **Network time.** Only aligned UTC PCAP buckets join timed logs. The schema 1.0 layout can store socket counts in the last packet bucket. WebFX always evaluates each `ss -s` snapshot separately because it lacks a capture timestamp. Unaligned packet measurements are also evaluated separately.

## Reading a timeout investigation

Suppose one minute contains 35 header and 65 body read timeouts logged by `reqtimeout` under `AH01382`. The access log has 40 HTTP 408 responses and no 5xx responses. WebFX shows all three counts, flags possible slow HTTP activity and awards **54 timeout points once**, for the larger count. The peak timeout metric takes the larger count, 100. This is an observation count. The exact number of distinct requests is unknown.

HTTP 408 alone can flag a timeout spike. Only a qualifying `AH01382` cluster marks a possible slow HTTP minute. Transport delays, slow clients and large uploads can produce similar evidence. Check [Apache mod_reqtimeout](https://httpd.apache.org/docs/2.4/mod/mod_reqtimeout.html) and the server's [logging configuration](https://httpd.apache.org/docs/2.4/logs.html). An error log that omits `reqtimeout:info` may hide these events.

## Comparisons and compatibility

- Summaries can be compared when they use the same scoring policy, whichever release wrote them. v1.5.0 uses `minute-v4`. Summaries from earlier releases must be regenerated from the original evidence.
- `deltas.dos_score` compares both runs without a baseline, even if either was analyzed with one. `incident_against_baseline` holds the score of run B measured against run A. New networks are only counted if run B was analyzed with `--baseline` pointing to run A.
- Unparsed lines up to `--max-unparsed` (default 2% per log) are left out and reported in `comparison_notes`. Check them if they are numerous: 20 lines can be enough to trigger some signals.
- `comparable` means the runs share the required evidence and scoring basis. `partial` reports independent changes only. `not_comparable` means no shared activity can be assessed. Review `comparison_notes` and `unassessable_signals` before interpreting `new_signals` or `resolved_signals`.
- Unparsed lines above the tolerance, a missing timestamp or incompatible clock suppresses dependent comparisons and the overall score delta. Missing IPs or network fields can also prevent comparisons. An unavailable observation cannot prove a signal resolved.
- `diff` checks the stored evidence, minute totals, policy, timeline, score and verdict for consistency. It cannot authenticate the files or establish that the collection periods were equivalent.

## Limitations

- Common, combined and `vhost:port` access logs and Apache 2.2 and 2.4 error logs are supported. Other custom formats may reduce coverage. The configuration reader checks selected directives in the supplied file. It does not expand includes or model virtual hosts.
- A fixed UTC offset cannot reconstruct daylight-saving transitions or correct clock drift. Account for server clock differences before combining evidence.
- Damaged gzip data and corrupt capture records cannot be skipped, because nothing marks where the next good record starts. WebFX uses the part before the damage.
- PCAP and PCAPNG captures provide packet counts, bytes and SYN rates for Ethernet, Linux cooked (`-i any`), raw IP and loopback links over IPv4 and IPv6. Wi-Fi, tunnels and encrypted traffic are not decoded. The SYN rate counts readable packets, so it is a minimum when others were unreadable. `syn_unclassified_pct` reports the unreadable share. When unreadable packets could hide a rate above the threshold, WebFX warns and `diff` does not compare the SYN signal.
- `tcpdump -i any` can record a packet once per interface, for example on hosts with bridges or containers. That inflates packet and SYN counts.
- `new_conn_rate_per_sec` is always `null`, because packet counts alone cannot establish new TCP connections.
- Current `ss` versions no longer report SYN_RECV in `ss -s`, so that signal is often unavailable.
- The combined network source hash is derived from the SHA-256 digests of the supplied network files. Individual hashes are listed under `inputs`. Hash and preserve original evidence at collection too, since these hashes only describe the files WebFX read. The analysis time comes from the computer's own clock. Summary validation and hashes alone cannot establish chain of custody.
- WebFX supports investigation. It cannot confirm intent, perform mitigation or rule out an attack from a low score. Archived runs can contain sensitive IP addresses and request paths.
