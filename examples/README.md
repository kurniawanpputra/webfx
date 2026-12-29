# Sample evidence

An invented website on two mornings: a normal one, and one with a five-minute flood of `/search` that starts at 09:12. All addresses are reserved for documentation.

Run these from the repository root after installing webfx:

```bash
webfx analyze --access examples/normal/access.log.gz --error examples/normal/error.log --log-timezone +07:00 --out runs/baseline
webfx import-stats --ss examples/incident/ss.txt --pcap examples/incident/capture.pcap.gz --out runs/stats.json
webfx analyze --access examples/incident/access.log.gz --error examples/incident/error.log --pcap-summary runs/stats.json --log-timezone +07:00 --baseline runs/baseline --out runs/incident
webfx diff --run-a runs/baseline --run-b runs/incident --format md
```

The incident gets a strong DoS signal (score: 100/100). Open `runs/incident/report.md` and look for:

- **When:** five suspicious windows from 02:12 to 02:16 UTC, which is 09:12 to 09:16 at the server.
- **What:** most requests go to `/search`, from one user agent, without a referer and from networks not seen in the normal morning.
- **Effect:** Apache reached `MaxRequestWorkers` in the first minute.
- **Caution:** the notes under the verdict say what the score cannot settle.

`diff` starts with the same strong score, then lists what changed. It reports `partial` because the normal morning has no network evidence to compare. The lower score further down is the incident judged on its own, without the normal morning.

To start over, delete the `runs` directory. `make_examples.py` rebuilds the evidence.
