import hashlib
import json
import sys
from pathlib import Path

import pytest

# Prefer the source in this checkout over an older installed WebFX.
_SRC = Path(__file__).resolve().parents[1] / "src"
if (_SRC / "webfx" / "cli.py").is_file() and str(_SRC) not in sys.path[:1]:
    sys.path.insert(0, str(_SRC))

from helpers import analyze_text, capture, entry, imported, line, traffic

from webfx import cli
from webfx.cli import main

LINE = '192.0.2.1 - - [24/Dec/2026:09:00:00 +0700] "GET / HTTP/1.1" 200 12\n'


def analyze(root, **files):
    root.mkdir(exist_ok=True)
    out = root / "run"
    args = ["analyze", "--out", str(out)]
    for key, content in files.items():
        path = root / key
        path.write_text(content)
        args += ["--" + key.replace("_", "-"), str(path)]
    assert main(args) == 0
    return json.loads((out / "summary.json").read_text()), (out / "report.md").read_text()


@pytest.mark.parametrize("files,status", [
    ({"access": LINE}, "ok"),
    ({"error": "[core:error] test"}, "ok"),
    ({"access": LINE + "bad"}, "partial"),
    ({"access": LINE, "error": ""}, "partial"),
    ({"access": "bad", "error": "[core:error] test"}, "partial"),
    ({"access": ""}, "insufficient_evidence"),
    ({"access": "example.com:443 " + LINE}, "ok"),
    ({"conf": "Timeout 120"}, "insufficient_evidence"),
    ({"pcap_summary": "{}"}, "insufficient_evidence"),
    ({"pcap_summary": '{"buckets":[{"sockets":{"estab":0}}]}'}, "ok"),
    ({"pcap_summary": '{"pcap":{"format":"pcapng"}}'}, "insufficient_evidence"),
    ({"access": LINE, "pcap_summary": '{"pcap":{"format":"pcapng"}}'}, "partial"),
])
def test_status(tmp_path, files, status):
    data, report = analyze(tmp_path, **files)
    assert data["data_quality"]["evidence_status"] == status
    assert status in report
    if status == "insufficient_evidence":
        assert data["correlation"]["dos_score"] is None
        assert "N/A" in report and "baseline signal" not in report
    elif files.get("access") == "bad":
        assert data["correlation"]["verdict"] == "inconclusive"
        assert data["correlation"]["withheld_score"] == 0 and "baseline signal" not in report
    else:
        assert isinstance(data["correlation"]["dos_score"], int)


def test_coverage(tmp_path):
    data, report = analyze(tmp_path, access=LINE + "\nbad\n")
    assert data["data_quality"]["logs"]["access_log"]["coverage_pct"] == 50
    assert "50.0%" in report


@pytest.mark.parametrize("reverse", [False, True])
def test_diff(tmp_path, capsys, reverse):
    a, b = tmp_path / "a", tmp_path / "b"
    analyze(a, access=LINE * 1200)
    analyze(b, access="bad")
    capsys.readouterr()
    if reverse:
        a, b = b, a
    args = ["diff", "--run-a", str(a / "run"), "--run-b", str(b / "run")]
    assert main(args) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["deltas"]["dos_score"] is None
    assert data["new_signals"] is None and data["resolved_signals"] is None
    assert main(args + ["--format", "md"]) == 0
    report = capsys.readouterr().out
    assert "N/A" in report and "Signal comparison unavailable" in report


@pytest.mark.parametrize("content", ["{", "[]", '{"buckets":[null]}'])
def test_invalid_stats(tmp_path, content):
    f = tmp_path / "stats.json"
    f.write_text(content)
    out = tmp_path / "run"
    assert main(["analyze", "--pcap-summary", str(f), "--out", str(out)]) == 1
    assert not out.exists()


def test_no_inputs(tmp_path):
    out = tmp_path / "run"
    assert main(["analyze", "--out", str(out), "--force"]) == 1
    assert not out.exists()


@pytest.mark.parametrize("text", [
    '{"schema_version":"future"}', '{"buckets":[],"buckets":[]}', '{"other":1e999}',
    '{"buckets":[{"pcap":{"packets":1,"syn_rate_per_sec":NaN}}]}',
    '{"buckets":[{"sockets":{"estab":true}}]}',
    '{"buckets":[{"pcap":{"packets":-1}}]}',
    '{"buckets":[{"start_utc":false,"pcap":{"packets":5}}]}',
    '{"buckets":[{"start_utc":"invalid","pcap":{"packets":5}}]}',
    '{"buckets":[{"start_utc":"2026-12-24T00:00:00","pcap":{"packets":5}}]}',
    '{"buckets":[{"start_utc":"2026-12-24T00:00:01Z","pcap":{"packets":5}}]}',
    '{"buckets":[{"start_utc":"2026-12-24T00:00:00.99Z","pcap":{"packets":5}}]}',
    '{"buckets":[{"end_utc":"2026-12-24T00:01:00Z","pcap":{"packets":5}}]}',
    '{"buckets":[{"start_utc":"2026-12-24T00:00:00Z","end_utc":"2026-12-24T00:02:00Z","pcap":{"packets":5}}]}',
    '{"buckets":[{"start_utc":"2026-12-24T00:00:00Z","pcap":{"packets":1}},'
    '{"start_utc":"2026-12-24T00:00:00Z","pcap":{"packets":1}}]}',
])
def test_malformed_telemetry_never_produces_a_report(tmp_path, text):
    stats = tmp_path / "stats.json"
    stats.write_text(text)
    assert main(["analyze", "--pcap-summary", str(stats), "--out", str(tmp_path)]) == 1
    assert not (tmp_path / "report.md").exists()
    assert not (tmp_path / "summary.json").exists()


def test_invalid_time_cannot_resolve_signal(tmp_path, capsys):
    a, b = tmp_path / "a", tmp_path / "b"
    analyze(a, access=LINE * 100)
    bad, report = analyze(b, access=LINE.replace("Dec", "Bad") * 100)
    assert bad["timeline"]["peak_rps"] is None
    assert bad["correlation"]["dos_score"] is None
    assert "baseline signal" not in report
    assert "insufficient timing evidence" in report
    capsys.readouterr()
    for x, y in ((a, b), (b, a)):
        assert main(["diff", "--run-a", str(x / "run"), "--run-b", str(y / "run")]) == 0
        result = json.loads(capsys.readouterr().out)
        assert result["new_signals"] is None and result["resolved_signals"] is None
        assert result["deltas"]["dos_score"] is None
        assert result["temporal_deltas"]["peak_rps"] is None


def test_missing_peer_does_not_resolve_concentration(tmp_path, capsys):
    a, b = tmp_path / "a", tmp_path / "b"
    analyze(a, access=LINE * 100)
    unknown, _ = analyze(b, access=LINE.replace("192.0.2.1", "unknown") * 100)
    assert unknown["top_offenders"]["top_source_ips"] == []
    capsys.readouterr()
    assert main(["diff", "--run-a", str(a / "run"), "--run-b", str(b / "run")]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["comparison_status"] == "partial"
    assert data["resolved_signals"] == []
    assert data["unassessable_signals"] == ["concentrated_source_ip"]
    assert data["deltas"]["dos_score"] is None
    assert data["temporal_deltas"]["peak_rps"] == 0


def test_hash_per_input_and_analysis_time(tmp_path):
    stats = imported(tmp_path / "i", capture(1))
    data = analyze_text(tmp_path / "r", access=traffic(1), error=entry("x"), stats=stats)
    assert [i["role"] for i in data["inputs"]] == ["error_log", "access_log", "pcap_summary"]
    report = (tmp_path / "r" / "report.md").read_text()
    for item in data["inputs"] + stats["inputs"]:
        raw = Path(item["file"]).read_bytes()
        assert item["sha256"] == hashlib.sha256(raw).hexdigest() and item["size_bytes"] == len(raw)
        assert item["sha256"] in report
    assert data["analyzed_at_utc"] in report and data["analyzed_at_utc"].endswith("Z")
    assert stats["imported_at_utc"].endswith("Z")


def test_evidence_written_during_analysis_is_reported(tmp_path, monkeypatch):
    original = cli.parse_log

    def growing(paths, **kwargs):
        result = original(paths, **kwargs)
        with paths[0].open("a") as stream:
            stream.write("new\n")
        return result

    monkeypatch.setattr(cli, "parse_log", growing)
    assert analyze_text(tmp_path, access=traffic(1))["inputs"][0]["changed_during_analysis"] is True
    assert "changed while it was read" in (tmp_path / "report.md").read_text()


@pytest.mark.parametrize("zone,warn", [("UTC", True), ("+07:00", False), ("+0700", False)])
def test_timezone_disagreement(tmp_path, zone, warn):
    data = analyze_text(tmp_path, "--log-timezone", zone, access=traffic(1), error=entry("x"))
    assert any("Timezones disagree" in w for w in data["data_quality"]["warnings"]) is warn
    assert data["data_quality"]["evidence_status"] == ("partial" if warn else "ok")


def test_missing_timezone_suggests_the_recorded_one(tmp_path):
    data = analyze_text(tmp_path, access=traffic(1), error=entry("x"))
    assert any("The other log records +07:00" in w for w in data["timeline"]["warnings"])


def test_unzoned_logs_and_explicit_zones_raise_no_conflict(tmp_path):
    zoned = entry("x", stamp="2026-12-24T02:00:01Z")
    data = analyze_text(tmp_path, "--log-timezone=UTC", access=traffic(1), error=zoned)
    assert data["data_quality"]["warnings"] == []


@pytest.mark.parametrize("version,policy,code", [
    ("1.5.0", "minute-v4", 0), ("1.5.9", "minute-v4", 0), ("1.4.2", "minute-v3", 1), ("1.5.0", "minute-v5", 1),
])
def test_only_runs_with_the_same_scoring_are_accepted(tmp_path, version, policy, code):
    a, b = tmp_path / "a", tmp_path / "b"
    analyze_text(a, access=traffic(5))
    data = analyze_text(b, "--baseline", a, access=traffic(100))
    for root, summary in ((b, data), (a, json.loads((a / "summary.json").read_text()))):
        summary["version"] = version
        summary["correlation"]["policy"] = policy
        del summary["reading_notes"]
        (root / "summary.json").write_text(json.dumps(summary))
    assert main(["diff", "--run-a", str(a), "--run-b", str(b)]) == code
    analyze_text(tmp_path / "c", "--baseline", a, access=traffic(100), expected=code)


@pytest.mark.parametrize("inputs", [5, True, "x", {"a": 1}])
def test_damaged_input_records_are_a_clean_error(tmp_path, inputs):
    analyze_text(tmp_path, stats={"buckets": [{"sockets": {"estab": 1}}], "inputs": inputs}, expected=1)


def test_control_characters_cannot_hide_in_the_report(tmp_path):
    analyze_text(tmp_path, access=line(1, path="/a\x1b[2Jb\u202ec|`"))
    report = (tmp_path / "report.md").read_text()
    assert "\x1b" not in report and "\u202e" not in report
    assert "/a\ufffd[2Jb\ufffdc%7C%60" in report
