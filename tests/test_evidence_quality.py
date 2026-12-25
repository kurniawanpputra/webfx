import json
import sys
from pathlib import Path
import pytest
# Prefer the source in this checkout over an older installed WebFX.
_SRC = Path(__file__).resolve().parents[1] / "src"
if (_SRC / "webfx" / "cli.py").is_file() and str(_SRC) not in sys.path[:1]:
    sys.path.insert(0, str(_SRC))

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
    ({"access": "example.com:443 " + LINE}, "insufficient_evidence"),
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
