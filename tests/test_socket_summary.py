"""End-to-end checks for optional network sources in WebFX."""
import json
import sys
from pathlib import Path

import pytest

# Prefer the source in this checkout over an older installed WebFX.
_SRC = Path(__file__).resolve().parents[1] / "src"
if (_SRC / "webfx" / "cli.py").is_file() and str(_SRC) not in sys.path[:1]:
    sys.path.insert(0, str(_SRC))

from webfx.cli import main


def analyze(tmp_path, stats):
    out = tmp_path / "run"
    assert main(["analyze", "--pcap-summary", str(stats), "--out", str(out)]) == 0
    return json.loads((out / "summary.json").read_text()), (out / "report.md").read_text()


@pytest.mark.parametrize("layout", ["native", "empty", "missing"])
@pytest.mark.parametrize("null_pcap", [False, True])
def test_socket_only_round_trip(tmp_path, layout, null_pcap):
    ss = tmp_path / "socket_statistics.txt"
    ss.write_text("Total: 400\nTCP: 360 (estab 320, closed 40, orphaned 0, timewait 30)\n")
    stats = tmp_path / "stats.json"
    assert main(["import-stats", "--ss", str(ss), "--out", str(stats)]) == 0
    data = json.loads(stats.read_text())
    assert data["source_type"] == "ss" and data["collector_tool"] == "ss"
    assert "pcap" not in data and data["buckets"][0]["pcap"] is None
    if layout == "empty":
        data["buckets"] = []
    elif layout == "missing":
        del data["buckets"]
    if null_pcap:
        data["pcap"] = None
    if layout != "native" or null_pcap:
        stats.write_text(json.dumps(data))
    before = stats.read_bytes()
    summary, report = analyze(tmp_path, stats)
    assert stats.read_bytes() == before
    quality = summary["data_quality"]
    assert quality["evidence_status"] == "ok"
    assert quality["usable_sources"] == ["sockets"]
    assert not quality["warnings"]
    assert summary["correlation"]["telemetry_peaks"]["max_established_tcp"] == 320
    assert summary["correlation"]["signals"] == ["high_established_tcp_sockets"]
    assert summary["correlation"]["dos_score"] == 20
    assert "Peak TCP established: 320" in report and "Peak SYN rate" not in report


def test_empty_buckets_valid_pcap_metadata(tmp_path):
    stats = tmp_path / "stats.json"
    stats.write_text(json.dumps({"buckets": [], "socket_statistics": None,
                                 "pcap": {"packets": 120, "syn_rate_per_sec": 60}}))
    summary, _ = analyze(tmp_path, stats)
    assert summary["data_quality"]["usable_sources"] == ["pcap"]
    assert summary["data_quality"]["evidence_status"] == "ok"
    assert summary["correlation"]["telemetry_peaks"]["peak_syn_rate_per_sec"] == 60


@pytest.mark.parametrize("invalid", [[], "", 0, False])
def test_reject_invalid_pcap_metadata(tmp_path, invalid):
    stats = tmp_path / "stats.json"
    stats.write_text(json.dumps({"pcap": invalid}))
    assert main(["analyze", "--pcap-summary", str(stats), "--out", str(tmp_path / "run")]) == 1


def test_null_without_observations(tmp_path):
    stats = tmp_path / "stats.json"
    stats.write_text('{"buckets": [], "pcap": null}')
    summary, _ = analyze(tmp_path, stats)
    assert summary["data_quality"]["evidence_status"] == "insufficient_evidence"
    assert summary["correlation"]["dos_score"] is None
