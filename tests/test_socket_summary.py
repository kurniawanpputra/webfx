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


@pytest.mark.parametrize("syn_recv", [None, 0, 70])
def test_missing_vs_measured_syn_recv(tmp_path, syn_recv):
    ss = tmp_path / "ss.txt"
    extra = "" if syn_recv is None else f", synrecv {syn_recv}"
    ss.write_text(f"Total: 200\nTCP: 150 (estab 10, timewait 10{extra})\n")
    stats = tmp_path / "stats.json"
    assert main(["import-stats", "--ss", str(ss), "--out", str(stats)]) == 0
    summary, report = analyze(tmp_path, stats)
    corr = summary["correlation"]
    peaks = corr["telemetry_peaks"]
    assert peaks["max_syn_recv_tcp"] == syn_recv
    assert peaks["peak_pkt_rate_per_sec"] is None
    assert peaks["peak_syn_rate_per_sec"] is None
    assert corr["dos_score"] == (20 if syn_recv == 70 else 0)
    display = "N/A" if syn_recv is None else str(syn_recv)
    assert f"SYN_RECV: {display}" in report
    assert "Access log lines: N/A" in report


@pytest.mark.parametrize("field,label", [
    ("estab", "established"), ("time_wait", "TIME_WAIT"), ("syn_recv", "SYN_RECV")
])
@pytest.mark.parametrize("reading", [None, 0])
def test_socket_fallback_preserves_unknowns(tmp_path, field, label, reading):
    stats = tmp_path / "stats.json"
    tcp = {"estab": 3, "time_wait": 4, "syn_recv": 5}
    if reading is None:
        del tcp[field]
    else:
        tcp[field] = reading
    stats.write_text(json.dumps({"socket_statistics": {"tcp": tcp}, "buckets": []}))
    summary, report = analyze(tmp_path, stats)
    key = "max_established_tcp" if field == "estab" else f"max_{field}_tcp"
    assert summary["correlation"]["telemetry_peaks"][key] == reading
    assert f"{label}: {'N/A' if reading is None else '0'}" in report


@pytest.mark.parametrize("rate", [None, 0, 50])
def test_packet_bucket_syn_rate(tmp_path, rate):
    stats = tmp_path / "stats.json"
    stats.write_text(json.dumps({"buckets": [
        {"pcap": {"packets": 60, "syn_rate_per_sec": rate}}
    ]}))
    summary, report = analyze(tmp_path, stats)
    peaks = summary["correlation"]["telemetry_peaks"]
    assert peaks["peak_syn_rate_per_sec"] == rate
    assert peaks["peak_pkt_rate_per_sec"] == 1
    assert peaks["max_established_tcp"] is None
    assert summary["correlation"]["dos_score"] == (20 if rate == 50 else 0)
    assert "Peak SYN rate/sec: " + ("N/A" if rate is None else str(rate)) in report


def test_peak_skips_unobserved_buckets(tmp_path):
    stats = tmp_path / "stats.json"
    stats.write_text(json.dumps({"buckets": [
        {"sockets": {"estab": None}, "pcap": None},
        {"sockets": {"estab": 320}, "pcap": {"packets": 15000}},
        {"sockets": {"estab": 0}, "pcap": {"packets": 60, "syn_rate_per_sec": 0}},
        {"sockets": None, "pcap": {"packets": None}},
    ]}))
    summary, _ = analyze(tmp_path, stats)
    assert summary["correlation"]["telemetry_peaks"] == {
        "max_established_tcp": 320, "max_time_wait_tcp": None,
        "max_syn_recv_tcp": None, "peak_syn_rate_per_sec": 0,
        "peak_pkt_rate_per_sec": 250,
    }
    assert summary["correlation"]["dos_score"] == 30


def test_whole_capture_is_not_a_one_minute_bucket(tmp_path):
    stats = tmp_path / "stats.json"
    stats.write_text('{"pcap":{"packets":15000,"syn_rate_per_sec":0}}')
    summary, report = analyze(tmp_path, stats)
    assert summary["correlation"]["telemetry_peaks"]["peak_pkt_rate_per_sec"] is None
    assert "Peak pkt rate/sec: N/A" in report


def test_no_activity_has_no_measured_peaks(tmp_path):
    stats = tmp_path / "stats.json"
    stats.write_text('{"socket_statistics":null,"pcap":null}')
    summary, report = analyze(tmp_path, stats)
    peaks = summary["correlation"]["telemetry_peaks"]
    assert len(peaks) == 5 and all(value is None for value in peaks.values())
    assert summary["correlation"]["dos_score"] is None
    assert "score: N/A" in report
