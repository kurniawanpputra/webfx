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
    # The untimed socket snapshot cannot establish overlap with this packet peak.
    assert set(summary["correlation"]["signals"]) == {"high_established_tcp_sockets", "high_packet_rate"}
    assert summary["correlation"]["score_points"] == {"high_established_tcp_sockets": 20}
    assert summary["correlation"]["dos_score"] == 20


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


@pytest.mark.parametrize("text", [
    "", "\n\n", "unknown", "Total: 3", "TCP: 2 (estab 1)",
    "Total: 0\nTCP: 0 ()", "Total: -1\nTCP: 1 (estab 1)",
    "Total: 10\nTCP: 1 (estab -1)", "Total: 8\nTCP: 7 (estab 4.2)",
    "Total: 50\nTCP: 45 (estab 1, estab 2)", "Total: 5\nTCP: 3 (foo 3)",
    "Total: 80\nTCP: 8 (estab 1, timewait 4, time_wait 5)",
    "Total: 1\nTCP: 2 (estab 1)\nTotal: 2\nTCP: 2 (estab 1)",
    "Total: 1\nTCP: 2 (estab 18446744073709551616)",
])
def test_reject_malformed_snapshot_before_replacement(tmp_path, capsys, text):
    ss = tmp_path / "ss.txt"
    ss.write_text(text)
    out = tmp_path / "stats.json"
    out.write_text("previous run")
    assert main(["import-stats", "--ss", str(ss), "--out", str(out), "--force"]) == 1
    assert "Error:" in capsys.readouterr().err
    assert out.read_text() == "previous run" and ss.read_text() == text


@pytest.mark.parametrize("text,estab,wait,syn", [
    ("Total: 2\nTCP: 14 (estab 0, closed 12, orphaned 0, timewait 0)", 0, 0, None),
    ("Total: 0\nTCP: 0 (estab 0, timewait 0, synrecv 0)", 0, 0, 0),
    ("Total: 300 (kernel 600)\nTCP: 61 (estab 7, orphaned 0, syn-recv 2, timewait 13/0)", 7, 13, 2),
    ("Total: 100\nTCP: 40 (time_wait 7, syn_recv 6)\nTransport Total IP IPv6", None, 7, 6),
])
def test_snapshot_variants(tmp_path, text, estab, wait, syn):
    ss, out = tmp_path / "ss.txt", tmp_path / "stats.json"
    ss.write_text(text)
    assert main(["import-stats", "--ss", str(ss), "--out", str(out)]) == 0
    result = json.loads(out.read_text())
    metrics = result["socket_statistics"]["tcp"]
    assert (metrics["estab"], metrics["time_wait"], metrics["syn_recv"]) == (estab, wait, syn)
    assert result["socket_time_utc"] is None
    summary, _ = analyze(tmp_path, out)
    assert summary["timeline"]["windows"] == []
    assert summary["timeline"]["peak_rps"] is None


@pytest.mark.parametrize("field", ["estab", "timewait", "synrecv"])
def test_impossible_socket_counter(tmp_path, field):
    ss, out = tmp_path / "ss.txt", tmp_path / "stats.json"
    ss.write_text(f"Total: 12\nTCP: 10 ({field} 11)\n")
    assert main(["import-stats", "--ss", str(ss), "--out", str(out)]) == 1
    assert not out.exists()


def test_missing_snapshot_field_cannot_resolve_a_signal(tmp_path, capsys):
    a, b = tmp_path / "a", tmp_path / "b"
    for folder, snapshots in [(a, [{"estab": 400, "time_wait": 10}]),
                              (b, [{"estab": 10, "time_wait": 20}, {"time_wait": 200}])]:
        folder.mkdir()
        path = folder / "stats.json"
        path.write_text(json.dumps({"buckets": [{"sockets": s} for s in snapshots]}))
        analyze(folder, path)
    capsys.readouterr()
    assert main(["diff", "--run-a", str(a / "run"), "--run-b", str(b / "run")]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["comparison_status"] == "partial"
    assert data["unassessable_signals"] == ["high_established_tcp_sockets"]
    assert data["new_signals"] == ["elevated_time_wait_sockets"]
    assert data["resolved_signals"] == []
    assert data["deltas"]["dos_score"] is None
