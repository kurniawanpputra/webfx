import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

# Prefer the source in this checkout over an older installed WebFX.
_SRC = Path(__file__).resolve().parents[1] / "src"
if (_SRC / "webfx" / "cli.py").is_file() and str(_SRC) not in sys.path[:1]:
    sys.path.insert(0, str(_SRC))

from webfx import __version__
from webfx.cli import main

PACKET = bytes.fromhex(
    "00112233445566778899aabb0800450000280001000040060000"
    "c0a8010a0a000005c350005000000001000000005002200000000000"
)
HEADER = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
RECORD = struct.pack("<IIII", 1766541000, 0, len(PACKET), len(PACKET)) + PACKET
SECTION = struct.pack("<IIIHHqI", 0x0a0d0d0a, 28, 0x1a2b3c4d, 1, 0, -1, 28)
INTERFACE = struct.pack("<IIHHII", 1, 20, 1, 0, 65535, 20)
BLOCK = struct.pack("<IIIIIII", 6, 88, 0, 0, 1, 54, 54) + PACKET + bytes(2) + struct.pack("<I", 88)
NG = SECTION + INTERFACE + BLOCK


def _write_syn_pcap(tmp_path: Path) -> Path:
    pcap_file = tmp_path / "cap.pcap"
    pcap_file.write_bytes(HEADER + RECORD)
    return pcap_file


def test_correlator_workflow(tmp_path: Path, capsys) -> None:
    ss_base = tmp_path / "ss_base.txt"
    ss_base.write_text("Total: 120\nTCP:   40 (estab 10, closed 20, orphaned 0, timewait 10)\n", encoding="utf-8")
    ss_inc = tmp_path / "ss_inc.txt"
    ss_inc.write_text("Total: 1256\nTCP:   856 (estab 650, closed 204, orphaned 0, timewait 202)\n", encoding="utf-8")

    pcap_file = _write_syn_pcap(tmp_path)

    stats_a = tmp_path / "stats_a.json"
    stats_b = tmp_path / "stats_b.json"
    assert main(["import-stats", "--ss", str(ss_base), "--pcap", str(pcap_file), "--out", str(stats_a)]) == 0
    assert main(["import-stats", "--ss", str(ss_inc), "--pcap", str(pcap_file), "--out", str(stats_b)]) == 0

    data_b = json.loads(stats_b.read_text(encoding="utf-8"))
    assert data_b["schema_version"] == "1.0"
    assert len(data_b["buckets"]) == 1
    assert data_b["buckets"][0]["pcap"]["packets"] == 1
    assert data_b["buckets"][0]["sockets"]["estab"] == 650

    access_b = tmp_path / "access_b.log"
    access_b.write_text(
        "".join('10.10.10.10 - - [24/Dec/2026:09:00:00 +0700] "GET / HTTP/1.1" 503 0\n' for _ in range(1200)),
        encoding="utf-8",
    )
    error_b = tmp_path / "error_b.log"
    error_b.write_text(
        "".join("[Thu Dec 24 09:00:00.000000 2026] [core:error] [pid 1] AH00141: server reached MaxRequestWorkers\n" for _ in range(30))
        + "non-standard line\n",
        encoding="utf-8",
    )
    conf = tmp_path / "apache2.conf"
    conf.write_text("Timeout 120\nKeepAlive On\nKeepAliveTimeout 15\n", encoding="utf-8")

    run_a = tmp_path / "run_a"
    run_b = tmp_path / "run_b"
    assert main(["analyze", "--access", str(access_b), "--conf", str(conf), "--pcap-summary", str(stats_a), "--out", str(run_a)]) == 0
    assert main(["analyze", "--access", str(access_b), "--error", str(error_b), "--conf", str(conf), "--pcap-summary", str(stats_b), "--out", str(run_b)]) == 0

    sum_b = json.loads((run_b / "summary.json").read_text(encoding="utf-8"))
    assert sum_b["correlation"]["verdict"] == "strong dos signal"
    assert len(sum_b["unparsed_error_lines"]) == 1

    capsys.readouterr()
    assert main(["diff", "--run-a", str(run_a), "--run-b", str(run_b)]) == 0
    diff_out = json.loads(capsys.readouterr().out)
    # Only run B has error.log. Socket measurements remain comparable.
    assert diff_out["comparison_status"] == "partial"
    assert diff_out["deltas"]["dos_score"] is None
    assert diff_out["deltas"]["error_total_lines"] is None
    assert "elevated_error_log_entries" in diff_out["unassessable_signals"]
    assert "elevated_error_log_entries" not in diff_out["new_signals"]
    assert "high_established_tcp_sockets" in diff_out["new_signals"]


def test_top_n_offenders_and_diff_markdown(tmp_path: Path, capsys) -> None:
    access_a = tmp_path / "access_a.log"
    access_a.write_text(
        '192.0.2.1 - - [24/Dec/2026:09:00:00 +0700] "GET /health HTTP/1.1" 200 10\n',
        encoding="utf-8",
    )
    access_b = tmp_path / "access_b.log"
    access_b.write_text(
        "".join('10.10.10.10 - - [24/Dec/2026:09:00:00 +0700] "GET /api HTTP/1.1" 503 0\n' for _ in range(4))
        + "".join('10.10.10.11 - - [24/Dec/2026:09:00:01 +0700] "GET /login HTTP/1.1" 500 0\n' for _ in range(2))
        + '10.10.10.12 - - [24/Dec/2026:09:00:02 +0700] "GET /static HTTP/1.1" 200 10\n',
        encoding="utf-8",
    )
    error_b = tmp_path / "error_b.log"
    error_b.write_text(
        "[Thu Dec 24 09:00:00.000000 2026] [core:error] [pid 1] AH00141: boom\n"
        "[Thu Dec 24 09:00:01.000000 2026] [php:warn] [pid 2] notice\n",
        encoding="utf-8",
    )

    run_a = tmp_path / "run_a"
    run_b = tmp_path / "run_b"
    assert main(["analyze", "--access", str(access_a), "--out", str(run_a), "--top-n", "2"]) == 0
    assert main(["analyze", "--access", str(access_b), "--error", str(error_b), "--out", str(run_b), "--top-n", "2"]) == 0

    summary_b = json.loads((run_b / "summary.json").read_text(encoding="utf-8"))
    assert len(summary_b["top_offenders"]["top_source_ips"]) == 2
    assert summary_b["top_offenders"]["top_source_ips"][0] == {"ip": "10.10.10.10", "count": 4}
    assert len(summary_b["top_offenders"]["top_paths"]) == 2

    report_b = (run_b / "report.md").read_text(encoding="utf-8")
    assert "## Top 2 Offenders" in report_b
    assert "`10.10.10.10`" in report_b

    capsys.readouterr()
    assert main(["diff", "--run-a", str(run_a), "--run-b", str(run_b), "--format", "md"]) == 0
    md_out = capsys.readouterr().out
    assert "# webfx Diff Summary" in md_out
    assert "| `dos_score` |" in md_out


def test_analyze_rejects_no_evidence(tmp_path: Path, capsys) -> None:
    out = tmp_path / "empty"
    assert main(["analyze", "--out", str(out)]) == 1
    assert "provide at least one" in capsys.readouterr().err
    assert not out.exists()


def _import_socket_stats(tmp_path: Path) -> Path:
    ss = tmp_path / "socket_statistics.txt"
    ss.write_text(
        "Total: 400\nTCP: 360 (estab 320, closed 40, orphaned 0, timewait 30)\n",
        encoding="utf-8",
    )
    stats = tmp_path / "stats.json"
    assert main(["import-stats", "--ss", str(ss), "--out", str(stats)]) == 0
    return stats


def test_import_stats_ss_only(tmp_path: Path) -> None:
    stats = _import_socket_stats(tmp_path)
    data = json.loads(stats.read_text(encoding="utf-8"))
    assert data["source_type"] == "ss"
    assert data["collector_tool"] == "ss"
    assert data["socket_statistics"]["tcp"]["estab"] == 320
    assert data["buckets"][0]["sockets"]["estab"] == 320
    assert data.get("pcap") is None
    assert data["buckets"][0]["pcap"] is None


def test_import_stats_pcap_only(tmp_path: Path) -> None:
    pcap = _write_syn_pcap(tmp_path)
    stats = tmp_path / "stats.json"
    assert main(["import-stats", "--pcap", str(pcap), "--out", str(stats)]) == 0
    data = json.loads(stats.read_text(encoding="utf-8"))
    assert data["source_type"] == "pcap"
    assert data["collector_tool"] == "tcpdump"
    assert data["pcap"]["packets"] == 1
    assert data["buckets"][0]["pcap"]["packets"] == 1
    assert data.get("socket_statistics") is None
    assert data["buckets"][0]["sockets"] is None


def test_analyze_excludes_one_of_1200_records(tmp_path: Path) -> None:
    access = tmp_path / "access.log"
    access.write_text(
        '192.0.2.1 - - [24/Dec/2026:09:00:00 +0700] "GET / HTTP/1.1" 503 0\n'
        + "unparseable record\n" * 1199,
        encoding="utf-8",
    )
    out = tmp_path / "run"
    assert main(["analyze", "--access", str(access), "--out", str(out)]) == 0
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    quality = summary["data_quality"]
    log = quality["logs"]["access_log"]
    assert log["total_lines"] == 1200
    assert log["parsed_lines"] == 1
    assert log["coverage_pct"] == 0.08
    assert log["eligible_for_scoring"] is False
    assert quality["usable_sources"] == []
    assert quality["evidence_status"] == "insufficient_evidence"
    assert summary["correlation"]["dos_score"] is None
    assert summary["correlation"]["signals"] == []
    assert summary["top_offenders"]["top_source_ips"] == []
    assert summary["top_offenders"]["top_paths"] == []


def test_analyze_socket_only_with_null_pcap(tmp_path: Path) -> None:
    stats = _import_socket_stats(tmp_path)
    data = json.loads(stats.read_text(encoding="utf-8"))
    data["pcap"] = None
    stats.write_text(json.dumps(data), encoding="utf-8")
    out = tmp_path / "run"
    assert main(["analyze", "--pcap-summary", str(stats), "--out", str(out)]) == 0
    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    quality = summary["data_quality"]
    assert quality["evidence_status"] == "ok"
    assert quality["usable_sources"] == ["sockets"]
    assert not quality["warnings"]
    correlation = summary["correlation"]
    assert correlation["telemetry_peaks"]["max_established_tcp"] == 320
    assert correlation["signals"] == ["high_established_tcp_sockets"]
    assert correlation["dos_score"] == 20
    report = (out / "report.md").read_text(encoding="utf-8")
    assert "Peak TCP established: 320" in report
    assert "Peak SYN rate" not in report


@pytest.mark.parametrize("data", [
    b"", b"unknown", HEADER[:10], HEADER, HEADER + RECORD[:12],
    HEADER + RECORD[:-1],
    HEADER[:4] + bytes(4) + HEADER[8:] + RECORD,
    HEADER[:16] + bytes(4) + HEADER[20:] + RECORD,
    HEADER + struct.pack("<IIII", 1, 0, 54, 53) + PACKET,
    HEADER + struct.pack("<IIII", 1, 1000000, 54, 54) + PACKET,
    HEADER + bytes(16), SECTION, NG[:-1], NG[:-4] + bytes(4), SECTION + BLOCK,
    NG[:68] + struct.pack("<I", 60) + NG[72:],
], ids=lambda b: f"capture-{len(b)}")
def test_invalid_capture_preserves_output(tmp_path, capsys, data):
    cap = tmp_path / "cap"
    cap.write_bytes(data)
    ss = tmp_path / "ss"
    ss.write_text("Total: 90\nTCP: 40 (estab 10)\n")
    out = tmp_path / "stats.json"
    args = ["import-stats", "--pcap", str(cap), "--out", str(out)]
    assert main(args) == 1
    assert not out.exists()
    out.write_bytes(b"original")
    assert main(args + ["--force", "--ss", str(ss)]) == 1
    assert out.read_bytes() == b"original" and cap.read_bytes() == data
    assert "PCAP" in capsys.readouterr().err


@pytest.mark.parametrize("order", ["<", ">"])
@pytest.mark.parametrize("magic", [0xa1b2c3d4, 0xa1b23c4d])
def test_snaplen_is_not_file_truncation(tmp_path, order, magic):
    cap = tmp_path / "cap"
    cap.write_bytes(struct.pack(order+"IHHiIII", magic, 2, 4, 0, 0, 54, 1)
                    + struct.pack(order+"IIII", 1, 0, 54, 100) + PACKET)
    out = tmp_path / "stats.json"
    assert main(["import-stats", "--pcap", str(cap), "--out", str(out)]) == 0
    assert json.loads(out.read_text())["pcap"]["packets"] == 1


def test_valid_pcapng_metadata(tmp_path):
    cap = tmp_path / "cap"
    cap.write_bytes(NG)
    out = tmp_path / "stats.json"
    assert main(["import-stats", "--pcap", str(cap), "--out", str(out)]) == 0
    assert json.loads(out.read_text())["pcap"]["format"] == "pcapng"


def _make_run(folder, *, access=None, error=None, sockets=None, conf=None):
    folder.mkdir()
    args = ["analyze", "--out", str(folder)]
    if access is not None:
        log = folder / "access.log"
        log.write_text(access, encoding="utf-8")
        args.extend(["--access", str(log)])
    if error is not None:
        log = folder / "error.log"
        log.write_text(error, encoding="utf-8")
        args.extend(["--error", str(log)])
    if sockets is not None:
        stats = folder / "stats.json"
        stats.write_text(json.dumps({"buckets": [{"sockets": sockets}]}), encoding="utf-8")
        args.extend(["--pcap-summary", str(stats)])
    if conf is not None:
        config = folder / "apache2.conf"
        config.write_text(conf, encoding="utf-8")
        args.extend(["--conf", str(config)])
    assert main(args) == 0
    return folder


def _compare_runs(capsys, a, b, fmt="json", expected=0):
    capsys.readouterr()
    assert main(["diff", "--run-a", str(a), "--run-b", str(b), "--format", fmt]) == expected
    result = capsys.readouterr()
    if expected:
        assert "Invalid summary" in result.err and not result.out
        return
    text = result.out
    return json.loads(text) if fmt == "json" else text


_BUSY = '192.0.2.1 - - [24/Dec/2026:09:00:00 +0700] "GET / HTTP/1.1" 503 0\n' * 1200


def test_missing_log_does_not_resolve_or_create_signals(tmp_path, capsys):
    a = _make_run(tmp_path / "a", access=_BUSY, sockets={"estab": 10})
    b = _make_run(tmp_path / "b", sockets={"estab": 10})
    for left, right in ((a, b), (b, a)):
        d = _compare_runs(capsys, left, right)
        assert d["comparison_status"] == "partial"
        assert d["new_signals"] == d["resolved_signals"] == []
        assert d["deltas"]["dos_score"] is None
        assert d["deltas"]["access_parsed_requests"] is None
        assert set(d["unassessable_signals"]) == {
            "high_http_request_volume", "concentrated_source_ip", "elevated_http_5xx"
        }
    md = _compare_runs(capsys, a, b, "md")
    assert "Cannot assess change" in md and "| `dos_score` | N/A |" in md


def test_disjoint_sources(tmp_path, capsys):
    a = _make_run(tmp_path / "a", access=_BUSY)
    b = _make_run(tmp_path / "b", sockets={"estab": 400})
    d = _compare_runs(capsys, a, b)
    assert d["comparison_status"] == "not_comparable"
    assert d["new_signals"] is None and d["resolved_signals"] is None
    assert all(value is None for value in d["deltas"].values())


def test_excluded_log_preserves_shared_socket_change(tmp_path, capsys):
    a = _make_run(tmp_path / "a", access=_BUSY, sockets={"estab": 10})
    b = _make_run(tmp_path / "b", access="bad\n", sockets={"estab": 400})
    d = _compare_runs(capsys, a, b)
    assert d["new_signals"] == ["high_established_tcp_sockets"]
    assert d["resolved_signals"] == []
    assert d["deltas"]["access_total_lines"] is None


def test_missing_field_versus_observed_zero(tmp_path, capsys):
    a = _make_run(tmp_path / "a", sockets={"estab": 10, "syn_recv": 70})
    b = _make_run(tmp_path / "b", sockets={"estab": 10})
    c = _make_run(tmp_path / "c", sockets={"estab": 10, "syn_recv": 0})
    missing = _compare_runs(capsys, a, b)
    assert missing["resolved_signals"] == []
    assert missing["deltas"]["dos_score"] is None
    zero = _compare_runs(capsys, a, c)
    assert zero["resolved_signals"] == ["elevated_syn_recv_sockets"]
    assert zero["deltas"]["dos_score"] == -23


def test_matched_runs_keep_numeric_deltas(tmp_path, capsys):
    a = _make_run(tmp_path / "a", access=_BUSY[:_BUSY.index("\n")+1])
    b = _make_run(tmp_path / "b", access=_BUSY)
    d = _compare_runs(capsys, a, b)
    assert d["comparison_status"] == "comparable"
    assert d["deltas"]["dos_score"] == 77
    assert d["deltas"]["access_parsed_requests"] == 1199
    assert len(d["new_signals"]) == 3
    assert _compare_runs(capsys, b, a)["resolved_signals"] == d["new_signals"]


def test_missing_config_does_not_resolve_timeout(tmp_path, capsys):
    a = _make_run(tmp_path / "a", access=_BUSY, conf="Timeout 120\n")
    b = _make_run(tmp_path / "b", access=_BUSY)
    d = _compare_runs(capsys, a, b)
    assert d["resolved_signals"] == []
    assert d["unassessable_signals"] == ["slow_read_vulnerable_timeout_config"]
    assert d["deltas"]["dos_score"] is None


def _access_records():
    # Isolate the 1,000/min threshold without triggering the independent 100/s rule.
    return [f'192.0.2.{i%100+1} - - [24/Dec/2026:09:00:{i%12:02d} +0700] "GET / HTTP/1.1" '
            f'{503 if i < 20 else 200} 0\n' for i in range(1000)]


# 21 of 1,000 lines is just above the default 2% tolerance.
@pytest.mark.parametrize("count", [21, 40])
def test_partial_access_in_both_directions(tmp_path, capsys, count):
    lines = _access_records()
    a = _make_run(tmp_path / "a", access="".join(lines))
    # Damage lines from the end so both runs keep their 5xx signal and lose volume.
    lines[-count:] = ["truncated " + line[:40] + "\n" for line in lines[-count:]]
    b = _make_run(tmp_path / "b", access="".join(lines))
    for left, right in ((a, b), (b, a)):
        d = _compare_runs(capsys, left, right)
        assert d["comparison_status"] == "not_comparable"
        assert d["deltas"]["dos_score"] is None
        assert d["new_signals"] is None and d["resolved_signals"] is None
        assert d["unassessable_signals"] == ["high_http_request_volume"]
        assert "partially parsed" in _compare_runs(capsys, left, right, "md")


def test_partial_error_log_keeps_socket_change(tmp_path, capsys):
    lines = ["[core:error] example\n"] * 20
    a = _make_run(tmp_path / "a", error="".join(lines), sockets={"estab": 1})
    b = _make_run(tmp_path / "b", error="".join(lines[:-1]) + "unknown\n", sockets={"estab": 400})
    d = _compare_runs(capsys, a, b)
    assert d["comparison_status"] == "partial"
    assert d["new_signals"] == ["high_established_tcp_sockets"]
    assert d["resolved_signals"] == []
    assert d["unassessable_signals"] == ["elevated_error_log_entries"]
    assert d["deltas"]["dos_score"] is None


@pytest.mark.parametrize("path,value", [
    ("artifacts.access_log", None), ("artifacts.access_log.total_lines", True),
    ("artifacts.access_log.parsed_requests", -1), ("artifacts.access_log.unparsed_count", 10),
    ("artifacts.access_log.status_counts", []), ("artifacts.access_log.error_5xx_count", 0),
    ("artifacts.apache_conf", []), ("artifacts.pcap_summary", {"buckets": [None]}),
    ("data_quality", None), ("data_quality.usable_sources", [[]]),
    ("data_quality.evidence_status", "partial"), ("correlation.signals", []),
    ("correlation.verdict", 7), ("correlation.dos_score", 0), ("correlation.dos_score", True),
    ("correlation.dos_score", None), ("correlation", {}), ("tool", "other"),
])
def test_malformed_summary(tmp_path, capsys, path, value):
    a = _make_run(tmp_path / "a", access="".join(_access_records()))
    b = _make_run(tmp_path / "b", access="".join(_access_records()))
    summary = b / "summary.json"
    obj = json.loads(summary.read_text())
    node = obj
    *parents, key = path.split(".")
    for name in parents:
        node = node[name]
    node[key] = value
    summary.write_text(json.dumps(obj))
    _compare_runs(capsys, a, b, expected=1)
    _compare_runs(capsys, b, a, "md", expected=1)


@pytest.mark.parametrize("prefix", [b'{"tool":"webfx",', b'{"bad":NaN,', b'{"bad":"\xff",'])
def test_bad_json_encoding_and_keys(tmp_path, capsys, prefix):
    a = _make_run(tmp_path / "a", access="".join(_access_records()))
    b = _make_run(tmp_path / "b", access="".join(_access_records()))
    path = b / "summary.json"
    path.write_bytes(prefix + path.read_bytes()[1:])
    _compare_runs(capsys, a, b, expected=1)


def test_legacy_without_quality(tmp_path, capsys):
    a = _make_run(tmp_path / "a", access="".join(_access_records()))
    b = _make_run(tmp_path / "b", access="".join(_access_records()))
    path = b / "summary.json"
    data = json.loads(path.read_text())
    del data["data_quality"]
    path.write_text(json.dumps(data))
    assert _compare_runs(capsys, a, b)["deltas"]["dos_score"] == 0


@pytest.mark.parametrize("flag", ["--ss", "--pcap"])
@pytest.mark.parametrize("alias", ["direct", "symlink", "hardlink", "parent", "relative"])
def test_import_protects_each_input(tmp_path, capsys, flag, alias):
    source_dir = tmp_path / "sources"
    source_dir.mkdir()
    ss = source_dir / "ss.txt"
    ss.write_text("Total: 120\nTCP: 40 (estab 10, timewait 10)\n")
    cap = _write_syn_pcap(source_dir)
    evidence = [ss, cap]
    before = [p.read_bytes() for p in evidence]
    target = ss if flag == "--ss" else cap
    out = tmp_path / "stats.json"
    if alias == "direct":
        out = target
    elif alias == "symlink":
        out.symlink_to(target)
    elif alias == "hardlink":
        os.link(target, out)
    elif alias == "parent":
        parent = tmp_path / "alias"
        parent.symlink_to(source_dir, target_is_directory=True)
        out = parent / target.name
    else:
        out = source_dir / ".." / source_dir.name / target.name
    assert main(["import-stats", "--ss", str(ss), "--pcap", str(cap),
                 "--out", str(out), "--force"]) == 1
    assert "Error:" in capsys.readouterr().err
    assert [p.read_bytes() for p in evidence] == before
    assert out.samefile(target)


@pytest.mark.parametrize("name", ["summary.json", "report.md"])
@pytest.mark.parametrize("flag", ["--access", "--error", "--conf", "--pcap-summary"])
@pytest.mark.parametrize("alias", ["direct", "hardlink", "symlink"])
def test_analysis_preflights_all_outputs(tmp_path, capsys, flag, name, alias):
    dest = tmp_path / name
    sibling = tmp_path / ("report.md" if name == "summary.json" else "summary.json")
    sibling.write_bytes(b"previous output")
    source = dest if alias == "direct" else tmp_path / "input"
    content = {"--access": _BUSY, "--error": "[core:error] sample\n",
               "--conf": "Timeout 120\n",
               "--pcap-summary": '{"buckets":[{"sockets":{"estab":40}}]}'}[flag]
    source.write_bytes(content.encode())
    if alias == "hardlink":
        os.link(source, dest)
    if alias == "symlink":
        dest.symlink_to(source)
    assert main(["analyze", flag, str(source), "--out", str(tmp_path), "--force"]) == 1
    assert "Error:" in capsys.readouterr().err
    assert source.read_bytes() == content.encode()
    assert dest.samefile(source)
    assert sibling.read_bytes() == b"previous output"


def test_force_replaces_normal_outputs_only(tmp_path):
    ss = tmp_path / "ss.txt"
    stats = tmp_path / "stats.json"
    ss.write_text("Total: 120\nTCP: 40 (estab 10, timewait 10)\n")
    before = ss.read_bytes()
    args = ["import-stats", "--ss", str(ss), "--out", str(stats)]
    stats.write_bytes(b"old stats")
    assert main(args) == 1
    assert stats.read_bytes() == b"old stats"
    assert main(args + ["--force"]) == 0
    assert ss.read_bytes() == before
    stats_before = stats.read_bytes()
    for name in ("summary.json", "report.md"):
        (tmp_path / name).write_bytes(b"previous")
    args = ["analyze", "--pcap-summary", str(stats), "--out", str(tmp_path)]
    assert main(args) == 1
    assert main(args + ["--force"]) == 0
    assert stats.read_bytes() == stats_before
    assert json.loads((tmp_path / "summary.json").read_text())["tool"] == "webfx"
    assert "Peak TCP established: 10" in (tmp_path / "report.md").read_text()


def test_reject_linked_report_pair(tmp_path):
    a, b = tmp_path / "summary.json", tmp_path / "report.md"
    a.write_bytes(b"previous")
    os.link(a, b)
    log = tmp_path / "access.log"
    log.write_text(_BUSY)
    assert main(["analyze", "--access", str(log), "--out", str(tmp_path), "--force"]) == 1
    assert a.samefile(b) and a.read_bytes() == b"previous"


@pytest.mark.parametrize("extra", [[], ["--force"]])
def test_reject_dangling_output_link(tmp_path, extra):
    ss = tmp_path / "ss.txt"
    ss.write_text("Total: 100\nTCP: 20 (estab 10)\n")
    out = tmp_path / "stats.json"
    target = tmp_path / "absent"
    out.symlink_to(target)
    assert main(["import-stats", "--ss", str(ss), "--out", str(out), *extra]) == 1
    assert out.is_symlink() and not target.exists()


def test_input_symlink_to_regular_output(tmp_path):
    dest = tmp_path / "stats.json"
    source = tmp_path / "ss.txt"
    dest.write_bytes(b"Total: 100\nTCP: 20 (estab 10)\n")
    source.symlink_to(dest)
    before = dest.read_bytes()
    assert main(["import-stats", "--ss", str(source), "--out", str(dest), "--force"]) == 1
    assert source.read_bytes() == before


@pytest.mark.parametrize("option,value", [
    ("--top-n", "0"), ("--top-n", "-2"),
    ("--log-timezone", "+24:00"), ("--log-timezone", "+07:60"),
    ("--log-timezone", "Jakarta"), ("--log-timezone", ""),
])
def test_bad_parameters_preserve_previous_run(tmp_path, capsys, option, value):
    root = _make_run(tmp_path / "a", access=_BUSY)
    before = {path: path.read_bytes() for path in root.iterdir()}
    assert main(["analyze", "--access", str(root / "access.log"), "--out", str(root),
                 "--force", option, value]) == 1
    assert option in capsys.readouterr().err
    assert before == {path: path.read_bytes() for path in root.iterdir()}


@pytest.mark.parametrize("timeout,keepalive,points", [
    ("60", "9", 10), ("59", "10", 10), ("59", "9999ms", 0), ("59", "10000ms", 10),
    ("nan", "inf", 0), ("-1", "0", 0),
])
def test_directive_names_ignore_case(tmp_path, timeout, keepalive, points):
    conf = f"# Timeout 60\ntImEOuT {timeout}\nKEEPALIVE on\nkeepaliveTIMEOUT {keepalive}\n"
    path = _make_run(tmp_path / "sample", access=_BUSY, conf=conf)
    summary = json.loads((path / "summary.json").read_text())
    parsed = summary["artifacts"]["apache_conf"]
    assert parsed["directives"]["Timeout"] == timeout
    assert parsed["directives"]["KeepAliveTimeout"] == keepalive
    assert "keepalive_enabled" in parsed["risk_flags"]
    assert summary["correlation"]["dos_score"] == 77 + points


@pytest.mark.parametrize("field,value", [
    ("timeline.peak_rps", 0), ("timeline.windows", []), ("timeline.clocks", {}),
    ("correlation.policy", "unknown"), ("correlation.score_points", {}),
    ("correlation.score_basis", "somewhere"), ("correlation.telemetry_peaks", {}),
    ("version", "1.1.2"), ("version", "2.0.0"), ("top_n", 0), ("log_timezone", "??"),
    ("artifacts.access_log.minutes", []), ("artifacts.access_log.top_ip_share", 0.5999),
    ("artifacts.apache_conf.risk_flags", []),
])
def test_inconsistent_timeline_rejected(tmp_path, capsys, field, value):
    root = _make_run(tmp_path / "run", access=_BUSY, conf="timeout 70")
    file = root / "summary.json"
    data = json.loads(file.read_text())
    node = data
    *parents, key = field.split(".")
    for name in parents:
        node = node[name]
    node[key] = value
    file.write_text(json.dumps(data))
    _compare_runs(capsys, root, root, expected=1)


@pytest.mark.parametrize("field,value", [
    ("start", "2026-12-24T02:01:01Z"), ("count", -10), ("top_count", 1201),
    ("active_seconds", 90), ("peak_rps", True), ("status_5xx", 0),
    ("matched", {"bad_ip": 1}), ("peers", {"192.0.2.1": 10}),
])
def test_inconsistent_minutes_rejected(tmp_path, capsys, field, value):
    root = _make_run(tmp_path / "run", access=_BUSY)
    file = root / "summary.json"
    data = json.loads(file.read_text())
    data["artifacts"]["access_log"]["minutes"][0][field] = value
    file.write_text(json.dumps(data))
    _compare_runs(capsys, root, root, expected=1)


def test_cross_version_policy_and_legacy_comparisons(tmp_path, capsys):
    # Minimal v1.1.2 socket run, including the original correlation fields.
    def legacy(name, count):
        path = tmp_path / name
        path.mkdir()
        high = count >= 300
        obj = {
            "tool": "webfx", "version": "1.1.2",
            "artifacts": {"pcap_summary": {"buckets": [{"sockets": {"estab": count}}]}},
            "correlation": {
                "dos_score": 20 if high else 0, "verdict": "low / baseline signal",
                "signals": ["high_established_tcp_sockets"] if high else [],
                "telemetry_peaks": {"max_established_tcp": count, "max_time_wait_tcp": None,
                                    "max_syn_recv_tcp": None, "peak_syn_rate_per_sec": None,
                                    "peak_pkt_rate_per_sec": None}
            }
        }
        (path / "summary.json").write_text(json.dumps(obj))
        return path

    old_a, old_b = legacy("one", 0), legacy("two", 300)
    new = _make_run(tmp_path / "new", sockets={"estab": 0})
    assert _compare_runs(capsys, old_a, old_b)["deltas"]["dos_score"] == 20
    for a, b in ((old_b, new), (new, old_b)):
        data = _compare_runs(capsys, a, b)
        assert data["comparison_status"] == "not_comparable"
        assert data["new_signals"] is None and data["resolved_signals"] is None
        assert data["deltas"]["dos_score"] is None
        assert "Different scoring policies" in _compare_runs(capsys, a, b, "md")


def test_help_and_version(capsys):
    for args, expected in [(["-v"], f"webfx {__version__}"), (["-h"], "--log-timezone"),
                           (["analyze", "-h"], "AH01382"), (["diff", "-h"], "v1.1.2"),
                           (["import-stats", "-h"], "PCAPNG")]:
        with pytest.raises(SystemExit) as exit_code:
            main(args)
        assert exit_code.value.code == 0 and expected in capsys.readouterr().out


def _shell(command, cwd):
    env = {**os.environ, "PYTHONPATH": str(_SRC)}
    return subprocess.run(["bash", "-c", command], cwd=cwd, env=env, capture_output=True, text=True)


def test_output_closed_early_is_not_an_error(tmp_path):
    root = _make_run(tmp_path / "a", access=_BUSY)
    result = _shell(f"set -o pipefail; '{sys.executable}' -m webfx.cli diff --run-a {root} --run-b {root} | true", tmp_path)
    assert result.returncode == 0 and result.stderr == ""


def test_interrupt_is_reported_without_a_traceback(tmp_path, capsys, monkeypatch):
    def stop(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr("webfx.cli.parse_log", stop)
    (tmp_path / "log").write_text(_BUSY)
    assert main(["analyze", "--access", str(tmp_path / "log"), "--out", str(tmp_path / "out")]) == 130
    assert capsys.readouterr().err == "Interrupted.\n"
    assert not (tmp_path / "out").exists()


def test_sample_evidence_gives_the_documented_result(tmp_path):
    source = Path(__file__).resolve().parents[1] / "examples"
    shutil.copytree(source, tmp_path / "examples")
    text = (source / "README.md").read_text(encoding="utf-8")
    commands = text.split("```bash\n")[1].split("```")[0].replace("webfx ", f"'{sys.executable}' -m webfx.cli ")
    result = _shell("set -e\n" + commands, tmp_path)
    assert result.returncode == 0, result.stderr
    assert "from its own report: **strong dos signal** (score: 100/100)" in result.stdout
    incident = json.loads((tmp_path / "runs" / "incident" / "summary.json").read_text())
    corr = incident["correlation"]
    assert f"score: {corr['dos_score']}/100" in text and corr["verdict"] == "strong dos signal"
    assert incident["data_quality"]["evidence_status"] == "ok"
    busiest = max(incident["timeline"]["windows"], key=lambda w: w["activity_score"])
    assert busiest["top_path"] == "/search" and len(busiest["mix_changes"]) == 4
