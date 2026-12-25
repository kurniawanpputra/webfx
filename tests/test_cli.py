from pathlib import Path
import json
import sys
import struct
# Prefer the source in this checkout over an older installed WebFX.
_SRC = Path(__file__).resolve().parents[1] / "src"
if (_SRC / "webfx" / "cli.py").is_file() and str(_SRC) not in sys.path[:1]:
    sys.path.insert(0, str(_SRC))

from webfx.cli import main


def _write_syn_pcap(tmp_path: Path) -> Path:
    # Classic PCAP header + 1 Ethernet/IPv4/TCP SYN packet
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    eth_ip_tcp_syn = bytes.fromhex(
        "00112233445566778899aabb0800"
        "450000280001000040060000c0a8010a0a000005"
        "c350005000000001000000005002200000000000"
    )
    phdr = struct.pack("<IIII", 1766541000, 0, len(eth_ip_tcp_syn), len(eth_ip_tcp_syn))
    pcap_file = tmp_path / "cap.pcap"
    pcap_file.write_bytes(ghdr + phdr + eth_ip_tcp_syn)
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
    assert diff_out["deltas"]["dos_score"] > 0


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
