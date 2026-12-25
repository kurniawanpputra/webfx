from pathlib import Path
import json
import struct
from webfx.cli import main


def test_correlator_workflow(tmp_path: Path, capsys) -> None:
    ss_base = tmp_path / "ss_base.txt"
    ss_base.write_text("Total: 120\nTCP:   40 (estab 10, closed 20, orphaned 0, timewait 10)\n", encoding="utf-8")
    ss_inc = tmp_path / "ss_inc.txt"
    ss_inc.write_text("Total: 1256\nTCP:   856 (estab 650, closed 204, orphaned 0, timewait 202)\n", encoding="utf-8")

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