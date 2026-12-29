"""Traffic make-up, real-world log formats, capture formats and rotated logs."""

import gzip
import hashlib
import json
import struct
import sys
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[1] / "src"
if (_SRC / "webfx" / "cli.py").is_file() and str(_SRC) not in sys.path[:1]:
    sys.path.insert(0, str(_SRC))

from webfx.capture import is_initial_syn, parse_capture
from webfx.cli import main

TCP = struct.pack("!HHIIHHHH", 50000, 80, 1, 0, (5 << 12) | 2, 8192, 0, 0)
IP4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0, bytes(4), bytes(4)) + TCP


def ip6(kind=6, body=TCP):
    return struct.pack("!IHBB16s16s", 6 << 28, len(body), kind, 64, bytes(16), bytes(16)) + body


def ether(kind, body):
    return bytes(12) + struct.pack("!H", kind) + body


def line(second, *, minute=0, ip="110.1.2.3", path="/", status=200, ref="https://site/", agent="Firefox",
         prefix="", request=None):
    request = request if request is not None else f"GET {path} HTTP/1.1"
    return (f'{prefix}{ip} - - [24/Dec/2026:09:{minute:02d}:{second:02d} +0700] "{request}" {status} 5 '
            f'"{ref}" "{agent}"\n')


def usual(minute, count):
    return "".join(line(i % 60, minute=minute, ip=f"110.{i % 40}.2.{i % 200 + 1}", path=f"/page{i * 7 % 30}",
                        ref="-" if i % 5 == 0 else "https://site/", agent=f"Browser{i * 3 % 20}")
                   for i in range(count))


def bots(minute, count, **extra):
    return "".join(line(i % 60, minute=minute, ip=f"45.{i % 200}.7.7", **{"path": "/login", "ref": "-",
                        "agent": "bot", **extra}) for i in range(count))


def analyze(root, *args, access=(), error=(), expected=0):
    root.mkdir(exist_ok=True)
    options = ["analyze", "--out", str(root), "--force", *map(str, args)]
    for flag, texts in (("--access", access), ("--error", error)):
        for i, text in enumerate([texts] if isinstance(texts, str) else texts):
            path = root / f"{flag[2:]}{i}"
            path.write_text(text)
            options += [flag, str(path)]
    assert main(options) == expected
    return json.loads((root / "summary.json").read_text()) if not expected else None


@pytest.fixture
def baseline(tmp_path):
    analyze(tmp_path / "base", access="".join(usual(m, 200) for m in range(60)))
    return tmp_path / "base"


# Traffic make-up

def test_bot_flood_scores_above_equal_legitimate_surge(tmp_path, baseline):
    surge = analyze(tmp_path / "surge", "--baseline", baseline, access=usual(0, 1000))["correlation"]
    flood = analyze(tmp_path / "flood", "--baseline", baseline, access=usual(0, 200) + bots(0, 800))
    assert surge["verdict"] == "low / baseline signal" and surge["usual_mix"] is True
    assert flood["correlation"]["verdict"] == "strong dos signal"
    assert flood["timeline"]["windows"][0]["mix_changes"] == ["agent", "networks", "path", "referer"]
    report = (tmp_path / "flood" / "report.md").read_text()
    assert "Traffic make-up" in report and "Top path `/login`" in report
    assert "fits a legitimate surge" in (tmp_path / "surge" / "report.md").read_text()


def test_flood_that_only_doubles_traffic_is_visible(tmp_path, baseline):
    corr = analyze(tmp_path / "x", "--baseline", baseline, access=usual(0, 200) + bots(0, 190))["correlation"]
    assert corr["dos_score"] >= 40 and "automated_traffic_pattern" in corr["signals"]


def test_new_networks_add_points_only_to_growth(tmp_path, baseline):
    foreign = usual(0, 700).replace("110.", "45.")
    corr = analyze(tmp_path / "x", "--baseline", baseline, access=usual(0, 200) + foreign)["correlation"]
    assert "surge_from_new_networks" in corr["signals"]
    quiet = analyze(tmp_path / "y", "--baseline", baseline, access=usual(0, 60) + foreign[:foreign.index("\n") + 1] * 150)
    assert "surge_from_new_networks" not in quiet["correlation"]["signals"]


def test_huge_surge_is_never_discounted(tmp_path, baseline):
    corr = analyze(tmp_path / "x", "--baseline", baseline, access=usual(0, 4000))["correlation"]
    assert corr["dos_score"] == 70 and corr["usual_mix"] is False


def test_long_log_is_its_own_reference(tmp_path):
    day = "".join(usual(m, 40) for m in range(59)) + usual(59, 40) + bots(30, 400)
    more = usual(0, 40).replace(":09:", ":10:")
    data = analyze(tmp_path, access=day + more)
    assert "automated_traffic_pattern" in data["correlation"]["signals"]


def test_logs_without_agents_do_not_guess(tmp_path):
    text = "".join(f'45.1.{i % 200}.1 - - [24/Dec/2026:09:00:{i % 60:02d} +0700] "GET / HTTP/1.1" 200 1\n'
                   for i in range(400))
    row = analyze(tmp_path, access=text)["timeline"]["windows"][0]
    assert row["mix_changes"] == [] and row["top_agent"] is None


def test_errors_rising_with_traffic_are_not_a_symptom(tmp_path):
    def mixed(count):
        return usual(0, count) + line(1, status=500) * (count // 50)
    analyze(tmp_path / "base", access=mixed(1000))
    more = analyze(tmp_path / "x", "--baseline", tmp_path / "base", access=mixed(4000))["correlation"]
    assert "elevated_http_5xx" not in more["signals"] and "elevated_http_5xx" in more["within_baseline"]


def test_requests_and_their_syns_count_once(tmp_path, baseline):
    stats = tmp_path / "s.json"
    for syns, once in ((1500 / 60, True), (900, False)):
        stats.write_text(json.dumps({"buckets": [{"start_utc": "2026-12-24T02:00:00Z",
                         "pcap": {"packets": 60000, "syn_rate_per_sec": max(syns, 50.0)}}]}))
        points = analyze(tmp_path / "x", "--pcap-summary", stats, access=usual(0, 3000))["correlation"]["score_points"]
        assert (0 in (points["elevated_syn_rate"], points["high_http_request_volume"])) is once


@pytest.mark.parametrize("field,value", [("no_referer", 9999), ("top_path_count", -1), ("top_agent", 5),
                                         ("distinct_paths", 9999), ("new_network_requests", 9999)])
def test_altered_mix_is_rejected(tmp_path, baseline, field, value):
    root = tmp_path / "x"
    analyze(root, "--baseline", baseline, access=usual(0, 300))
    data = json.loads((root / "summary.json").read_text())
    data["artifacts"]["access_log"]["minutes"][0][field] = value
    (root / "summary.json").write_text(json.dumps(data))
    assert main(["diff", "--run-a", str(baseline), "--run-b", str(root)]) == 1


def test_diff_uses_networks_only_when_checked_against_run_a(tmp_path, baseline, capsys):
    incident = usual(0, 200) + bots(0, 800)
    for name, args in (("plain", ()), ("checked", ("--baseline", baseline))):
        analyze(tmp_path / name, *args, access=incident)
        capsys.readouterr()
        assert main(["diff", "--run-a", str(baseline), "--run-b", str(tmp_path / name)]) == 0
        result = json.loads(capsys.readouterr().out)
        points = result["incident_against_baseline"]["score_points"]["automated_traffic_pattern"]
        assert points == (50 if name == "checked" else 40)
        digest = hashlib.sha256((tmp_path / name / "summary.json").read_bytes()).hexdigest()
        assert result["run_b_summary_sha256"] == digest


# Log formats

def test_debian_vhost_prefix(tmp_path):
    log = analyze(tmp_path, access=line(1, prefix="www.example.id:443 ") * 3 + line(2, ip="2001:db8::1"))
    log = log["artifacts"]["access_log"]
    assert log["unparsed_count"] == 0 and log["top_vhosts"] == [["www.example.id:443", 3]]
    assert dict(log["top_ips"]) == {"110.1.2.3": 3, "2001:db8::1": 1}


@pytest.mark.parametrize("request_text", [r"\x16\x03\x01", r'GET /?q=\"a\" HTTP/1.1', "", "GET /a b c d", "-"])
def test_malformed_requests_are_kept(tmp_path, request_text):
    log = analyze(tmp_path, access=line(1, request=request_text, status=400))["artifacts"]["access_log"]
    assert log["parsed_requests"] == 1 and log["unparsed_count"] == 0


def test_query_strings_do_not_split_a_target(tmp_path):
    log = analyze(tmp_path, access="".join(line(i, path=f"/find?q={i}") for i in range(50)))
    assert log["top_offenders"]["top_paths"] == [{"path": "/find", "count": 50}]


def test_apache_22_error_log(tmp_path):
    data = analyze(tmp_path, error="[Sun Dec 04 04:47:44 2005] [error] [client 192.0.2.1] denied\n"
                                   "[Sun Dec 04 04:47:45 2005] [error] server reached MaxClients setting, consider\n")
    assert data["artifacts"]["error_log"]["unparsed_count"] == 0
    assert data["timeline"]["capacity_events"] == 1


def test_rotated_logs_are_joined(tmp_path):
    data = analyze(tmp_path, access=[usual(0, 30), usual(0, 40), usual(1, 50)])
    log = data["artifacts"]["access_log"]
    assert log["parsed_requests"] == 120 and len(log["files"]) == 3 and len(data["inputs"]) == 3
    assert [m["count"] for m in log["minutes"]] == [70, 50]


def test_same_file_twice_is_refused(tmp_path):
    analyze(tmp_path, access=[line(1), line(1)], expected=1)


# Captures

@pytest.mark.parametrize("link,packet,expected", [
    (1, ether(0x86DD, ip6()), True),
    (1, ether(0x86DD, ip6(0, bytes([6, 0]) + bytes(6) + TCP)), True),
    (1, ether(0x86DD, ip6(44, bytes([6, 0, 0, 0]) + bytes(4) + TCP)), True),
    (1, ether(0x86DD, ip6(44, bytes([6, 0, 0, 8]) + bytes(4) + TCP)), None),
    (1, ether(0x86DD, ip6(58, bytes(8))), False),
    (1, ether(0x86DD, ip6(50, bytes(40))), None),
    (1, ether(0x0026, b"\x42\x42\x03" + bytes(35)), False),
    (1, ether(0x0026, b"\xaa\xaa\x03" + bytes(35)), None),
    (1, ether(0x88CC, bytes(30)), False),
    (113, bytes(14) + b"\x08\x00" + IP4, True),
    (276, b"\x86\xdd" + bytes(18) + ip6(), True),
    (101, IP4, True), (101, ip6(), True), (0, bytes(4) + IP4, True), (105, IP4, None), (1, b"", None),
])
def test_link_types_and_headers(link, packet, expected):
    assert is_initial_syn(packet, len(packet), link) is expected


def classic(count, link=1):
    packet = ether(0x0800, IP4)
    record = struct.pack("<IIII", 1766541000, 0, len(packet), len(packet)) + packet
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link) + record * count


@pytest.mark.parametrize("cut", [1, 60, 69])
def test_cut_off_capture_keeps_complete_packets(tmp_path, cut):
    (tmp_path / "c.pcap").write_bytes(classic(5)[:-cut])
    stats = tmp_path / "s.json"
    assert main(["import-stats", "--pcap", str(tmp_path / "c.pcap"), "--out", str(stats)]) == 0
    assert json.loads(stats.read_text())["pcap"]["packets"] == 4
    data = analyze(tmp_path / "r", "--pcap-summary", stats)
    assert any("ends mid-packet" in w for w in data["data_quality"]["warnings"])


def block(kind, body):
    body += bytes(-len(body) % 4)
    size = struct.pack("<I", len(body) + 12)
    return struct.pack("<I", kind) + size + body + size


@pytest.mark.parametrize("options,units", [(b"", 10**6), (struct.pack("<HHB3x", 9, 1, 9), 10**9),
                                           (struct.pack("<HHB3x", 9, 1, 0x8A), 1024)])
def test_pcapng_rates_and_clock_resolution(options, units):
    packet = ether(0x0800, IP4)
    ticks = 1766541000 * units
    data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    data += block(1, struct.pack("<HHI", 1, 0, 65535) + options)
    data += block(6, struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(packet), len(packet)) + packet) * 6
    result = parse_capture(data)
    assert result["format"] == "pcapng" and result["syn_packets"] == 6
    assert result["buckets"][0]["start_utc"] == "2025-12-24T01:50:00Z"
    assert parse_capture(data[:-10])["packets"] == 5


def test_compressed_capture(tmp_path):
    (tmp_path / "c.pcap.gz").write_bytes(gzip.compress(classic(3)))
    assert main(["import-stats", "--pcap", str(tmp_path / "c.pcap.gz"), "--out", str(tmp_path / "s.json")]) == 0
    assert json.loads((tmp_path / "s.json").read_text())["pcap"]["packets"] == 3
