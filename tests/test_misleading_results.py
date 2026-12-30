"""Results that would mislead an investigator: hidden attacks, damaged evidence and look-alikes."""

import gzip
import json
import random
import struct
import time
from pathlib import Path

import pytest
from helpers import TCP, analyze_text, block, bots, classic, diff_runs, entry, imported, line, traffic, usual

import webfx
from webfx.capture import parse_capture
from webfx.cli import main

NEAR = ("AH10159: server is within MinSpareThreads of MaxRequestWorkers, "
        "consider raising the MaxRequestWorkers setting")
REACHED = "AH00484: server reached MaxRequestWorkers setting, consider raising the MaxRequestWorkers setting"
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


def named(text, user):
    return text.replace(" - - [", f" - {user} [")


def normal_day(root):
    analyze_text(root, access="".join(usual(minute, 80) for minute in range(12)), error=entry("ready", "notice"))
    return root


# Log lines that hide from the parser

@pytest.mark.parametrize("user", [
    "john doe", "a b c", " lead", "x [y] z", "a\\\"b c", '""',
    # A forged timestamp and request. Apache escapes the quotes.
    'a [01/Jan/2020:00:00:00 +0000] \\"GET /fake HTTP/1.1\\" 200 5',
])
@pytest.mark.parametrize("prefix", ["", "www.example.id:443 "])
def test_login_names_with_spaces_are_parsed(tmp_path, user, prefix):
    data = analyze_text(tmp_path, access=named(line(7, path="/admin", status=401, prefix=prefix), user))
    log = data["artifacts"]["access_log"]
    assert log["unparsed_count"] == 0 and log["status_counts"] == {"401": 1}
    assert log["top_paths"] == [["/admin", 1]] and log["top_ips"] == [["110.1.2.3", 1]]
    assert log["minutes"][0]["start"] == "2026-12-24T02:00:00Z"
    assert log["top_vhosts"] == ([["www.example.id:443", 1]] if prefix else [])


def test_flood_with_spaced_login_names_is_scored(tmp_path):
    base = normal_day(tmp_path / "base")
    flood = usual(20, 80) + named(bots(20, 3000, status=401), "a b")
    data = analyze_text(tmp_path / "b", "--baseline", base, access=flood, error=entry("ready", "notice"))
    assert data["correlation"]["dos_score"] >= 70


@pytest.mark.parametrize("text", ["1.1.1.1 - " + "a [" * 200_000, "1.1.1.1 - " + "[a] " * 200_000,
                                  "1.1.1.1 - " + "\\a " * 200_000, "a:1 " * 200_000, "1.1.1.1 - -" + " " * 300_000])
def test_hostile_lines_do_not_stall_the_parser(tmp_path, text):
    started = time.monotonic()
    analyze_text(tmp_path, access=text)
    assert time.monotonic() - started < 5


# A low verdict needs all the evidence

@pytest.mark.parametrize("bad", [
    "unreadable\n" * 50,
    traffic(2, seconds=30).replace("24/Dec/2026", "24/???/2026"),
])
def test_quiet_error_log_cannot_vouch_for_a_lost_access_log(tmp_path, bad):
    data = analyze_text(tmp_path, access=bad, error=entry("ready", "notice"))
    corr = data["correlation"]
    assert corr["dos_score"] is None and corr["verdict"] == "inconclusive"
    assert corr["withheld_score"] == 0 and corr["unassessed_sources"] == ["access_log"]
    report = (tmp_path / "report.md").read_text()
    assert "low / baseline signal" not in report and "missing part could hold the attack" in report


def test_strong_evidence_survives_a_lost_log(tmp_path):
    data = analyze_text(tmp_path, access="unreadable\n", stats={"buckets": [{"sockets": {"syn_recv": 900}}]})
    assert data["correlation"]["dos_score"] >= 40 and data["correlation"]["withheld_score"] is None


def test_empty_error_log_is_not_lost_evidence(tmp_path):
    data = analyze_text(tmp_path, access=line(1), error="")
    assert data["correlation"]["verdict"] == "low / baseline signal"


def test_two_inconclusive_runs_can_be_compared_without_a_score(tmp_path, capsys):
    for name in ("a", "b"):
        analyze_text(tmp_path / name, access="unreadable\n", stats={"buckets": [{"sockets": {"estab": 400}}]})
    result = diff_runs(tmp_path / "a", tmp_path / "b", capsys)
    assert result["comparison_status"] == "partial" and result["deltas"]["dos_score"] is None
    assert main(["diff", "--run-a", str(tmp_path / "a"), "--run-b", str(tmp_path / "b"), "--format", "md"]) == 0


# Gzip and capture damage

def test_gzip_is_recognized_by_content(tmp_path):
    (tmp_path / "access.log").write_bytes(gzip.compress(traffic(5).encode()))
    (tmp_path / "plain.gz").write_text(entry("ready", "notice"))
    assert main(["analyze", "--access", str(tmp_path / "access.log"), "--error", str(tmp_path / "plain.gz"),
                 "--out", str(tmp_path / "o")]) == 0
    artifacts = json.loads((tmp_path / "o" / "summary.json").read_text())["artifacts"]
    assert artifacts["access_log"]["parsed_requests"] == 300 and artifacts["error_log"]["parsed_lines"] == 1


def gz_run(root, data, *extra):
    root.mkdir()
    (root / "a.gz").write_bytes(data)
    assert main(["analyze", "--access", str(root / "a.gz"), "--out", str(root), *extra]) == 0
    return json.loads((root / "summary.json").read_text())


@pytest.mark.parametrize("harm", ["cut", "flip"])
def test_damaged_gzip_log_keeps_its_readable_part(tmp_path, capsys, harm):
    text = "".join(usual(minute, 80) for minute in range(50))
    whole = gzip.compress(text.encode())
    half = len(whole) // 2
    data = gz_run(tmp_path / "bad", whole[:half] if harm == "cut" else whole[:half] + b"\xff" * 64 + whole[half + 64:])
    log = data["artifacts"]["access_log"]
    assert log["parsed_requests"] > 500 and log["damaged_files"]
    assert data["correlation"]["verdict"] == "inconclusive" and data["data_quality"]["evidence_status"] == "partial"
    gz_run(tmp_path / "good", whole)
    result = diff_runs(tmp_path / "good", tmp_path / "bad", capsys)
    assert result["comparison_status"] == "not_comparable" and "Damaged" in " ".join(result["comparison_notes"])


def test_damaged_baseline_is_flagged(tmp_path):
    whole = gzip.compress("".join(usual(minute, 80) for minute in range(50)).encode())
    gz_run(tmp_path / "base", whole[:len(whole) // 2])
    data = analyze_text(tmp_path / "b", "--baseline", tmp_path / "base", access=usual(5, 80))
    assert any("could not be assessed in full" in note for note in data["baseline"]["notes"])


def test_corrupt_packet_record_keeps_earlier_packets(tmp_path):
    good = classic(100)
    size = (len(good) - 24) // 100
    data = bytearray(good)
    at = 24 + 60 * size
    data[at + 8:at + 12] = b"\xff" * 4
    stats = imported(tmp_path, bytes(data))
    assert stats["pcap"]["packets"] == 60 and stats["pcap"]["damaged_at_byte"] == at
    result = analyze_text(tmp_path / "run", access=traffic(1), stats=stats)
    assert result["correlation"]["verdict"] == "inconclusive"
    assert "damaged data after byte" in (tmp_path / "run" / "report.md").read_text()


def test_corrupt_first_record_is_still_an_error():
    data = bytearray(classic(2))
    data[32:36] = b"\xff" * 4
    with pytest.raises(ValueError, match="Invalid PCAP record at byte 24"):
        parse_capture(bytes(data))


def test_damaged_gzip_capture_keeps_earlier_packets(tmp_path):
    rng = random.Random(3)
    packet = bytes(12) + b"\x08\x00" + struct.pack("!BBHHHBBH8s", 0x45, 0, 540, 1, 0, 64, 6, 0, bytes(8)) + TCP
    head = classic(0)
    records = b"".join(struct.pack("<IIII", 1766541000, 0, 554, 554) + packet + rng.randbytes(500) for _ in range(400))
    whole = gzip.compress(head + records)
    stats = imported(tmp_path, whole[:len(whole) // 2])
    assert 100 < stats["pcap"]["packets"] < 300 and stats["pcap"]["damaged_at_byte"] is not None


def test_corrupt_pcapng_block_keeps_earlier_packets():
    section = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    interface = block(1, struct.pack("<HHI", 1, 0, 65535))
    ticks = 1766541000 * 1_000_000
    frame = bytes(12) + b"\x08\x06" + bytes(28)
    packet = block(6, struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(frame), len(frame)) + frame)
    good = section + interface + packet * 3
    result = parse_capture(good + struct.pack("<III", 6, 0xFFFFFFF0, 0) + packet)
    assert result["packets"] == 3 and result["damaged_at_byte"] == len(good)
    assert parse_capture(good)["damaged_at_byte"] is None


# Apache settings and capacity

def test_near_capacity_is_reported(tmp_path):
    data = analyze_text(tmp_path / "near", access=line(1), error=entry(NEAR, module="mpm_event"))
    assert data["correlation"]["score_points"] == {"apache_near_capacity": 10}
    data = analyze_text(tmp_path / "both", access=line(1), error=entry(NEAR, module="mpm_event")
                        + entry(REACHED, module="mpm_event"))
    assert data["correlation"]["score_points"] == {"apache_capacity_exhausted": 25, "apache_near_capacity": 0}


@pytest.mark.parametrize("text,module", [(f"[client 1.2.3.4:5] {NEAR}", "mpm_event"), (NEAR, "cgi")])
def test_near_capacity_cannot_be_forged(tmp_path, text, module):
    assert not analyze_text(tmp_path, access=line(1), error=entry(text, module=module))["correlation"]["signals"]


@pytest.mark.parametrize("timeout,points", [("60", 0), ("61", 10), ("300", 10)])
def test_default_apache_timeout_is_not_a_risk(tmp_path, timeout, points):
    (tmp_path / "conf").write_text(f"Timeout {timeout}\nKeepAliveTimeout 5\n")
    assert analyze_text(tmp_path, "--conf", tmp_path / "conf", access=line(1))["correlation"]["dos_score"] == points


# Crawlers

def crawl(count, agent=GOOGLEBOT, **extra):
    return "".join(line(i % 60, minute=20, ip="66.249.66.1", path=f"/page{i}", ref="-", agent=agent, **extra)
                   for i in range(count))


def test_routine_crawl_is_not_rated_strong(tmp_path):
    base = normal_day(tmp_path / "base")
    data = analyze_text(tmp_path / "b", "--baseline", base, access=usual(20, 80) + crawl(250))
    corr = data["correlation"]
    assert corr["crawler"] == "Googlebot" and corr["dos_score"] == 69 and corr["score_limited"]
    assert "automated_traffic_pattern" in corr["signals"]
    report = (tmp_path / "b" / "report.md").read_text()
    assert "claim to be Googlebot" in report and "claims to be a known crawler" in report
    same = analyze_text(tmp_path / "c", "--baseline", base, access=usual(20, 80) + crawl(250, agent="python"))
    assert same["correlation"]["dos_score"] >= 70 and same["correlation"]["crawler"] is None


@pytest.mark.parametrize("text", [crawl(3000), crawl(250) + crawl(100, status=503)])
def test_attacker_cannot_hide_behind_a_crawler_name(tmp_path, text):
    base = normal_day(tmp_path / "base")
    data = analyze_text(tmp_path / "b", "--baseline", base, access=usual(20, 80) + text)
    assert data["correlation"]["crawler"] == "Googlebot" and data["correlation"]["dos_score"] >= 70


# Notes, versions and layout

def test_missing_baseline_is_pointed_out(tmp_path):
    base = normal_day(tmp_path / "base")
    alone = analyze_text(tmp_path / "a", access=usual(20, 80))
    against = analyze_text(tmp_path / "b", "--baseline", base, access=usual(20, 80))
    assert any("No baseline was used" in note for note in alone["reading_notes"])
    assert not any("No baseline was used" in note for note in against["reading_notes"])


def test_runs_from_the_next_patch_release_stay_comparable(tmp_path, monkeypatch, capsys):
    analyze_text(tmp_path / "a", access=traffic(5))
    for module in ("webfx.runs", "webfx.compare", "webfx.cli", "webfx.report"):
        monkeypatch.setattr(f"{module}.__version__", "1.5.1")
    analyze_text(tmp_path / "b", "--baseline", tmp_path / "a", access=traffic(100))
    assert diff_runs(tmp_path / "a", tmp_path / "b", capsys)["comparison_status"] == "comparable"


def test_changelog_describes_this_version():
    changelog = Path(__file__).resolve().parents[1] / "CHANGELOG.md"
    assert f"\n## {webfx.__version__}\n" in changelog.read_text(encoding="utf-8")
