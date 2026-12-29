"""Scaled scoring, baselines, readable SYN rates, tolerance, provenance and Apache distress."""

import hashlib
import json
import struct
import sys
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[1] / "src"
if (_SRC / "webfx" / "cli.py").is_file() and str(_SRC) not in sys.path[:1]:
    sys.path.insert(0, str(_SRC))

from webfx import cli
from webfx.cli import main

SYN = bytes.fromhex(
    "00112233445566778899aabb0800450000280001000040060000"
    "c0a8010a0a000005c350005000000001000000005002200000000000"
)
IPV6 = bytes.fromhex("333300000001" "001122334455" "86dd") + bytes.fromhex("60000000000 03aff".replace(" ", "")) + bytes(32)


def traffic(rate, seconds=60, peers=200, minute=0, status=200):
    return "".join(
        f'198.51.{i % peers // 250}.{i % peers % 250 + 1} - - [24/Dec/2026:09:{minute:02d}:{s:02d} +0700] '
        f'"GET /{i} HTTP/1.1" {status} 5\n'
        for s in range(seconds) for i in range(s * rate, (s + 1) * rate)
    )


def entry(text, level="error", module="core", stamp="Thu Dec 24 09:00:01.5 2026"):
    return f"[{stamp}] [{module}:{level}] [pid 7:tid 9] {text}\n"


def run(root, *extra, access=None, error=None, stats=None, expected=0):
    root.mkdir(exist_ok=True)
    args = ["analyze", "--out", str(root), "--force"]
    for flag, value in (("--access", access), ("--error", error), ("--pcap-summary", stats)):
        if value is not None:
            path = root / (flag[2:] + ".in")
            path.write_text(value if isinstance(value, str) else json.dumps(value))
            args += [flag, str(path)]
    assert main([*args, *map(str, extra)]) == expected
    return json.loads((root / "summary.json").read_text()) if not expected else None


def diff(a, b, capsys, *extra):
    capsys.readouterr()
    assert main(["diff", "--run-a", str(a), "--run-b", str(b), *extra]) == 0
    return json.loads(capsys.readouterr().out)


# 1. Points scale and compare with a baseline.

def test_points_grow_with_volume_but_volume_alone_is_never_strong(tmp_path):
    scores = [run(tmp_path / str(r), access=traffic(r))["correlation"]["dos_score"] for r in (11, 100, 900)]
    assert scores == sorted(set(scores)) and scores[0] == 11 and scores[-1] == 50


def test_uncorroborated_limit_and_symptom(tmp_path):
    flood = traffic(900, peers=1)
    stats = {"buckets": [{"start_utc": "2026-12-24T02:00:00Z",
                          "pcap": {"packets": 300000, "syn_rate_per_sec": 1000.0}}]}
    alone = run(tmp_path / "a", access=flood, stats=stats)
    assert alone["correlation"]["dos_score"] == 69
    assert alone["correlation"]["score_limited"] is True
    assert "Supply --baseline" in (tmp_path / "a" / "report.md").read_text()
    failing = run(tmp_path / "b", access=traffic(900, peers=1, status=503), stats=stats)
    assert failing["correlation"]["verdict"] == "strong dos signal"


def test_same_traffic_judged_by_its_baseline(tmp_path):
    small, large = tmp_path / "small", tmp_path / "large"
    run(small, access=traffic(5))
    run(large, access=traffic(400))
    event = traffic(500)
    surge = run(tmp_path / "surge", "--baseline", small, access=event)["correlation"]
    normal = run(tmp_path / "normal", "--baseline", large, access=event)["correlation"]
    assert surge["dos_score"] == 70 and surge["verdict"] == "strong dos signal"
    assert surge["score_details"]["high_http_request_volume"]["baseline"] == 300
    assert surge["score_details"]["high_http_request_volume"]["growth"] == 100
    assert normal["dos_score"] == 0 and normal["within_baseline"] == ["high_http_request_volume"]


def test_growth_needs_a_meaningful_volume(tmp_path):
    base = tmp_path / "base"
    run(base, access=traffic(1, seconds=2))
    assert run(tmp_path / "b", "--baseline", base, access=traffic(4))["correlation"]["dos_score"] == 0


def test_known_proxy_is_not_a_concentrated_attacker(tmp_path):
    base = tmp_path / "base"
    run(base, access=traffic(20, peers=1))
    known = run(tmp_path / "known", "--baseline", base, access=traffic(25, peers=1))["correlation"]
    assert known["signals"] == []
    assert known["within_baseline"] == ["concentrated_source_ip", "high_http_request_volume"]
    other = traffic(25, peers=1).replace("198.51.0.1", "203.0.113.8")
    assert "concentrated_source_ip" in run(
        tmp_path / "other", "--baseline", base, access=other)["correlation"]["signals"]


def test_diff_scores_incident_against_run_a(tmp_path, capsys):
    a, b, c = tmp_path / "a", tmp_path / "b", tmp_path / "c"
    run(a, access=traffic(5))
    run(b, access=traffic(500))
    run(c, "--baseline", a, access=traffic(500))
    plain, prepared = diff(a, b, capsys), diff(a, c, capsys)
    assert plain["incident_against_baseline"]["dos_score"] == 70
    assert plain["deltas"] == prepared["deltas"]
    assert plain["incident_against_baseline"] == prepared["incident_against_baseline"]


@pytest.mark.parametrize("field,value", [
    ("requests", 1), ("requests", -1), ("requests", True), ("peak_rps", "5"),
    ("dominant_peers", ["x"]), ("dominant_peers", None), ("extra", 1),
])
def test_altered_baseline_measurements_are_rejected(tmp_path, field, value):
    a, b = tmp_path / "a", tmp_path / "b"
    run(a, access=traffic(300))
    run(b, "--baseline", a, access=traffic(500))
    path = b / "summary.json"
    data = json.loads(path.read_text())
    data["baseline"]["metrics"][field] = value
    path.write_text(json.dumps(data))
    assert main(["diff", "--run-a", str(a), "--run-b", str(b)]) == 1


def test_baseline_warnings_and_errors(tmp_path, capsys):
    attacked = tmp_path / "attacked"
    run(attacked, access=traffic(100, status=503))
    notes = run(tmp_path / "x", "--baseline", attacked, access=traffic(5))["baseline"]["notes"]
    assert any("attack may be hidden" in n for n in notes) and any("minute(s)" in n for n in notes)
    run(tmp_path / "y", "--baseline", tmp_path / "missing", access=traffic(1), expected=1)
    before = (attacked / "summary.json").read_bytes()
    run(attacked, "--baseline", attacked, access=traffic(1), expected=1)
    assert (attacked / "summary.json").read_bytes() == before


# 2. SYN rate from readable packets.

def capture(syns, other=()):
    record = lambda p: struct.pack("<IIII", 1766541000 // 60 * 60, 0, len(p), len(p)) + p
    return (struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            + record(SYN) * syns + b"".join(map(record, other)))


def imported(root, data):
    root.mkdir(exist_ok=True)
    (root / "c.pcap").write_bytes(data)
    assert main(["import-stats", "--pcap", str(root / "c.pcap"), "--out", str(root / "s.json")]) == 0
    return json.loads((root / "s.json").read_text())


def test_one_ipv6_packet_does_not_hide_a_syn_flood(tmp_path):
    stats = imported(tmp_path / "i", capture(6000, [IPV6]))
    assert stats["pcap"]["syn_unclassified_packets"] == 1
    assert stats["pcap"]["syn_unclassified_pct"] == 0.02
    assert stats["buckets"][0]["pcap"]["syn_rate_per_sec"] == 100
    data = run(tmp_path / "r", stats=stats)
    assert "elevated_syn_rate" in data["correlation"]["signals"]
    assert data["data_quality"]["evidence_status"] == "ok"
    assert "unreadable for SYN analysis: 0.02% (1 of 6001)" in (tmp_path / "r" / "report.md").read_text()


@pytest.mark.parametrize("unreadable,status,undecided", [(1, "comparable", False), (3000, "partial", True)])
def test_unreadable_packets_that_could_hide_a_flood(tmp_path, capsys, unreadable, status, undecided):
    flood, quiet = tmp_path / "flood", tmp_path / "quiet"
    run(flood, stats=imported(tmp_path / "i1", capture(6000)))
    data = run(quiet, stats=imported(tmp_path / "i2", capture(60, [IPV6] * unreadable)))
    assert any("could hide" in w for w in data["data_quality"]["warnings"]) is undecided
    result = diff(flood, quiet, capsys)
    assert result["comparison_status"] == status
    assert ("elevated_syn_rate" in result["resolved_signals"]) is not undecided


def test_invalid_unreadable_count_is_a_clean_error(tmp_path):
    stats = {"buckets": [{"pcap": {"packets": 5, "syn_rate_per_sec": 1.0, "syn_unclassified_packets": "3"}}]}
    run(tmp_path, stats=stats, expected=1)


# 3. Tolerance in diff.

@pytest.mark.parametrize("bad,extra,status", [
    (1, [], "comparable"), (12, [], "comparable"), (13, [], "not_comparable"),
    (1, ["--max-unparsed", "0"], "not_comparable"), (60, ["--max-unparsed", "10"], "comparable"),
])
def test_unparsed_tolerance(tmp_path, capsys, bad, extra, status):
    a, b = tmp_path / "a", tmp_path / "b"
    log = traffic(10)
    run(a, access=log)
    probe = '203.0.113.5 - - [24/Dec/2026:09:00:01 +0700] "\\x16\\x03" 400 1\n'
    run(b, access="".join(log.splitlines(True)[bad:]) + probe * bad)
    result = diff(a, b, capsys, *extra)
    assert result["comparison_status"] == status
    tolerated = [n for n in result["comparison_notes"] if "tolerance" in n]
    assert bool(tolerated) is (status == "comparable")
    assert not tolerated or f"incident {bad} (" in tolerated[0]


@pytest.mark.parametrize("value", ["-1", "51", "nan"])
def test_invalid_tolerance(tmp_path, capsys, value):
    run(tmp_path, access=traffic(1))
    assert main(["diff", "--run-a", str(tmp_path), "--run-b", str(tmp_path), f"--max-unparsed={value}"]) == 1
    assert "--max-unparsed" in capsys.readouterr().err


# 4. Hashes and time.

def test_hash_per_input_and_analysis_time(tmp_path):
    stats = imported(tmp_path / "i", capture(1))
    data = run(tmp_path / "r", access=traffic(1), error=entry("x"), stats=stats)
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

    def growing(path, **kwargs):
        result = original(path, **kwargs)
        with path.open("a") as stream:
            stream.write("new\n")
        return result

    monkeypatch.setattr(cli, "parse_log", growing)
    assert run(tmp_path, access=traffic(1))["inputs"][0]["changed_during_analysis"] is True
    assert "changed while it was read" in (tmp_path / "report.md").read_text()


# 5. Apache distress and timezones.

@pytest.mark.parametrize("text,module,hit", [
    ("AH00484: server reached MaxRequestWorkers setting, consider raising it", "mpm_event", True),
    ("AH00161: server reached MaxClients setting", "mpm_prefork", True),
    ("AH03490: scoreboard is full, not at MaxRequestWorkers.", "mpm_event", True),
    ("[client 192.0.2.1:5] AH00484: server reached MaxRequestWorkers setting", "core", False),
    ("AH00484: server reached MaxRequestWorkers setting", "php", False),
    ("AH01: user text server reached MaxRequestWorkers", "core", False),
])
def test_capacity_event(tmp_path, text, module, hit):
    data = run(tmp_path, error=entry(text, module=module))
    assert ("apache_capacity_exhausted" in data["correlation"]["signals"]) is hit
    assert data["timeline"]["capacity_events"] == int(hit)


@pytest.mark.parametrize("level,hit", [("crit", True), ("alert", True), ("emerg", True), ("warn", False)])
def test_critical_levels(tmp_path, level, hit):
    data = run(tmp_path, error=entry("AH00159: fork failed", level))
    assert data["correlation"]["dos_score"] == (10 if hit else 0)
    assert ("critical_apache_errors" in data["correlation"]["signals"]) is hit


def test_untimed_distress_is_kept(tmp_path):
    signals = run(tmp_path, error="[mpm_event:error] AH00484: server reached MaxRequestWorkers setting\n"
                                  "[core:crit] AH1\n")["correlation"]["signals"]
    assert signals == ["apache_capacity_exhausted", "critical_apache_errors"]


@pytest.mark.parametrize("zone,warn", [("UTC", True), ("+07:00", False), ("+0700", False)])
def test_timezone_disagreement(tmp_path, zone, warn):
    data = run(tmp_path, "--log-timezone", zone, access=traffic(1), error=entry("x"))
    assert any("Timezones disagree" in w for w in data["data_quality"]["warnings"]) is warn
    assert data["data_quality"]["evidence_status"] == ("partial" if warn else "ok")


def test_missing_timezone_suggests_the_recorded_one(tmp_path):
    data = run(tmp_path, access=traffic(1), error=entry("x"))
    assert any("The other log records +07:00" in w for w in data["timeline"]["warnings"])


def test_unzoned_logs_and_explicit_zones_raise_no_conflict(tmp_path):
    zoned = entry("x", stamp="2026-12-24T02:00:01Z")
    data = run(tmp_path, "--log-timezone=UTC", access=traffic(1), error=zoned)
    assert data["data_quality"]["warnings"] == []
