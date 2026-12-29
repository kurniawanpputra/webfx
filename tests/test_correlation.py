"""Time, attribution and score controls using synthetic, offline evidence only."""

import gzip
import hashlib
import json
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

# Run individual tests against this checkout even if an older webfx is installed.
_SRC = Path(__file__).resolve().parents[1] / "src"
if (_SRC / "webfx" / "cli.py").is_file() and str(_SRC) not in sys.path[:1]:
    sys.path.insert(0, str(_SRC))

from helpers import (
    analyze_text,
    bots,
    diff_runs,
    entry,
    line,
    traffic,
    usual,
)

from webfx.cli import main
from webfx.timeline import client_ip, minute_key, timestamp


def access(stamp="24/Dec/2026:09:00:00 +0700", status=200, ip="192.0.2.1", request="GET / HTTP/1.1"):
    return f'{ip} - - [{stamp}] "{request}" {status} 0\n'


def timeout(stamp="Thu Dec 24 09:00:01.123456 2026", kind="header", peer="192.0.2.1:55002"):
    client = f"[client {peer}] " if peer else ""
    return f"[{stamp}] [reqtimeout:info] [pid 44207:tid 44207] {client}AH01382: Request {kind} read timeout\n"


def run(root, *, log=None, error=None, zone=None, stats=None, limit=5, conf=None):
    root.mkdir(exist_ok=True)
    args = ["analyze", "--out", str(root), "--top-n", str(limit)]
    for name, value in (
        ("access", log),
        ("error", error),
        ("conf", conf),
        ("pcap-summary", json.dumps(stats) if stats is not None else None),
    ):
        if value is None:
            continue
        path = root / name
        path.write_text(value, encoding="utf-8")
        args.extend(["--" + name, str(path)])
    if zone is not None:
        args.append("--log-timezone=" + zone)
    assert main(args) == 0
    return json.loads((root / "summary.json").read_text())


def diff(a, b, capsys):
    capsys.readouterr()
    assert main(["diff", "--run-a", str(a), "--run-b", str(b)]) == 0
    return json.loads(capsys.readouterr().out)


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("01/Jan/2027:00:10:20 +0700", "2026-12-31T17:10:00Z"),
        ("31/Dec/2026:23:59:59 -0330", "2027-01-01T03:29:00Z"),
        ("Thu Dec  3 09:01:00.000002 2026", "2026-12-03T09:01:00"),
        ("Feb 29 01:10:11 2024 -0500", "2024-02-29T06:10:00Z"),
        ("2026-12-24T02:00:00.456Z", "2026-12-24T02:00:00Z"),
        ("2026-12-24 09:00:00+07:00", "2026-12-24T02:00:00Z"),
    ],
)
def test_time_normalization(raw, expected):
    assert minute_key(timestamp(raw)) == expected


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "unavailable",
        "29/Feb/2026:00:00:00 +0000",
        "20/Dec/2026:24:00:00 +0000",
        "2026-03-02T03:01:02+2460",
        "19/Abc/2026:00:00:00 +0900",
        "0001-01-01T00:01:00+1200",
    ],
)
def test_bad_time_does_not_become_epoch(raw):
    assert timestamp(raw) is None


@pytest.mark.parametrize(
    "peer,expected",
    [
        ("192.0.2.4:1025", "192.0.2.4"),
        ("192.0.2.4:70000", None),
        ("[2001:db8::1]:80", "2001:db8::1"),
        ("2001:db8::1:53210", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1"),
        ("::ffff:192.0.2.5", "192.0.2.5"),
        ("999.0.0.1:55", None),
        ("host.example:12", None),
        (None, None),
    ],
)
def test_peer_parser(peer, expected):
    assert client_ip(peer) == expected


def test_one_second_versus_one_day(tmp_path, capsys):
    a, b = tmp_path / "quiet", tmp_path / "busy"
    epoch = datetime(2026, 12, 24, tzinfo=timezone.utc)
    spread = "".join(access((epoch + timedelta(seconds=i * 72)).isoformat()) for i in reversed(range(1200)))
    quiet = run(a, log=spread)
    busy = run(b, log=access() * 1200)
    assert quiet["timeline"]["peak_rps"] == 1
    assert quiet["correlation"]["dos_score"] == 0
    assert busy["timeline"]["peak_rps"] == 1200
    assert busy["timeline"]["burst_minutes"] == 1
    assert busy["correlation"]["dos_score"] == 47
    result = diff(a, b, capsys)
    assert result["deltas"]["access_parsed_requests"] == 0
    assert result["deltas"]["dos_score"] == 47
    assert result["temporal_deltas"]["peak_rps"] == 1199
    assert result["temporal_deltas"]["ah01382"] is None
    assert diff(b, a, capsys)["temporal_deltas"]["peak_rps"] == -1199


@pytest.mark.parametrize(
    "count,active,burst,sustained",
    [
        (99, 1, 0, 0),
        (100, 1, 1, 0),
        (599, 30, 0, 0),
        (600, 29, 0, 0),
        (600, 30, 0, 1),
    ],
)
def test_volume_edges_and_diverse_peers(tmp_path, count, active, burst, sustained):
    lines = "".join(
        access(f"24/Dec/2026:09:00:{i % active:02d} +0700", ip=f"192.0.2.{1 + i % 100}") for i in range(count)
    )
    data = run(tmp_path, log=lines)
    assert data["timeline"]["burst_minutes"] == burst
    assert data["timeline"]["sustained_minutes"] == sustained
    assert data["correlation"]["dos_score"] == (10 if burst or sustained else 0)
    assert data["correlation"]["verdict"] == "low / baseline signal"


@pytest.mark.parametrize("first,expected", [(14999, False), (15000, True), (15001, True)])
def test_ip_concentration_without_rounding(tmp_path, first, expected):
    log = access() * first + access(ip="192.0.2.2") * (25000 - first)
    data = run(tmp_path, log=log)
    assert ("concentrated_source_ip" in data["correlation"]["signals"]) is expected
    assert data["artifacts"]["access_log"]["top_ip_share"] == first / 25000


def test_same_events_in_ten_seconds_and_over_a_day(tmp_path, capsys):
    a, b = tmp_path / "day", tmp_path / "burst"
    start = datetime(2026, 12, 23, tzinfo=timezone.utc)
    log = "".join(timeout((start + timedelta(seconds=i * 864)).isoformat()) for i in range(100))
    burst = "".join(
        timeout(f"Wed Dec 23 20:48:2{i % 10}.044575 2026", "body" if i < 65 else "header") for i in range(100)
    )
    day = run(a, error=log)
    event = run(b, error=burst, zone="+07:00")
    assert day["timeline"]["ah01382"] == event["timeline"]["ah01382"] == 100
    assert event["timeline"]["windows"][0]["start"] == "2026-12-23T13:48:00Z"
    assert event["timeline"]["http_408"] is None
    assert event["timeline"]["header_timeouts"] == 35
    assert event["timeline"]["body_timeouts"] == 65
    assert event["timeline"]["top_timeout_sources"]["ah01382"] == [{"ip": "192.0.2.1", "count": 100}]
    assert day["correlation"]["dos_score"] == 0
    assert event["correlation"]["dos_score"] == 54
    assert "elevated_http_5xx" not in event["correlation"]["signals"]
    assert "elevated_error_log_entries" not in event["correlation"]["signals"]
    result = diff(a, b, capsys)
    assert result["temporal_deltas"]["peak_timeouts_per_minute"] == 99
    assert result["temporal_deltas"]["slow_http_minutes"] == 1
    assert result["temporal_deltas"]["ah01382"] == 0
    assert "request_timeout_burst" in result["new_signals"]


@pytest.mark.parametrize(
    "zone,windows,matched", [(None, 2, False), ("UTC", 2, False), ("+0700", 1, True), ("-0500", 2, False)]
)
def test_paired_408_and_ah01382(tmp_path, zone, windows, matched):
    log = access(status=408, request="-", ip="2001:db8::1") * 40
    err = timeout(peer="[2001:0db8::1]:8080") * 20
    data = run(tmp_path, log=log, error=err, zone=zone)
    t = data["timeline"]
    assert len(t["windows"]) == windows
    assert t["peak_timeouts_per_minute"] == 40
    assert t["http_408"] == 40 and t["ah01382"] == 20
    assert data["correlation"]["dos_score"] == 46
    matches = [peer for w in t["windows"] for peer in w["matched_peers"]]
    assert matches == (
        [{"ip": "2001:db8::1", "requests": 40, "http_408": 40, "ah01382": 20}] if matched else []
    )
    assert ("Same-minute peer matches" in (tmp_path / "report.md").read_text()) is matched


def test_no_fake_timeout_from_message_text(tmp_path):
    lines = (
        timeout().replace("reqtimeout:info", "core:info")
        + timeout().replace("AH01382:", "AH00000:")
        + timeout().replace("AH01382:", "user text AH01382:")
        + timeout(kind="handshake")
    ) * 20
    data = run(tmp_path, error=lines)
    assert data["timeline"]["ah01382"] == 0
    assert not data["correlation"]["signals"]


def test_no_fake_time_overlap_at_minute_boundary(tmp_path):
    log = access("2026-12-24T02:00:59Z", status=503) * 20
    err = timeout("2026-12-24T02:01:00Z") * 20
    data = run(tmp_path, log=log, error=err)
    assert data["correlation"]["dos_score"] == 40
    assert len(data["timeline"]["windows"]) == 2
    assert all(not w["matched_peers"] for w in data["timeline"]["windows"])
    assert "elevated_http_5xx" in data["correlation"]["signals"]


def test_missing_peer_and_non_408_share_no_extra_points(tmp_path):
    err = timeout(peer=None).replace(":info]", ":error]") * 20
    data = run(tmp_path, log=access() * 2, error=err, zone="+07:00")
    assert data["timeline"]["top_timeout_sources"]["ah01382"] == []
    assert data["timeline"]["windows"][0]["matched_peers"] == []
    assert data["correlation"]["dos_score"] == 40
    assert "elevated_error_log_entries" not in data["correlation"]["signals"]


def test_limits_and_ties_do_not_affect_scoring(tmp_path):
    err = "".join(timeout(peer=f"192.0.2.{ip}:31755") * 10 for ip in (2, 1))
    log = "".join(access(ip=f"192.0.2.{ip}") for ip in range(1, 13))
    narrow = run(tmp_path / "one", error=err, log=log, zone="+0700", limit=1)
    wide = run(tmp_path / "all", error=err, log=log, zone="+0700", limit=12)
    assert narrow["correlation"] == wide["correlation"]
    assert narrow["timeline"]["top_timeout_sources"]["ah01382"] == [{"ip": "192.0.2.1", "count": 10}]
    assert len(wide["top_offenders"]["top_source_ips"]) == 12
    assert len(wide["timeline"]["windows"][0]["matched_peers"]) == 2
    assert "concentrated_reqtimeout_source" not in wide["correlation"]["signals"]


def test_rotated_logs_and_explicit_offset_override(tmp_path):
    a, e = tmp_path / "access.gz", tmp_path / "error.log.gz"
    a.write_bytes(gzip.compress(access(status=408).encode() * 19))
    e.write_bytes(gzip.compress(timeout("Thu Dec 24 02:00:00.123 2026 +0000").encode() * 19))
    assert (
        main(
            [
                "analyze",
                "--access",
                str(a),
                "--error",
                str(e),
                "--log-timezone=-05:00",
                "--out",
                str(tmp_path),
            ]
        )
        == 0
    )
    result = json.loads((tmp_path / "summary.json").read_text())
    assert result["correlation"]["dos_score"] == 0
    assert len(result["timeline"]["windows"]) == 1
    assert result["timeline"]["peak_timeouts_per_minute"] == 19


@pytest.mark.parametrize("minute,score", [(0, 67), (1, 47)])
def test_real_capture_bucket_alignment(tmp_path, minute, score):
    sec = int(datetime(2026, 12, 24, 2, minute, tzinfo=timezone.utc).timestamp())
    packet = bytes.fromhex(
        "00112233445566778899aabb0800"
        "450000280001000040060000c0a8010a0a000005"
        "c350005000000001000000005002200000000000"
    )
    cap = tmp_path / "data.pcap"
    cap.write_bytes(
        struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        + (struct.pack("<IIII", sec, 100, len(packet), len(packet)) + packet) * 3000
    )
    stats = tmp_path / "stats.json"
    assert main(["import-stats", "--pcap", str(cap), "--out", str(stats)]) == 0
    data = run(tmp_path, log=access() * 1200, stats=json.loads(stats.read_text()))
    assert data["correlation"]["dos_score"] == score
    assert len(data["timeline"]["windows"]) == 1 + minute
    assert "elevated_syn_rate" in data["correlation"]["signals"]


def test_points_and_explanations_match_score_cap(tmp_path):
    data = run(
        tmp_path,
        log=access(status=503) * 1000,
        error=timeout() * 20,
        zone="+0700",
        conf="Timeout 120\nKeepAliveTimeout 15\n",
    )
    corr = data["correlation"]
    assert set(corr["explanations"]) == set(corr["signals"])
    assert sum(corr["score_points"].values()) == 125
    assert corr["dos_score"] == 100
    assert "Scoring rationale" in (tmp_path / "report.md").read_text()


def test_clock_change_keeps_independent_socket_comparison(tmp_path, capsys):
    a, b = tmp_path / "local", tmp_path / "utc"
    run(a, error=timeout() * 20, stats={"buckets": [{"sockets": {"estab": 20}}]})
    run(b, error=timeout(), zone="+0700", stats={"buckets": [{"sockets": {"estab": 300}}]})
    result = diff(a, b, capsys)
    assert result["comparison_status"] == "partial"
    assert "request_timeout_burst" in result["unassessable_signals"]
    assert result["new_signals"] == ["high_established_tcp_sockets"]
    assert result["resolved_signals"] == []
    assert result["temporal_deltas"]["ah01382"] is None
    assert result["deltas"]["dos_score"] is None


def test_mixed_clocks_are_visible_but_never_compared(tmp_path, capsys):
    a, b = tmp_path / "mixed", tmp_path / "utc"
    data = run(a, log=access("24/Dec/2026:02:00:00") * 55 + access() * 55)
    run(b, log=access() * 110)
    assert len(data["timeline"]["windows"]) == 2
    assert data["timeline"]["peak_rps"] == 55
    assert data["timeline"]["incomplete_sources"] == ["access_log"]
    result = diff(a, b, capsys)
    assert result["comparison_status"] == "not_comparable"
    assert result["temporal_deltas"]["peak_rps"] is None


def test_http_408_without_error_log_is_not_an_ah01382_event(tmp_path):
    data = run(tmp_path, log=access(status=408, request="-") * 20)
    assert data["timeline"]["http_408"] == 20
    assert data["timeline"]["slow_http_minutes"] is None
    assert data["timeline"]["ah01382"] is None
    assert data["correlation"]["dos_score"] == 40
    assert "request_timeout_burst" not in data["correlation"]["signals"]


def test_markdown_temporal_delta_and_missing_values(tmp_path, capsys):
    a, b = tmp_path / "a", tmp_path / "b"
    run(a, error=timeout() * 2)
    run(b, error=timeout() * 32)
    capsys.readouterr()
    assert main(["diff", "--run-a", str(a), "--run-b", str(b), "--format", "md"]) == 0
    text = capsys.readouterr().out
    assert "| `ah01382` | 30 |" in text
    assert "| `peak_rps` | N/A |" in text
    assert "| `dos_score` | 44 |" in text


@pytest.fixture
def baseline(tmp_path):
    analyze_text(tmp_path / "base", access="".join(usual(m, 200) for m in range(60)))
    return tmp_path / "base"


def test_points_grow_with_volume_but_volume_alone_is_never_strong(tmp_path):
    scores = [analyze_text(tmp_path / str(r), access=traffic(r))["correlation"]["dos_score"] for r in (11, 100, 900)]
    assert scores == sorted(set(scores)) and scores[0] == 11 and scores[-1] == 50


def test_uncorroborated_limit_and_symptom(tmp_path):
    flood = traffic(900, peers=1)
    stats = {"buckets": [{"start_utc": "2026-12-24T02:00:00Z",
                          "pcap": {"packets": 300000, "syn_rate_per_sec": 1000.0}}]}
    alone = analyze_text(tmp_path / "a", access=flood, stats=stats)
    assert alone["correlation"]["dos_score"] == 69
    assert alone["correlation"]["score_limited"] is True
    assert "Supply --baseline" in (tmp_path / "a" / "report.md").read_text()
    failing = analyze_text(tmp_path / "b", access=traffic(900, peers=1, status=503), stats=stats)
    assert failing["correlation"]["verdict"] == "strong dos signal"


def test_same_traffic_judged_by_its_baseline(tmp_path):
    small, large = tmp_path / "small", tmp_path / "large"
    analyze_text(small, access=traffic(5))
    analyze_text(large, access=traffic(400))
    event = traffic(500)
    surge = analyze_text(tmp_path / "surge", "--baseline", small, access=event)["correlation"]
    normal = analyze_text(tmp_path / "normal", "--baseline", large, access=event)["correlation"]
    assert surge["dos_score"] == 70 and surge["verdict"] == "strong dos signal"
    assert surge["score_details"]["high_http_request_volume"]["baseline"] == 300
    assert surge["score_details"]["high_http_request_volume"]["growth"] == 100
    assert normal["dos_score"] == 0 and normal["within_baseline"] == ["high_http_request_volume"]


def test_growth_needs_a_meaningful_volume(tmp_path):
    base = tmp_path / "base"
    analyze_text(base, access=traffic(1, seconds=2))
    assert analyze_text(tmp_path / "b", "--baseline", base, access=traffic(3))["correlation"]["dos_score"] == 0


def test_known_proxy_is_not_a_concentrated_attacker(tmp_path):
    base = tmp_path / "base"
    analyze_text(base, access=traffic(20, peers=1))
    known = analyze_text(tmp_path / "known", "--baseline", base, access=traffic(25, peers=1))["correlation"]
    assert known["signals"] == []
    assert known["within_baseline"] == ["concentrated_source_ip", "high_http_request_volume"]
    other = traffic(25, peers=1).replace("198.51.0.1", "203.0.113.8")
    assert "concentrated_source_ip" in analyze_text(
        tmp_path / "other", "--baseline", base, access=other)["correlation"]["signals"]


def test_diff_scores_incident_against_run_a(tmp_path, capsys):
    a, b, c = tmp_path / "a", tmp_path / "b", tmp_path / "c"
    analyze_text(a, access=traffic(5))
    analyze_text(b, access=traffic(500))
    analyze_text(c, "--baseline", a, access=traffic(500))
    plain, prepared = diff_runs(a, b, capsys), diff_runs(a, c, capsys)
    assert plain["incident_against_baseline"]["dos_score"] == 70
    assert plain["deltas"] == prepared["deltas"]
    assert plain["incident_against_baseline"] == prepared["incident_against_baseline"]


@pytest.mark.parametrize("field,value", [
    ("requests", 1), ("requests", -1), ("requests", True), ("peak_rps", "5"),
    ("dominant_peers", ["x"]), ("dominant_peers", None), ("extra", 1),
])
def test_altered_baseline_measurements_are_rejected(tmp_path, field, value):
    a, b = tmp_path / "a", tmp_path / "b"
    analyze_text(a, access=traffic(300))
    analyze_text(b, "--baseline", a, access=traffic(500))
    path = b / "summary.json"
    data = json.loads(path.read_text())
    data["baseline"]["metrics"][field] = value
    path.write_text(json.dumps(data))
    assert main(["diff", "--run-a", str(a), "--run-b", str(b)]) == 1


def test_baseline_warnings_and_errors(tmp_path, capsys):
    attacked = tmp_path / "attacked"
    analyze_text(attacked, access=traffic(100, status=503))
    notes = analyze_text(tmp_path / "x", "--baseline", attacked, access=traffic(5))["baseline"]["notes"]
    assert any("attack may be hidden" in n for n in notes) and any("minute(s)" in n for n in notes)
    analyze_text(tmp_path / "y", "--baseline", tmp_path / "missing", access=traffic(1), expected=1)
    before = (attacked / "summary.json").read_bytes()
    analyze_text(attacked, "--baseline", attacked, access=traffic(1), expected=1)
    assert (attacked / "summary.json").read_bytes() == before


@pytest.mark.parametrize("text,module,hit", [
    ("AH00484: server reached MaxRequestWorkers setting, consider raising it", "mpm_event", True),
    ("AH00161: server reached MaxClients setting", "mpm_prefork", True),
    ("AH03490: scoreboard is full, not at MaxRequestWorkers.", "mpm_event", True),
    ("[client 192.0.2.1:5] AH00484: server reached MaxRequestWorkers setting", "core", False),
    ("AH00484: server reached MaxRequestWorkers setting", "php", False),
    ("AH01: user text server reached MaxRequestWorkers", "core", False),
])
def test_capacity_event(tmp_path, text, module, hit):
    data = analyze_text(tmp_path, error=entry(text, module=module))
    assert ("apache_capacity_exhausted" in data["correlation"]["signals"]) is hit
    assert data["timeline"]["capacity_events"] == int(hit)


@pytest.mark.parametrize("level,hit", [("crit", True), ("alert", True), ("emerg", True), ("warn", False)])
def test_critical_levels(tmp_path, level, hit):
    data = analyze_text(tmp_path, error=entry("AH00159: fork failed", level))
    assert data["correlation"]["dos_score"] == (10 if hit else 0)
    assert ("critical_apache_errors" in data["correlation"]["signals"]) is hit


def test_untimed_distress_is_kept(tmp_path):
    signals = analyze_text(tmp_path, error="[mpm_event:error] AH00484: server reached MaxRequestWorkers setting\n"
                                  "[core:crit] AH1\n")["correlation"]["signals"]
    assert signals == ["apache_capacity_exhausted", "critical_apache_errors"]


def test_bot_flood_scores_above_equal_legitimate_surge(tmp_path, baseline):
    surge = analyze_text(tmp_path / "surge", "--baseline", baseline, access=usual(0, 1000))["correlation"]
    flood = analyze_text(tmp_path / "flood", "--baseline", baseline, access=usual(0, 200) + bots(0, 800))
    assert surge["verdict"] == "low / baseline signal" and surge["usual_mix"] is True
    assert flood["correlation"]["verdict"] == "strong dos signal"
    assert flood["timeline"]["windows"][0]["mix_changes"] == ["agent", "networks", "path", "referer"]
    report = (tmp_path / "flood" / "report.md").read_text()
    assert "Traffic make-up" in report and "Top path `/login`" in report
    assert "fits a legitimate surge" in (tmp_path / "surge" / "report.md").read_text()


def test_flood_that_only_doubles_traffic_is_visible(tmp_path, baseline):
    corr = analyze_text(tmp_path / "x", "--baseline", baseline, access=usual(0, 200) + bots(0, 190))["correlation"]
    assert corr["dos_score"] >= 40 and "automated_traffic_pattern" in corr["signals"]


def test_new_networks_add_points_only_to_growth(tmp_path, baseline):
    foreign = usual(0, 700).replace("110.", "45.")
    corr = analyze_text(tmp_path / "x", "--baseline", baseline, access=usual(0, 200) + foreign)["correlation"]
    assert "surge_from_new_networks" in corr["signals"]
    quiet = analyze_text(tmp_path / "y", "--baseline", baseline, access=usual(0, 60) + foreign[:foreign.index("\n") + 1] * 150)
    assert "surge_from_new_networks" not in quiet["correlation"]["signals"]


def test_huge_surge_is_never_discounted(tmp_path, baseline):
    corr = analyze_text(tmp_path / "x", "--baseline", baseline, access=usual(0, 4000))["correlation"]
    assert corr["dos_score"] == 70 and corr["usual_mix"] is False


def test_long_log_is_its_own_reference(tmp_path):
    day = "".join(usual(m, 40) for m in range(59)) + usual(59, 40) + bots(30, 400)
    more = usual(0, 40).replace(":09:", ":10:")
    data = analyze_text(tmp_path, access=day + more)
    assert "automated_traffic_pattern" in data["correlation"]["signals"]


def test_logs_without_agents_do_not_guess(tmp_path):
    text = "".join(f'45.1.{i % 200}.1 - - [24/Dec/2026:09:00:{i % 60:02d} +0700] "GET / HTTP/1.1" 200 1\n'
                   for i in range(400))
    row = analyze_text(tmp_path, access=text)["timeline"]["windows"][0]
    assert row["mix_changes"] == [] and row["top_agent"] is None


def test_errors_rising_with_traffic_are_not_a_symptom(tmp_path):
    def mixed(count):
        return usual(0, count) + line(1, status=500) * (count // 50)
    analyze_text(tmp_path / "base", access=mixed(1000))
    more = analyze_text(tmp_path / "x", "--baseline", tmp_path / "base", access=mixed(4000))["correlation"]
    assert "elevated_http_5xx" not in more["signals"] and "elevated_http_5xx" in more["within_baseline"]


def test_requests_and_their_syns_count_once(tmp_path, baseline):
    stats = tmp_path / "s.json"
    for syns, once in ((1500 / 60, True), (900, False)):
        stats.write_text(json.dumps({"buckets": [{"start_utc": "2026-12-24T02:00:00Z",
                         "pcap": {"packets": 60000, "syn_rate_per_sec": max(syns, 50.0)}}]}))
        points = analyze_text(tmp_path / "x", "--pcap-summary", stats, access=usual(0, 3000))["correlation"]["score_points"]
        assert (0 in (points["elevated_syn_rate"], points["high_http_request_volume"])) is once


@pytest.mark.parametrize("field,value", [("no_referer", 9999), ("top_path_count", -1), ("top_agent", 5),
                                         ("distinct_paths", 9999), ("new_network_requests", 9999)])
def test_altered_mix_is_rejected(tmp_path, baseline, field, value):
    root = tmp_path / "x"
    analyze_text(root, "--baseline", baseline, access=usual(0, 300))
    data = json.loads((root / "summary.json").read_text())
    data["artifacts"]["access_log"]["minutes"][0][field] = value
    (root / "summary.json").write_text(json.dumps(data))
    assert main(["diff", "--run-a", str(baseline), "--run-b", str(root)]) == 1


def test_diff_uses_networks_only_when_checked_against_run_a(tmp_path, baseline, capsys):
    incident = usual(0, 200) + bots(0, 800)
    for name, args in (("plain", ()), ("checked", ("--baseline", baseline))):
        analyze_text(tmp_path / name, *args, access=incident)
        capsys.readouterr()
        assert main(["diff", "--run-a", str(baseline), "--run-b", str(tmp_path / name)]) == 0
        result = json.loads(capsys.readouterr().out)
        points = result["incident_against_baseline"]["score_points"]["automated_traffic_pattern"]
        assert points == (50 if name == "checked" else 40)
        digest = hashlib.sha256((tmp_path / name / "summary.json").read_bytes()).hexdigest()
        assert result["run_b_summary_sha256"] == digest


def test_reading_notes_for_an_overloaded_server(tmp_path, capsys):
    analyze_text(tmp_path / "base", access=traffic(5))
    data = analyze_text(tmp_path / "busy", "--baseline", tmp_path / "base", access=traffic(200, status=503))
    assert data["correlation"]["verdict"] == "strong dos signal"
    assert "legitimate visitors overloading" in data["reading_notes"][0]
    assert "does not show that the activity was malicious" in data["reading_notes"][1]
    report = (tmp_path / "busy" / "report.md").read_text()
    assert all(f"- **Note:** {note}" in report for note in data["reading_notes"])
    assert diff_runs(tmp_path / "base", tmp_path / "busy", capsys)["reading_notes"] == data["reading_notes"]


@pytest.mark.parametrize("count,noted", [(9, False), (10, True), (19, True), (20, False)])
def test_timeouts_just_under_the_cutoff_are_mentioned(tmp_path, count, noted):
    for name, texts, label in (
        ("a", {"access": line(1, status=408) * count}, "HTTP 408"),
        ("e", {"error": timeout() * count}, "AH01382"),
    ):
        data = analyze_text(tmp_path / name, **texts)
        assert any(f"{count} {label}" in note for note in data["reading_notes"]) is noted
        assert data["correlation"]["dos_score"] == (40 if count == 20 else 0)


@pytest.mark.parametrize("case,expected", [
    ("partial", "from its own report: **strong dos signal** (score: 100/100)"),
    ("other", "a different baseline, `"),
    ("without", "Incident not scored against this baseline"),
    ("full", "scored against this baseline: **strong dos signal** (score: 100/100)"),
])
def test_diff_leads_with_the_score_against_a_baseline(tmp_path, capsys, case, expected):
    base, other, incident = tmp_path / "base", tmp_path / "other", tmp_path / "incident"
    analyze_text(base, access=traffic(5))
    analyze_text(other, access=traffic(6))
    options = {"partial": ["--baseline", base], "other": ["--baseline", other]}.get(case, [])
    # Sockets exist only in the incident, so the runs are partly comparable.
    stats = None if case == "full" else {"buckets": [{"sockets": {"estab": 400}}]}
    analyze_text(incident, *options, access=traffic(200, status=503), stats=stats)
    result = diff_runs(base, incident, capsys)
    assert result["comparison_status"] == ("comparable" if case == "full" else "partial")
    assert (result["incident_report"] or {}).get("used_run_a") is {"partial": True, "other": False}.get(case)
    assert bool(result["reading_notes"]) is (case != "without")
    assert main(["diff", "--run-a", str(base), "--run-b", str(incident), "--format", "md"]) == 0
    text = capsys.readouterr().out
    assert expected in text
    assert text.index("ncident ") < text.index("Each run on its own, without a baseline:") < text.index("- Baseline: ")
