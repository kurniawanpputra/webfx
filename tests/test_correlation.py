"""Time, attribution and score controls using synthetic, offline evidence only."""

import gzip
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
