import json
import sys
from pathlib import Path

import pytest

# Prefer the source in this checkout over an older installed WebFX.
_SRC = Path(__file__).resolve().parents[1] / "src"
if (_SRC / "webfx" / "cli.py").is_file() and str(_SRC) not in sys.path[:1]:
    sys.path.insert(0, str(_SRC))

from helpers import analyze_text, diff_runs, line, traffic, usual

from webfx.cli import main

LINE = '192.0.2.1 - - [24/Dec/2026:09:00:00 +0700] "GET / HTTP/1.1" 503 0\n'


def analyze(root, valid, total, *, error=False, network=False):
    root.mkdir(exist_ok=True)
    log = root / "input.log"
    line = "[core:error] test\n" if error else LINE
    log.write_text(line * valid + "bad\n" * (total - valid))
    args = ["analyze", "--error" if error else "--access", str(log), "--out", str(root)]
    if network:
        stats = root / "stats.json"
        stats.write_text('{"buckets":[{"sockets":{"estab":650}}]}')
        args += ["--pcap-summary", str(stats)]
    assert main(args) == 0
    return json.loads((root / "summary.json").read_text())


@pytest.mark.parametrize("error", [False, True])
@pytest.mark.parametrize("parsed,total,status", [
    (0, 1200, "insufficient_evidence"), (1, 1200, "insufficient_evidence"),
    (599, 1200, "insufficient_evidence"), (600, 1200, "partial"),
    (900, 1200, "partial"), (1200, 1200, "ok"),
    (6000, 12001, "insufficient_evidence"),
])
def test_boundary(tmp_path, parsed, total, status, error):
    data = analyze(tmp_path, parsed, total, error=error)
    assert data["data_quality"]["evidence_status"] == status
    assert (data["correlation"]["dos_score"] is None) == (status == "insufficient_evidence")


@pytest.mark.parametrize("error", [False, True])
def test_keep_independent_evidence(tmp_path, error):
    data = analyze(tmp_path, 599, 1200, network=True, error=error)
    assert data["data_quality"]["evidence_status"] == "partial"
    assert data["data_quality"]["usable_sources"] == ["sockets"]
    # A low result from the sockets alone must not stand in for the unreadable log.
    assert data["correlation"]["dos_score"] is None
    assert data["correlation"]["withheld_score"] == 24
    assert data["correlation"]["verdict"] == "inconclusive"
    assert data["correlation"]["signals"] == ["high_established_tcp_sockets"]
    assert not any(data["top_offenders"].values())
    assert "Excluded from scoring" in (tmp_path / "report.md").read_text()


def test_diff(tmp_path, capsys):
    a, b = tmp_path / "a", tmp_path / "b"
    analyze(a, 1200, 1200)
    analyze(b, 1, 1200)
    capsys.readouterr()
    assert main(["diff", "--run-a", str(a), "--run-b", str(b)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["deltas"]["dos_score"] is None
    assert result["resolved_signals"] is None


@pytest.mark.parametrize("valid,score", [(1, None), (599, None), (600, 66), (1200, 77)])
def test_timestamp_coverage_is_independent(tmp_path, valid, score):
    eligible = score is not None
    log = tmp_path / "access"
    log.write_text(LINE * valid + LINE.replace("Dec", "???") * (1200 - valid))
    assert main(["analyze", "--access", str(log), "--out", str(tmp_path)]) == 0
    data = json.loads((tmp_path / "summary.json").read_text())
    quality = data["data_quality"]["logs"]["access_log"]
    assert quality["coverage_pct"] == 100 and quality["timed_lines"] == valid
    assert quality["eligible_for_timing"] is eligible
    assert data["timeline"]["peak_rps"] == (valid if eligible else None)
    assert data["correlation"]["dos_score"] == score


def test_low_coverage_timeouts_are_excluded_even_when_clustered(tmp_path):
    error = tmp_path / "error"
    msg = ("[Thu Dec 24 09:00:01.000000 2026] [reqtimeout:info] [client 192.0.2.1:54123] "
           "AH01382: Request body read timeout\n")
    error.write_text(msg * 100 + "broken\n" * 101)
    assert main(["analyze", "--error", str(error), "--out", str(tmp_path)]) == 0
    data = json.loads((tmp_path / "summary.json").read_text())
    assert data["data_quality"]["logs"]["error_log"]["eligible_for_timing"] is False
    assert data["timeline"]["slow_http_minutes"] is None
    assert data["timeline"]["top_timeout_sources"]["ah01382"] == []
    assert not data["correlation"]["signals"]


def test_partial_error_log_cannot_resolve_slow_http(tmp_path, capsys):
    msg = ("[Thu Dec 24 09:00:01 2026] [reqtimeout:info] [client 192.0.2.1:54123] "
           "AH01382: Request header read timeout\n")
    a, b = tmp_path / "complete", tmp_path / "partial"
    for root, content in [(a, msg * 20), (b, msg * 19 + "bad\n")]:
        root.mkdir()
        path = root / "error"
        path.write_text(content)
        assert main(["analyze", "--error", str(path), "--out", str(root)]) == 0
    capsys.readouterr()
    assert main(["diff", "--run-a", str(a), "--run-b", str(b)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["new_signals"] is None and result["resolved_signals"] is None
    assert "request_timeout_burst" in result["unassessable_signals"]
    assert result["temporal_deltas"]["header_timeouts"] is None


@pytest.mark.parametrize("bad,extra,status", [
    (1, [], "comparable"), (12, [], "comparable"), (13, [], "not_comparable"),
    (1, ["--max-unparsed", "0"], "not_comparable"), (60, ["--max-unparsed", "10"], "comparable"),
])
def test_unparsed_tolerance(tmp_path, capsys, bad, extra, status):
    a, b = tmp_path / "a", tmp_path / "b"
    log = traffic(10)
    analyze_text(a, access=log)
    broken = '203.0.113.5 - - [24/Dec/2026:09:00:01\n'
    analyze_text(b, access="".join(log.splitlines(True)[bad:]) + broken * bad)
    result = diff_runs(a, b, capsys, *extra)
    assert result["comparison_status"] == status
    tolerated = [n for n in result["comparison_notes"] if "tolerance" in n]
    assert bool(tolerated) is (status == "comparable")
    assert not tolerated or f"incident {bad} (" in tolerated[0]


@pytest.mark.parametrize("value", ["-1", "51", "nan"])
def test_invalid_tolerance(tmp_path, capsys, value):
    analyze_text(tmp_path, access=traffic(1))
    assert main(["diff", "--run-a", str(tmp_path), "--run-b", str(tmp_path), f"--max-unparsed={value}"]) == 1
    assert "--max-unparsed" in capsys.readouterr().err


def test_debian_vhost_prefix(tmp_path):
    log = analyze_text(tmp_path, access=line(1, prefix="www.example.id:443 ") * 3 + line(2, ip="2001:db8::1"))
    log = log["artifacts"]["access_log"]
    assert log["unparsed_count"] == 0 and log["top_vhosts"] == [["www.example.id:443", 3]]
    assert dict(log["top_ips"]) == {"110.1.2.3": 3, "2001:db8::1": 1}


@pytest.mark.parametrize("request_text", [r"\x16\x03\x01", r'GET /?q=\"a\" HTTP/1.1', "", "GET /a b c d", "-"])
def test_malformed_requests_are_kept(tmp_path, request_text):
    log = analyze_text(tmp_path, access=line(1, request=request_text, status=400))["artifacts"]["access_log"]
    assert log["parsed_requests"] == 1 and log["unparsed_count"] == 0


def test_query_strings_do_not_split_a_target(tmp_path):
    log = analyze_text(tmp_path, access="".join(line(i, path=f"/find?q={i}") for i in range(50)))
    assert log["top_offenders"]["top_paths"] == [{"path": "/find", "count": 50}]


def test_apache_22_error_log(tmp_path):
    data = analyze_text(tmp_path, error="[Sun Dec 04 04:47:44 2005] [error] [client 192.0.2.1] denied\n"
                                   "[Sun Dec 04 04:47:45 2005] [error] server reached MaxClients setting, consider\n")
    assert data["artifacts"]["error_log"]["unparsed_count"] == 0
    assert data["timeline"]["capacity_events"] == 1


def test_rotated_logs_are_joined(tmp_path):
    data = analyze_text(tmp_path, access=[usual(0, 30), usual(0, 40), usual(1, 50)])
    log = data["artifacts"]["access_log"]
    assert log["parsed_requests"] == 120 and len(log["files"]) == 3 and len(data["inputs"]) == 3
    assert [m["count"] for m in log["minutes"]] == [70, 50]


def test_same_file_twice_is_refused(tmp_path):
    analyze_text(tmp_path, access=[line(1), line(1)], expected=1)
