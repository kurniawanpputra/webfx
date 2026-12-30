"""Regression tests for incomplete PCAP header visibility and rate semantics."""

import gzip
import json
import struct
from argparse import Namespace
from pathlib import Path

import pytest
from helpers import (
    IP4,
    TCP,
    UNREADABLE,
    analyze_text,
    block,
    capture,
    classic,
    diff_runs,
    ether,
    imported,
    ip6,
)

from webfx.capture import is_initial_syn, parse_capture
from webfx.cli import main
from webfx.compare import cmd_diff
from webfx.evidence import assess_evidence
from webfx.runs import Run, _observable_signals, _partial_network_rules

MAGIC = None


def _parse_pcap_classic(data, _magic):
    return parse_capture(data)


def _ethernet_ipv4_tcp(flags=0x02):
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 40, 1, 0x4000, 64, 6, 0,
        bytes((192, 0, 2, 10)), bytes((198, 51, 100, 5)),
    )
    tcp = struct.pack(
        "!HHIIHHHH",
        50000, 80, 1, 0, (5 << 12) | flags, 8192, 0, 0,
    )
    return ethernet + ipv4 + tcp


def _ethernet_ipv4_udp():
    ethernet = bytes.fromhex("00112233445566778899aabb0800")
    ipv4 = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 28, 2, 0x4000, 64, 17, 0,
        bytes((192, 0, 2, 10)), bytes((198, 51, 100, 5)),
    )
    udp = struct.pack("!HHHH", 50000, 53, 8, 0)
    return ethernet + ipv4 + udp


def _ethernet_arp():
    ethernet = bytes.fromhex("00112233445566778899aabb0806")
    return ethernet + bytes(28)


def _ethernet_ipv6():
    ethernet = bytes.fromhex("00112233445566778899aabb86dd")
    ipv6 = struct.pack(
        "!IHBB16s16s", (6 << 28), 20, 6, 64,
        bytes.fromhex("20010db8000000000000000000000001"),
        bytes.fromhex("20010db8000000000000000000000002"),
    )
    tcp = struct.pack("!HHIIHHHH", 50000, 80, 1, 0, (5 << 12) | 0x02, 8192, 0, 0)
    return ethernet + ipv6 + tcp


def _capture(records, link_type=1):
    """Build classic little-endian PCAP records.

    Each record is (timestamp_seconds, captured_packet, original_length).
    """
    global_header = struct.pack(
        "<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link_type
    )
    chunks = [global_header]
    for timestamp, packet, original_length in records:
        chunks.append(struct.pack("<IIII", timestamp, 0, len(packet), original_length))
        chunks.append(packet)
    return b"".join(chunks)


def test_complete_ipv4_tcp_capture_reports_observed_syn_rate():
    packet = _ethernet_ipv4_tcp(flags=0x02)
    result = _parse_pcap_classic(_capture([(120, packet, len(packet))]), MAGIC)

    assert result["syn_packets"] == 1
    assert result["syn_rate_per_sec"] == 1.0
    assert result["syn_observation_complete"] is True
    assert result["syn_unclassified_packets"] == 0
    bucket = result["buckets"][0]["pcap"]
    assert bucket["syn_rate_per_sec"] == pytest.approx(0.0167, abs=1e-7)
    assert bucket["syn_observation_complete"] is True


def test_truncated_tcp_flags_are_unknown_not_zero():
    packet = _ethernet_ipv4_tcp(flags=0x02)
    truncated = packet[:40]  # Ethernet + IPv4 + only six TCP bytes; no flags byte.
    result = _parse_pcap_classic(_capture([(120, truncated, len(packet))]), MAGIC)

    assert result["packets"] == 1
    assert result["syn_packets"] is None
    assert result["syn_rate_per_sec"] is None
    assert result["syn_observation_complete"] is False
    assert result["syn_unclassified_packets"] == 1
    bucket = result["buckets"][0]["pcap"]
    assert bucket["syn_rate_per_sec"] is None
    assert bucket["syn_observation_complete"] is False
    assert bucket["syn_unclassified_packets"] == 1


def test_unreadable_frame_keeps_rate_from_readable_packets():
    full = _ethernet_ipv4_tcp(flags=0x02)
    truncated = full[:40]
    result = _parse_pcap_classic(
        _capture([(120, full, len(full)), (121, truncated, len(full))]), MAGIC
    )

    bucket = result["buckets"][0]["pcap"]
    assert bucket["packets"] == 2
    assert bucket["syn_rate_per_sec"] == pytest.approx(0.0167, abs=1e-7)
    assert bucket["syn_unclassified_pct"] == result["syn_unclassified_pct"] == 50.0
    assert bucket["syn_observation_complete"] is False
    assert result["syn_packets"] == 1


def test_unreadable_minute_is_null_without_erasing_complete_minute():
    full = _ethernet_ipv4_tcp(flags=0x02)
    truncated = full[:40]
    result = _parse_pcap_classic(
        _capture([(120, full, len(full)), (180, truncated, len(full))]), MAGIC
    )

    by_start = {row["start_utc"]: row["pcap"] for row in result["buckets"]}
    assert by_start["1970-01-01T00:02:00Z"]["syn_rate_per_sec"] == pytest.approx(0.0167, abs=1e-7)
    assert by_start["1970-01-01T00:03:00Z"]["syn_rate_per_sec"] is None
    assert result["syn_packets"] == 1


def test_ipv6_syn_is_classified():
    packet = _ethernet_ipv6()
    result = _parse_pcap_classic(_capture([(120, packet, len(packet))]), MAGIC)
    assert result["syn_packets"] == 1
    assert result["syn_observation_complete"] is True


def test_non_tcp_ipv4_and_arp_are_observed_zero_not_unknown():
    udp = _ethernet_ipv4_udp()
    arp = _ethernet_arp()
    result = _parse_pcap_classic(
        _capture([(120, udp, len(udp)), (121, arp, len(arp))]), MAGIC
    )
    assert result["syn_packets"] == 0
    assert result["syn_rate_per_sec"] == 0.0
    assert result["syn_observation_complete"] is True


def test_non_ethernet_link_type_does_not_claim_zero_syns():
    raw_ipv4 = bytes.fromhex("450000280001400040060000c000020ac6336405") + bytes(20)
    result = _parse_pcap_classic(_capture([(120, raw_ipv4, len(raw_ipv4))], link_type=105), MAGIC)
    assert result["syn_packets"] is None
    assert result["syn_rate_per_sec"] is None
    assert result["new_conn_rate_per_sec"] is None
    assert result["buckets"][0]["pcap"]["new_conn_rate_per_sec"] is None


def test_packet_count_is_not_reported_as_new_connection_rate():
    packet = _ethernet_ipv4_tcp(flags=0x10)  # ACK-only packet
    result = _parse_pcap_classic(
        _capture([(120, packet, len(packet)), (121, packet, len(packet))]), MAGIC
    )
    assert result["packets"] == 2
    assert result["new_conn_rate_per_sec"] is None
    assert result["buckets"][0]["pcap"]["new_conn_rate_per_sec"] is None


def test_incomplete_syn_observation_is_not_comparable_as_syn_rule():
    full = _ethernet_ipv4_tcp(flags=0x02)
    truncated = full[:40]
    full_result = _parse_pcap_classic(_capture([(120, full, len(full))]), MAGIC)
    incomplete_result = _parse_pcap_classic(_capture([(120, truncated, len(full))]), MAGIC)

    def artifacts(result):
        return {
            "pcap_summary": {
                "pcap": {"format": "pcap-classic"},
                "buckets": result["buckets"],
            }
        }

    quality = {"evidence_status": "partial", "usable_sources": ["pcap"]}
    observable_full = _observable_signals(artifacts(full_result), quality)
    observable_incomplete = _observable_signals(artifacts(incomplete_result), quality)

    assert "elevated_syn_rate" in observable_full
    assert "elevated_syn_rate" not in observable_incomplete
    assert "elevated_syn_rate" not in (observable_full & observable_incomplete)


def test_mixed_complete_and_incomplete_buckets_mark_syn_rule_partial():
    full = _ethernet_ipv4_tcp(flags=0x02)
    truncated = full[:40]
    result = _parse_pcap_classic(
        _capture([(120, full, len(full)), (180, truncated, len(full))]), MAGIC
    )
    artifacts = {
        "pcap_summary": {
            "pcap": {"format": "pcap-classic"},
            "buckets": result["buckets"],
        }
    }
    assert "elevated_syn_rate" in _partial_network_rules(artifacts, {"pcap"})


def test_analysis_marks_incomplete_syn_visibility_as_partial_evidence():
    full = _ethernet_ipv4_tcp(flags=0x02)
    truncated = full[:40]
    result = _parse_pcap_classic(_capture([(120, truncated, len(full))]), MAGIC)
    artifacts = {
        "pcap_summary": {
            "schema_version": "1.0",
            "pcap": {"format": "pcap-classic"},
            "buckets": result["buckets"],
        }
    }
    quality = assess_evidence(artifacts)
    assert quality["evidence_status"] == "partial"
    assert "pcap" in quality["usable_sources"]
    assert any("SYN-rate analysis is incomplete" in w for w in quality["warnings"])



def test_invalid_tcp_data_offset_is_unknown_not_zero():
    packet = bytearray(_ethernet_ipv4_tcp(flags=0x02))
    tcp_offset = 14 + 20
    packet[tcp_offset + 12] = 0x40  # TCP header length of 16 bytes is invalid.
    packet = bytes(packet)
    result = _parse_pcap_classic(_capture([(120, packet, len(packet))]), MAGIC)
    assert result["syn_packets"] is None
    assert result["syn_rate_per_sec"] is None


def test_diff_does_not_report_syn_signal_resolved_when_flags_are_unobservable(
    tmp_path: Path, monkeypatch, capsys
):
    from webfx import compare

    run_a = tmp_path / "complete"
    run_b = tmp_path / "truncated"
    run_a.mkdir()
    run_b.mkdir()
    (run_a / "summary.json").write_text("{}", encoding="utf-8")
    (run_b / "summary.json").write_text("{}", encoding="utf-8")

    common = {"evidence_status": "partial", "dos_score": 20,
              "verdict": "low / baseline signal", "policy": "minute-v1"}
    complete = Run(
        metrics=dict(common, dos_score=40),
        observable={"elevated_syn_rate", "high_packet_rate"},
        timeout_fields=set(), signals={"elevated_syn_rate"},
        incomplete_logs=set(), timeline={}, missing_ips=set(), partial_network=set(),
    )
    truncated = Run(
        metrics=dict(common, dos_score=20),
        observable={"high_packet_rate"},
        timeout_fields=set(), signals=set(),
        incomplete_logs=set(), timeline={}, missing_ips=set(), partial_network=set(),
    )
    loaded = {run_a / "summary.json": complete, run_b / "summary.json": truncated}
    monkeypatch.setattr(compare, "load_run", lambda path: loaded[Path(path)])

    assert cmd_diff(Namespace(run_a=str(run_a), run_b=str(run_b), format="json")) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["deltas"]["dos_score"] is None
    assert "elevated_syn_rate" not in (result["resolved_signals"] or [])
    assert "elevated_syn_rate" in result["unassessable_signals"]


def test_syn_ack_is_not_counted_as_initial_syn():
    packet = _ethernet_ipv4_tcp(flags=0x12)
    result = _parse_pcap_classic(_capture([(120, packet, len(packet))]), MAGIC)
    assert result["syn_packets"] == 0
    assert result["syn_rate_per_sec"] == 0.0


def test_vlan_ipv4_tcp_is_classified_when_flags_are_visible():
    packet = bytearray(_ethernet_ipv4_tcp(flags=0x02))
    packet[12:14] = bytes.fromhex("8100")
    packet = bytes(packet[:14] + bytes.fromhex("00010800") + packet[14:])
    result = _parse_pcap_classic(_capture([(120, packet, len(packet))]), MAGIC)
    assert result["syn_packets"] == 1
    assert result["syn_observation_complete"] is True


def test_one_unreadable_packet_does_not_hide_a_syn_flood(tmp_path):
    stats = imported(tmp_path / "i", capture(6000, [UNREADABLE]))
    assert stats["pcap"]["syn_unclassified_packets"] == 1
    assert stats["pcap"]["syn_unclassified_pct"] == 0.02
    assert stats["buckets"][0]["pcap"]["syn_rate_per_sec"] == 100
    data = analyze_text(tmp_path / "r", stats=stats)
    assert "elevated_syn_rate" in data["correlation"]["signals"]
    assert data["data_quality"]["evidence_status"] == "ok"
    assert "unreadable for SYN analysis: 0.02% (1 of 6001)" in (tmp_path / "r" / "report.md").read_text()


@pytest.mark.parametrize("unreadable,status,undecided", [(1, "comparable", False), (3000, "partial", True)])
def test_unreadable_packets_that_could_hide_a_flood(tmp_path, capsys, unreadable, status, undecided):
    flood, quiet = tmp_path / "flood", tmp_path / "quiet"
    analyze_text(flood, stats=imported(tmp_path / "i1", capture(6000)))
    data = analyze_text(quiet, stats=imported(tmp_path / "i2", capture(60, [UNREADABLE] * unreadable)))
    assert any("could hide" in w for w in data["data_quality"]["warnings"]) is undecided
    result = diff_runs(flood, quiet, capsys)
    assert result["comparison_status"] == status
    assert ("elevated_syn_rate" in result["resolved_signals"]) is not undecided


def test_invalid_unreadable_count_is_a_clean_error(tmp_path):
    stats = {"buckets": [{"pcap": {"packets": 5, "syn_rate_per_sec": 1.0, "syn_unclassified_packets": "3"}}]}
    analyze_text(tmp_path, stats=stats, expected=1)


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


@pytest.mark.parametrize("cut", [1, 60, 69])
def test_cut_off_capture_keeps_complete_packets(tmp_path, cut):
    (tmp_path / "c.pcap").write_bytes(classic(5)[:-cut])
    stats = tmp_path / "s.json"
    assert main(["import-stats", "--pcap", str(tmp_path / "c.pcap"), "--out", str(stats)]) == 0
    assert json.loads(stats.read_text())["pcap"]["packets"] == 4
    data = analyze_text(tmp_path / "r", "--pcap-summary", stats)
    assert any("ends mid-packet" in w for w in data["data_quality"]["warnings"])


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
