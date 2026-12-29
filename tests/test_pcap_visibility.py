"""Regression tests for incomplete PCAP header visibility and rate semantics."""

import json
import struct
from argparse import Namespace
from pathlib import Path

import pytest

from webfx.cli import (
    _assess_evidence,
    _observable_signals,
    _parse_pcap_classic,
    _partial_network_rules,
    _Run,
    cmd_diff,
)


MAGIC = "d4c3b2a1"  # classic PCAP, little-endian, microsecond timestamps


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
    # A valid-looking IPv6 header followed by a TCP header. WebFX does not
    # currently parse IPv6 TCP flags, so the SYN measurement must be unknown.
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


def test_unsupported_ipv6_packet_makes_ipv4_only_syn_metric_unknown():
    packet = _ethernet_ipv6()
    result = _parse_pcap_classic(_capture([(120, packet, len(packet))]), MAGIC)
    assert result["syn_packets"] is None
    assert result["syn_rate_per_sec"] is None
    assert result["syn_observation_complete"] is False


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
    result = _parse_pcap_classic(_capture([(120, raw_ipv4, len(raw_ipv4))], link_type=101), MAGIC)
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
    quality = _assess_evidence(artifacts)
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
    import webfx.cli as cli

    run_a = tmp_path / "complete"
    run_b = tmp_path / "truncated"
    run_a.mkdir()
    run_b.mkdir()
    (run_a / "summary.json").write_text("{}", encoding="utf-8")
    (run_b / "summary.json").write_text("{}", encoding="utf-8")

    common = {"evidence_status": "partial", "dos_score": 20,
              "verdict": "low / baseline signal", "policy": "minute-v1"}
    complete = _Run(
        metrics=dict(common, dos_score=40),
        observable={"elevated_syn_rate", "high_packet_rate"},
        timeout_fields=set(), signals={"elevated_syn_rate"},
        incomplete_logs=set(), timeline={}, missing_ips=set(), partial_network=set(),
    )
    truncated = _Run(
        metrics=dict(common, dos_score=20),
        observable={"high_packet_rate"},
        timeout_fields=set(), signals=set(),
        incomplete_logs=set(), timeline={}, missing_ips=set(), partial_network=set(),
    )
    loaded = {run_a / "summary.json": complete, run_b / "summary.json": truncated}
    monkeypatch.setattr(cli, "_load_run", lambda path: loaded[Path(path)])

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
