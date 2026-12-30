"""Read classic PCAP and PCAPNG captures into 60-second packet and SYN counts."""

from __future__ import annotations

import gzip
import io
import struct
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, NamedTuple

from .files import GZIP_ERRORS, is_gzip

# Classic PCAP byte order and timestamp units per second.
_CLASSIC = {
    "d4c3b2a1": ("<", 1_000_000), "a1b2c3d4": (">", 1_000_000),
    "4d3cb2a1": ("<", 1_000_000_000), "a1b23c4d": (">", 1_000_000_000),
}
_PCAPNG = "0a0d0d0a"
_MAX_RECORD = 1 << 26  # No real packet is near 64 MiB. A larger length means damage.
_ETHERNET = 1
_IPV4, _IPV6 = 0x0800, 0x86DD
_VLAN = (0x8100, 0x88A8, 0x9100)
# Link-layer protocols that never carry TCP: ARP, RARP, EAPOL, LLDP and loop tests.
_NOT_IP = {0x0806, 0x8035, 0x888E, 0x88CC, 0x9000}
# Link type: (EtherType offset, network header offset) for Linux "any" captures.
_COOKED = {113: (14, 16), 276: (0, 20)}
_RAW_IP = {12, 14, 101, 228, 229}
_LOOPBACK = {0, 108}
_EXTENSIONS = {0, 43, 60, 135}  # IPv6 headers with a common length field


class Packet(NamedTuple):
    second: int
    time: float
    link: int
    data: bytes
    length: int


class Tail:
    """What a capture lost: a cut-off last record, untimed packets, or everything after damage."""

    def __init__(self) -> None:
        self.dropped = 0
        self.untimed = 0
        self.damaged_at: int | None = None


class _Source:
    """Read a capture front to back, so its size never decides how much memory is needed."""

    def __init__(self, stream: BinaryIO, start: bytes) -> None:
        self.stream = stream
        self.pending = start
        self.at = 0
        self.broken = False  # The gzip data itself could not be read any further.

    def take(self, size: int) -> bytes:
        """Return size bytes, or fewer at the end of the readable data."""
        data, self.pending = self.pending, b""
        try:
            data += self.stream.read(size - len(data))
        except GZIP_ERRORS:
            self.broken = True
        self.at += len(data)
        return data


def _tcp_syn(packet: bytes, offset: int, length: int) -> bool | None:
    # Byte 13 holds the flags. A shorter snap length cannot settle the question.
    if length < 20 or len(packet) < offset + 14:
        return None
    header = (packet[offset + 12] >> 4) * 4
    if header < 20 or header > length:
        return None
    flags = packet[offset + 13]
    return bool(flags & 0x02 and not flags & 0x10)


def _ipv4_syn(packet: bytes, offset: int, original: int) -> bool | None:
    if len(packet) < offset + 20:
        return None
    header = (packet[offset] & 0x0F) * 4
    if packet[offset] >> 4 != 4 or header < 20 or len(packet) < offset + header:
        return None
    total = struct.unpack_from("!H", packet, offset + 2)[0]
    if total == 0:  # Segmentation offload leaves the length for the network card.
        total = original - offset
    if total < header or offset + total > original:
        return None
    if packet[offset + 9] != 6:
        return False
    if struct.unpack_from("!H", packet, offset + 6)[0] & 0x1FFF:
        return None  # Later fragments carry no TCP header.
    return _tcp_syn(packet, offset + header, total - header)


def _ipv6_syn(packet: bytes, offset: int, original: int) -> bool | None:
    if len(packet) < offset + 40 or packet[offset] >> 4 != 6:
        return None
    payload = struct.unpack_from("!H", packet, offset + 4)[0]
    kind = packet[offset + 6]
    offset += 40
    end = offset + payload if payload else original
    if end > original:
        return None
    for _ in range(8):
        if kind == 6:
            return _tcp_syn(packet, offset, end - offset)
        if kind == 50:  # Encrypted payload.
            return None
        if kind not in _EXTENSIONS and kind not in (44, 51):
            return False
        if len(packet) < offset + 8:
            return None
        if kind == 44:
            if struct.unpack_from("!H", packet, offset + 2)[0] & 0xFFF8:
                return None
            size = 8
        elif kind == 51:
            size = (packet[offset + 1] + 2) * 4
        else:
            size = (packet[offset + 1] + 1) * 8
        kind = packet[offset]
        offset += size
    return None


def _ip_syn(packet: bytes, offset: int, original: int) -> bool | None:
    if len(packet) <= offset:
        return None
    version = packet[offset] >> 4
    if version == 4:
        return _ipv4_syn(packet, offset, original)
    return _ipv6_syn(packet, offset, original) if version == 6 else None


def is_initial_syn(packet: bytes, original: int, link: int = _ETHERNET) -> bool | None:
    """True or False when an initial TCP SYN can be classified, otherwise None.

    None is kept for unsupported or truncated headers. Reporting False there
    would turn missing data into a measured zero.
    """
    if link in _RAW_IP:
        return _ip_syn(packet, 0, original)
    if link in _LOOPBACK:
        return _ip_syn(packet, 4, original)
    if link == _ETHERNET:
        at, offset = 12, 14
    elif link in _COOKED:
        at, offset = _COOKED[link]
    else:
        return None
    if len(packet) < offset:
        return None
    kind = struct.unpack_from("!H", packet, at)[0]
    while kind in _VLAN:
        if len(packet) < offset + 4:
            return None
        kind = struct.unpack_from("!H", packet, offset + 2)[0]
        offset += 4
    if kind == _IPV4:
        return _ipv4_syn(packet, offset, original)
    if kind == _IPV6:
        return _ipv6_syn(packet, offset, original)
    if kind in _NOT_IP:
        return False
    if kind < 0x0600:  # 802.3 frame, such as spanning tree. SNAP can wrap IP.
        return None if packet[offset:offset + 2] == b"\xaa\xaa" or len(packet) < offset + 2 else False
    return None


def _classic(source: _Source, magic: str, tail: Tail) -> Iterator[Packet]:
    header = source.take(24)
    if len(header) < 24:
        raise ValueError("Truncated PCAP global header.")
    endian, units = _CLASSIC[magic]
    _, major, minor, _, _, snaplen, link = struct.unpack(endian + "IHHiIII", header)
    if (major, minor) != (2, 4) or not snaplen:
        raise ValueError("Expected classic PCAP 2.4 with a positive snap length.")
    link &= 0xFFFF
    record = struct.Struct(endian + "IIII")
    while True:
        start = source.at
        head = source.take(16)
        if len(head) < 16:
            tail.dropped = len(head)
            return
        second, fraction, captured, original = record.unpack(head)
        if fraction >= units or not 0 < captured <= min(snaplen, original, _MAX_RECORD):
            raise ValueError(f"Invalid PCAP record at byte {start}.")
        data = source.take(captured)
        if len(data) < captured:
            tail.dropped = 16 + len(data)
            return
        yield Packet(second, second + fraction / units, link, data, original)


def _resolution(options: bytes, endian: str) -> tuple[int, int]:
    """Timestamp units per second and offset from an interface block."""
    units, shift, at = 1_000_000, 0, 0
    while at + 4 <= len(options):
        code, size = struct.unpack_from(endian + "HH", options, at)
        value = options[at + 4:at + 4 + size]
        if code == 0:
            break
        if code == 9 and size == 1:
            units = 2 ** (value[0] & 0x7F) if value[0] & 0x80 else 10 ** value[0]
        elif code == 14 and size == 8 and len(value) == 8:
            shift = struct.unpack(endian + "q", value)[0]
        at += 4 + ((size + 3) & ~3)
    return units, shift


def _pcapng(source: _Source, tail: Tail) -> Iterator[Packet]:
    endian = None
    interfaces: list[tuple[int, int, int, int]] = []  # snap length, link, units, shift
    section_end = None
    while True:
        start = source.at
        block = source.take(12)  # Every block is at least this long.
        if len(block) < 12:
            tail.dropped = len(block)
            break
        header = block[:4] == b"\x0a\x0d\x0d\x0a"
        if header:
            if section_end is not None and section_end != start:
                raise ValueError("Invalid PCAPNG section length.")
            endian = {"4d3c2b1a": "<", "1a2b3c4d": ">"}.get(block[8:12].hex())
            interfaces.clear()
        if not endian:
            raise ValueError("Invalid PCAPNG byte order.")
        kind, length = struct.unpack_from(endian + "II", block)
        if length < 12 or length % 4 or length > _MAX_RECORD:
            raise ValueError("Invalid PCAPNG block.")
        block += source.take(length - 12)
        if len(block) < length:
            tail.dropped = len(block)
            return
        if struct.unpack_from(endian + "I", block, length - 4)[0] != length:
            raise ValueError("Mismatched PCAPNG block lengths.")
        if header:
            if length < 28:
                raise ValueError("Short PCAPNG section.")
            major, _, section = struct.unpack_from(endian + "HHq", block, 12)
            if major != 1 or section < -1:
                raise ValueError("Unsupported PCAPNG section.")
            section_end = None if section == -1 else start + length + section
        elif kind == 1:
            if length < 20:
                raise ValueError("Short PCAPNG interface block.")
            link, _, snaplen = struct.unpack_from(endian + "HHI", block, 8)
            interfaces.append((snaplen, link, *_resolution(block[16:length - 4], endian)))
        elif kind in (2, 3, 6):
            simple = kind == 3
            fixed = 16 if simple else 32
            if length < fixed or not interfaces:
                raise ValueError("Invalid PCAPNG packet block.")
            if simple:
                original = struct.unpack_from(endian + "I", block, 8)[0]
                index, captured = 0, min(original, interfaces[0][0] or original)
            else:
                index = struct.unpack_from(endian + ("H" if kind == 2 else "I"), block, 8)[0]
                captured, original = struct.unpack_from(endian + "II", block, 20)
            if (index >= len(interfaces) or not 0 < captured <= original
                    or captured > (interfaces[index][0] or original)
                    or fixed + ((captured + 3) & ~3) > length):
                raise ValueError("Invalid PCAPNG captured length or interface.")
            if simple:
                tail.untimed += 1  # Simple packets carry no timestamp.
            else:
                _, link, units, shift = interfaces[index]
                high, low = struct.unpack_from(endian + "II", block, 12)
                ticks = (high << 32) | low
                yield Packet(ticks // units + shift, ticks / units + shift, link, block[28:28 + captured], original)
    if not tail.dropped and section_end not in (None, source.at):
        raise ValueError("Incomplete PCAPNG capture.")


def _pct(part: int, total: int) -> float:
    """Percentage that never rounds a nonzero share down to zero."""
    return max(round(100 * part / total, 2), 0.01) if part else 0.0


def _utc(second: int) -> str:
    return datetime.fromtimestamp(second, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_capture(data: bytes | BinaryIO) -> dict[str, Any]:
    """Aggregate a capture. Complete packets before a cut-off tail or damage are kept."""
    stream = io.BytesIO(data) if isinstance(data, (bytes, bytearray, memoryview)) else data
    start = stream.read(4)
    if len(start) < 2:
        raise ValueError("PCAP file is empty.")
    magic = start.hex()
    source = _Source(stream, start)
    tail = Tail()
    if magic in _CLASSIC:
        kind, packets = "pcap-classic", _classic(source, magic, tail)
    elif magic == _PCAPNG:
        kind, packets = "pcapng", _pcapng(source, tail)
    else:
        raise ValueError("Invalid or unsupported PCAP magic number.")

    rows: dict[int, list[int]] = {}  # packets, bytes, SYNs, unreadable
    links: set[int] = set()
    first = last = None
    good_until = 0
    try:
        for packet in packets:
            good_until = source.at
            links.add(packet.link)
            first = packet.time if first is None else min(first, packet.time)
            last = packet.time if last is None else max(last, packet.time)
            row = rows.setdefault(packet.second // 60 * 60, [0, 0, 0, 0])
            row[0] += 1
            row[1] += packet.length
            syn = is_initial_syn(packet.data, packet.length, packet.link)
            if syn is None:
                row[3] += 1
            elif syn:
                row[2] += 1
    except ValueError:
        # Records have no marker to search for, so nothing after the damage can be trusted.
        if not rows:
            raise
        tail.damaged_at = good_until
    if source.broken:
        tail.damaged_at, tail.dropped = good_until, 0

    result: dict[str, Any] = {"format": kind, "magic_hex": magic, "link_types": sorted(links),
                              "truncated_tail_bytes": tail.dropped, "untimed_packets": tail.untimed,
                              "damaged_at_byte": tail.damaged_at}
    if not rows:
        if tail.untimed:
            return result
        raise ValueError("PCAP contains no complete packet records.")
    total, size, syns, unreadable = (sum(row[i] for row in rows.values()) for i in range(4))
    buckets = []
    for minute in sorted(rows):
        count, length, syn_count, missed = rows[minute]
        buckets.append({
            "start_utc": _utc(minute),
            "end_utc": _utc(minute + 60),
            "pcap": {
                "packets": count,
                "bytes": length,
                # Counted among readable packets, so a minimum when some were unreadable.
                "syn_rate_per_sec": round(syn_count / 60.0, 4) if count > missed else None,
                # Packet volume alone cannot identify new TCP connections.
                "new_conn_rate_per_sec": None,
                "retrans_rate_per_sec": None,
                "syn_observation_complete": not missed,
                "syn_unclassified_packets": missed,
                "syn_unclassified_pct": _pct(missed, count),
            },
            "sockets": None,
            "conntrack": None,
        })
    readable = total > unreadable
    assert first is not None and last is not None
    result.update({
        "packets": total,
        "bytes": size,
        "syn_packets": syns if readable else None,
        "syn_rate_per_sec": round(syns / max(last - first, 1.0), 4) if readable else None,
        "syn_observation_complete": not unreadable,
        "syn_unclassified_packets": unreadable,
        "syn_unclassified_pct": _pct(unreadable, total),
        "new_conn_rate_per_sec": None,
        "buckets": buckets,
    })
    return result


def inspect_pcap(path: Path) -> dict[str, Any]:
    with gzip.open(path, "rb") if is_gzip(path) else path.open("rb") as stream:
        parsed = parse_capture(stream)  # type: ignore[arg-type]
    return {"file": str(path), "size_bytes": path.stat().st_size, **parsed}
