"""Read classic PCAP and PCAPNG captures into 60-second packet and SYN counts."""

from __future__ import annotations

import gzip
import mmap
import struct
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, NamedTuple

# Classic PCAP byte order and timestamp units per second.
_CLASSIC = {
    "d4c3b2a1": ("<", 1_000_000), "a1b2c3d4": (">", 1_000_000),
    "4d3cb2a1": ("<", 1_000_000_000), "a1b23c4d": (">", 1_000_000_000),
}
_PCAPNG = "0a0d0d0a"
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
    """Bytes left over when a capture stops in the middle of a record."""

    def __init__(self) -> None:
        self.dropped = 0
        self.untimed = 0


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


def _classic(data, magic: str, tail: Tail) -> Iterator[Packet]:
    if len(data) < 24:
        raise ValueError("Truncated PCAP global header.")
    endian, units = _CLASSIC[magic]
    _, major, minor, _, _, snaplen, link = struct.unpack_from(endian + "IHHiIII", data)
    if (major, minor) != (2, 4) or not snaplen:
        raise ValueError("Expected classic PCAP 2.4 with a positive snap length.")
    link &= 0xFFFF
    offset, size = 24, len(data)
    record = struct.Struct(endian + "IIII")
    while offset < size:
        if size - offset < 16:
            tail.dropped = size - offset
            return
        second, fraction, captured, original = record.unpack_from(data, offset)
        if fraction >= units or not 0 < captured <= min(snaplen, original):
            raise ValueError(f"Invalid PCAP record at byte {offset}.")
        if offset + 16 + captured > size:
            tail.dropped = size - offset
            return
        offset += 16
        yield Packet(second, second + fraction / units, link, data[offset:offset + captured], original)
        offset += captured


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


def _pcapng(data, tail: Tail) -> Iterator[Packet]:
    offset, size = 0, len(data)
    endian = None
    interfaces: list[tuple[int, int, int, int]] = []  # snap length, link, units, shift
    section_end = None
    while offset < size:
        left = size - offset
        if left < 12:
            tail.dropped = left
            return
        header = data[offset:offset + 4] == b"\x0a\x0d\x0d\x0a"
        if header:
            if section_end is not None and section_end != offset:
                raise ValueError("Invalid PCAPNG section length.")
            endian = {"4d3c2b1a": "<", "1a2b3c4d": ">"}.get(data[offset + 8:offset + 12].hex())
            interfaces.clear()
        if not endian:
            raise ValueError("Invalid PCAPNG byte order.")
        kind, length = struct.unpack_from(endian + "II", data, offset)
        end = offset + length
        if length < 12 or length % 4:
            raise ValueError("Invalid PCAPNG block.")
        if end > size:
            tail.dropped = left
            return
        if struct.unpack_from(endian + "I", data, end - 4)[0] != length:
            raise ValueError("Mismatched PCAPNG block lengths.")
        if header:
            if length < 28:
                raise ValueError("Short PCAPNG section.")
            major, _, section = struct.unpack_from(endian + "HHq", data, offset + 12)
            if major != 1 or section < -1:
                raise ValueError("Unsupported PCAPNG section.")
            section_end = None if section == -1 else end + section
        elif kind == 1:
            if length < 20:
                raise ValueError("Short PCAPNG interface block.")
            link, _, snaplen = struct.unpack_from(endian + "HHI", data, offset + 8)
            interfaces.append((snaplen, link, *_resolution(data[offset + 16:end - 4], endian)))
        elif kind in (2, 3, 6):
            simple = kind == 3
            fixed = 16 if simple else 32
            if length < fixed or not interfaces:
                raise ValueError("Invalid PCAPNG packet block.")
            if simple:
                original = struct.unpack_from(endian + "I", data, offset + 8)[0]
                index, captured = 0, min(original, interfaces[0][0] or original)
            else:
                index = struct.unpack_from(endian + ("H" if kind == 2 else "I"), data, offset + 8)[0]
                captured, original = struct.unpack_from(endian + "II", data, offset + 20)
            if (index >= len(interfaces) or not 0 < captured <= original
                    or captured > (interfaces[index][0] or original)
                    or fixed + ((captured + 3) & ~3) > length):
                raise ValueError("Invalid PCAPNG captured length or interface.")
            if simple:
                tail.untimed += 1  # Simple packets carry no timestamp.
            else:
                _, link, units, shift = interfaces[index]
                high, low = struct.unpack_from(endian + "II", data, offset + 12)
                ticks = (high << 32) | low
                start = offset + 28
                yield Packet(ticks // units + shift, ticks / units + shift, link,
                             data[start:start + captured], original)
        offset = end
    if section_end not in (None, offset):
        raise ValueError("Incomplete PCAPNG capture.")


def _pct(part: int, total: int) -> float:
    """Percentage that never rounds a nonzero share down to zero."""
    return max(round(100 * part / total, 2), 0.01) if part else 0.0


def _utc(second: int) -> str:
    return datetime.fromtimestamp(second, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_capture(data) -> dict[str, Any]:
    """Aggregate a capture. Complete packets before a cut-off tail are kept."""
    magic = bytes(data[:4]).hex()
    tail = Tail()
    if magic in _CLASSIC:
        kind, packets = "pcap-classic", _classic(data, magic, tail)
    elif magic == _PCAPNG:
        kind, packets = "pcapng", _pcapng(data, tail)
    else:
        raise ValueError("Invalid or unsupported PCAP magic number.")

    rows: dict[int, list[int]] = {}  # packets, bytes, SYNs, unreadable
    links: set[int] = set()
    first = last = None
    for packet in packets:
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

    result: dict[str, Any] = {"format": kind, "magic_hex": magic, "link_types": sorted(links),
                              "truncated_tail_bytes": tail.dropped, "untimed_packets": tail.untimed}
    if not rows:
        if tail.untimed:
            return result
        raise ValueError("PCAP contains no complete packet records.")
    total, size, syns, unreadable = (sum(row[i] for row in rows.values()) for i in range(4))
    buckets = []
    for start in sorted(rows):
        count, length, syn_count, missed = rows[start]
        buckets.append({
            "start_utc": _utc(start),
            "end_utc": _utc(start + 60),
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


@contextmanager
def _contents(path: Path):
    """Map the file so a large capture does not have to fit in memory."""
    with path.open("rb") as stream:
        magic = stream.read(2)
        if len(magic) < 2:
            raise ValueError("PCAP file is empty.")
        if magic == b"\x1f\x8b":
            with gzip.open(path, "rb") as unpacked:
                yield unpacked.read()
            return
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
            yield view


def inspect_pcap(path: Path) -> dict[str, Any]:
    with _contents(path) as data:
        parsed = parse_capture(data)
    return {"file": str(path), "size_bytes": path.stat().st_size, **parsed}
