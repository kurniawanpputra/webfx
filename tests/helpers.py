"""Shared evidence builders. All data is synthetic."""

import json
import struct
import sys
from pathlib import Path

# Prefer the source in this checkout over an installed webfx.
_SRC = Path(__file__).resolve().parents[1] / "src"
if (_SRC / "webfx" / "cli.py").is_file() and str(_SRC) not in sys.path[:1]:
    sys.path.insert(0, str(_SRC))

from webfx.cli import main  # noqa: E402

SYN = bytes.fromhex(
    "00112233445566778899aabb0800450000280001000040060000"
    "c0a8010a0a000005c350005000000001000000005002200000000000"
)
UNREADABLE = SYN[:40]  # The TCP flags were not captured.
TCP = struct.pack("!HHIIHHHH", 50000, 80, 1, 0, (5 << 12) | 2, 8192, 0, 0)
IP4 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0, bytes(4), bytes(4)) + TCP


def traffic(rate, seconds=60, peers=200, minute=0, status=200):
    return "".join(
        f'198.51.{i % peers // 250}.{i % peers % 250 + 1} - - [24/Dec/2026:09:{minute:02d}:{s:02d} +0700] '
        f'"GET /{i} HTTP/1.1" {status} 5\n'
        for s in range(seconds) for i in range(s * rate, (s + 1) * rate)
    )


def entry(text, level="error", module="core", stamp="Thu Dec 24 09:00:01.5 2026"):
    return f"[{stamp}] [{module}:{level}] [pid 7:tid 9] {text}\n"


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


def analyze_text(root, *args, access=(), error=(), stats=None, expected=0):
    """Write the texts to files, analyze them and return the summary."""
    root.mkdir(exist_ok=True)
    options = ["analyze", "--out", str(root), "--force", *map(str, args)]
    for flag, texts in (("--access", access), ("--error", error)):
        for i, text in enumerate([texts] if isinstance(texts, str) else texts):
            path = root / f"{flag[2:]}{i}"
            path.write_text(text)
            options += [flag, str(path)]
    if stats is not None:
        path = root / "stats.in"
        path.write_text(json.dumps(stats))
        options += ["--pcap-summary", str(path)]
    assert main(options) == expected
    return json.loads((root / "summary.json").read_text()) if not expected else None


def diff_runs(a, b, capsys, *extra):
    capsys.readouterr()
    assert main(["diff", "--run-a", str(a), "--run-b", str(b), *extra]) == 0
    return json.loads(capsys.readouterr().out)


def capture(syns, other=()):
    record = lambda p: struct.pack("<IIII", 1766541000 // 60 * 60, 0, len(p), len(p)) + p
    return (struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
            + record(SYN) * syns + b"".join(map(record, other)))


def imported(root, data):
    root.mkdir(exist_ok=True)
    (root / "c.pcap").write_bytes(data)
    assert main(["import-stats", "--pcap", str(root / "c.pcap"), "--out", str(root / "s.json")]) == 0
    return json.loads((root / "s.json").read_text())


def classic(count, link=1):
    packet = ether(0x0800, IP4)
    record = struct.pack("<IIII", 1766541000, 0, len(packet), len(packet)) + packet
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link) + record * count


def block(kind, body):
    body += bytes(-len(body) % 4)
    size = struct.pack("<I", len(body) + 12)
    return struct.pack("<I", kind) + size + body + size
