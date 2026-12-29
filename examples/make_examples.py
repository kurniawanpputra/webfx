"""Rebuild the sample evidence. Everything here is invented and uses documentation addresses.

Run from the repository root: python3 examples/make_examples.py
"""

import gzip
import random
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ZONE = timezone(timedelta(hours=7))
PAGES = ["/", "/news", "/about", "/contact", "/login", *(f"/article/{n}" for n in range(1, 41))]
ASSETS = [f"/static/{n}.{kind}" for n in range(12) for kind in ("css", "js", "png")]
AGENTS = [f"Mozilla/5.0 (Example Device {n}) Browser/{100 + n}" for n in range(24)]
BOT = "Mozilla/5.0 (Example Bot)"


def access(when, ip, path, status, referer, agent):
    return when, f'{ip} - - [{when:%d/%b/%Y:%H:%M:%S %z}] "GET {path} HTTP/1.1" {status} 2048 "{referer}" "{agent}"'


def visitors(rng, start, minutes, per_minute=80):
    rows = []
    for minute in range(minutes):
        for _ in range(round(per_minute * rng.uniform(0.8, 1.2))):
            when = start + timedelta(minutes=minute, seconds=rng.randrange(60))
            ip = f"{rng.choice(('192.0.2', '198.51.100'))}.{rng.randint(1, 254)}"
            page = rng.random() < 0.3
            path = rng.choice(PAGES if page else ASSETS)
            referer = "-" if page and rng.random() < 0.5 else "https://www.example.id/"
            rows.append(access(when, ip, path, 200 if rng.random() > 0.003 else 500, referer, rng.choice(AGENTS)))
    return rows


def flood(rng, start, minutes, per_second):
    return [
        access(start + timedelta(seconds=second), f"203.0.113.{rng.randint(1, 254)}",
               f"/search?q={rng.randrange(10**6)}", 200, "-", BOT)
        for second in range(minutes * 60) for _ in range(per_second)
    ]


def syn(source, port):
    address = bytes((203, 0, 113, source))
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0, address, bytes((192, 0, 2, 10)))
    return bytes(12) + b"\x08\x00" + ip + struct.pack("!HHIIHHHH", port, 80, 1, 0, 0x5002, 8192, 0, 0)


def write_gzip(path, data):
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(gzip.compress(data, mtime=0))


def write_log(path, rows):
    rows.sort(key=lambda row: row[0])
    write_gzip(path, "".join(text + "\n" for _, text in rows).encode())


def error_line(when, module, level, text):
    return f"[{when:%a %b %d %H:%M:%S}.000000 {when:%Y}] [{module}:{level}] [pid 812:tid 812] {text}\n"


def main():
    rng = random.Random(141)
    normal = datetime(2026, 12, 7, 9, tzinfo=ZONE)
    incident = datetime(2026, 12, 8, 9, tzinfo=ZONE)
    attack = incident + timedelta(minutes=12)

    write_log(ROOT / "normal" / "access.log.gz", visitors(rng, normal, 90))
    write_log(ROOT / "incident" / "access.log.gz", visitors(rng, incident, 30) + flood(rng, attack, 5, 12))
    (ROOT / "normal" / "error.log").write_text(
        error_line(normal, "mpm_event", "notice", "AH00489: Apache/2.4.58 configured -- resuming normal operations"))
    (ROOT / "incident" / "error.log").write_text(
        error_line(incident, "mpm_event", "notice", "AH00489: Apache/2.4.58 configured -- resuming normal operations")
        + error_line(attack + timedelta(seconds=40), "mpm_event", "error",
                     "AH00484: server reached MaxRequestWorkers setting, consider raising the MaxRequestWorkers setting"))
    (ROOT / "incident" / "ss.txt").write_text(
        "Total: 512\nTCP:   498 (estab 341, closed 122, orphaned 3, timewait 118)\n")

    capture = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for second in range(5 * 60):
        for number in range(12):
            packet = syn(rng.randint(1, 254), rng.randint(1024, 65535))
            stamp = int(attack.timestamp()) + second
            capture.append(struct.pack("<IIII", stamp, number * 80_000, len(packet), len(packet)) + packet)
    write_gzip(ROOT / "incident" / "capture.pcap.gz", b"".join(capture))


if __name__ == "__main__":
    main()
