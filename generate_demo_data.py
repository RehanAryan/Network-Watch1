"""Generate a deterministic 20,000-row demonstration export.

This is synthetic demo data designed to exercise the PS-05 workflow. It is NOT
an exact copy of the organisers' supplied flows.csv.
"""
from __future__ import annotations
import csv
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "data" / "demo_flows.csv"


def generate(path: Path = OUT, rows: int = 20_000) -> Path:
    if rows < 100:
        raise ValueError("Use at least 100 rows for a useful demonstration")
    rng = random.Random(20261217)
    start = datetime(2026, 12, 17, tzinfo=timezone.utc)
    special: list[dict[str, str]] = []
    scan_ports = [22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 5432, 8080]
    for i, port in enumerate(scan_ports):
        t = start.replace(hour=9) + timedelta(minutes=19 * i)
        special.append({"time_dt": t, "src_ip": "10.42.11.68", "dst_ip": "10.42.4.9",
                        "port": port, "protocol": "TCP", "bytes": rng.randint(500, 1800), "duration": 0.2 + i / 100})
    special.append({"time_dt": start.replace(hour=18, minute=41), "src_ip": "10.42.11.96",
                    "dst_ip": "192.0.2.173", "port": 443, "protocol": "TCP",
                    "bytes": 287 * 1024 * 1024, "duration": 42.5})
    special.append({"time_dt": start.replace(hour=21, minute=17), "src_ip": "10.42.8.17",
                    "dst_ip": "198.51.100.40", "port": 443, "protocol": "TCP",
                    "bytes": 488 * 1024 * 1024, "duration": 94.0})

    normal_count = rows - len(special)
    source_hosts = [f"10.42.{sub}.{host}" for sub in (4, 7, 8, 11, 12, 14, 21)
                    for host in range(20, 90)]
    source_hosts = [h for h in source_hosts if h not in {"10.42.11.68", "10.42.11.96", "10.42.8.17"}]
    internal_dests = ["10.42.4.3", "10.42.4.5", "10.42.4.9", "10.42.8.2"]
    outside_dests = [f"203.0.113.{n}" for n in range(10, 100)]
    ports = [(443, "TCP"), (80, "TCP"), (53, "UDP"), (123, "UDP"), (631, "TCP")]
    normal: list[dict] = []
    for _ in range(normal_count):
        seconds = rng.randrange(24 * 60 * 60)
        src = rng.choice(source_hosts)
        if rng.random() < 0.42:
            dst = rng.choice(internal_dests)
        else:
            dst = rng.choice(outside_dests)
        port, proto = rng.choice(ports)
        size = rng.randint(64, 140_000)
        normal.append({"time_dt": start + timedelta(seconds=seconds), "src_ip": src,
                       "dst_ip": dst, "port": port, "protocol": proto,
                       "bytes": size, "duration": round(rng.uniform(0.01, 18.0), 2)})

    combined = normal + special
    combined.sort(key=lambda r: (r["time_dt"], r["src_ip"], r["port"]))
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["time", "src_ip", "dst_ip", "port", "protocol", "bytes", "duration"])
        # Exactly 200 rows use ISO UTC notation, the other rows use space UTC notation.
        iso_indexes = set(rng.sample(range(len(combined)), 200))
        for i, row in enumerate(combined):
            dt = row["time_dt"]
            stamp = dt.strftime("%Y-%m-%dT%H:%M:%SZ") if i in iso_indexes else dt.strftime("%Y-%m-%d %H:%M:%S")
            writer.writerow([stamp, row["src_ip"], row["dst_ip"], row["port"], row["protocol"],
                             row["bytes"], row["duration"]])
    return path


if __name__ == "__main__":
    created = generate()
    print(f"Created synthetic demo export: {created}")
