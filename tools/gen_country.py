#!/usr/bin/env python3
"""Generate src/country_ranges.bin + src/country_codes.json from the upstream
IpToCountry data bundled in original/plugins/ (IpToCountry.csv,
country-codes.txt). Same merging as upstream plugins/country.rb startup:
contiguous ranges with the same country code are merged into one record.
Record format (10 bytes, big-endian): u32 start_ip, u32 end_ip, 2-byte code.
Run: python3 tools/gen_country.py  (from the project root)
"""
import json, os, struct

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV = os.path.join(ROOT, "original/plugins/IpToCountry.csv")
CODES = os.path.join(ROOT, "original/plugins/country-codes.txt")
BIN_OUT = os.path.join(ROOT, "src/country_ranges.bin")
JSON_OUT = os.path.join(ROOT, "src/country_codes.json")

codes = {}
with open(CODES, encoding="utf-8", errors="ignore") as f:
    for line in f:
        parts = line.strip().split(",")
        if len(parts) >= 2 and parts[1]:
            codes[parts[1]] = parts[0]

rows = []
with open(CSV, errors="ignore") as f:
    for line in f:
        line = line.strip()
        if not line.startswith('"'):
            continue
        parts = line.replace('"', "").split(",")
        try:
            s, e, co = int(parts[0]), int(parts[1]), parts[4]
        except (ValueError, IndexError):
            continue
        rows.append((s, e, co))
rows.sort()
merged = []
for s, e, co in rows:
    if merged and merged[-1][2] == co and s == merged[-1][1] + 1:
        merged[-1] = (merged[-1][0], e, co)
    else:
        merged.append((s, e, co))

with open(BIN_OUT, "wb") as f:
    for s, e, co in merged:
        f.write(struct.pack(">II2s", s, e, co.encode("ascii")))
with open(JSON_OUT, "w") as f:
    json.dump(codes, f, indent=1, sort_keys=True)
    f.write("\n")
print(f"ranges: {len(merged)} (from {len(rows)} CSV rows), codes: {len(codes)}")
print(f"wrote {BIN_OUT} ({os.path.getsize(BIN_OUT)} bytes) and {JSON_OUT}")
