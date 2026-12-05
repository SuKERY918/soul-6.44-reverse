"""Parse evidence/cs-oracle.txt back into the JSON rows used by verify_cs_oracle.py."""

import json
import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parents[1]
src = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else root / "evidence" / "cs-oracle.txt"
dst = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else root / "evidence" / "cs-oracle.json"

pat = re.compile(r"ts=(\d+) sb3='([^']*)' sb2='([^']*)'")
rows = []
cur = None
for line in src.read_text(encoding="utf-8").splitlines():
    m = pat.match(line.strip())
    if m:
        cur = [int(m.group(1)), m.group(2), m.group(3), None]
        rows.append(cur)
        continue
    c = line.strip().lstrip("#").strip()
    if cur is not None and c.startswith("cs=") and cur[3] is None:
        cur[3] = c[3:].strip()

rows = [r for r in rows if r[3] and re.fullmatch(r"[0-9a-f]{36}", r[3])]
dst.write_text(json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
print("rows", len(rows), "->", dst)
