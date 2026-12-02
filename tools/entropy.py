import sys, math, struct

path = sys.argv[1]
data = open(path, 'rb').read()
bs = int(sys.argv[2]) if len(sys.argv) > 2 else 4096

def ent(b):
    if not b:
        return 0
    from collections import Counter
    c = Counter(b)
    n = len(b)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

prev = None
start = 0
ranges = []
for off in range(0, len(data), bs):
    e = ent(data[off:off+bs])
    hi = e > 7.2
    if prev is None:
        prev = hi; start = off
    elif hi != prev:
        ranges.append((start, off, prev))
        start = off; prev = hi
ranges.append((start, len(data), prev))
for s, e, hi in ranges:
    if e - s >= bs:
        print(f"{s:#08x}-{e:#08x} {e-s:#08x} {'ENCRYPTED' if hi else 'plain'}")
