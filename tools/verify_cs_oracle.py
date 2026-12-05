import hashlib
import json
import pathlib
import sys

ROWS = json.loads(pathlib.Path(
    sys.argv[1] if len(sys.argv) > 1
    else pathlib.Path(__file__).resolve().parents[1] / "evidence" / "cs-oracle.json"
).read_text("utf-8"))
P1 = [3, 1, 6, 5, 4, 0, 7, 2]
P2 = [1, 4, 2, 7, 6, 0, 5, 3]
SEC_A = "SoulPowerful"
SEC_B = "kG@yGB9"


def gen(ts, sb3, sb2, counter, salt, aa):
    h = "%08x" % ts
    m1 = hashlib.md5((sb2 + SEC_A).encode()).digest()
    t = "".join(h[i] for i in P1)
    out = bytearray()
    out += bytes([0x02, counter])
    for i in range(4):
        out += m1[i:i + 1] + bytes.fromhex(t[2 * i:2 * i + 2])
    out += bytes(salt)
    m2 = hashlib.md5((sb3 + "".join(h[i] for i in P2) + SEC_B).encode()).digest()
    out += m2[:4]
    out += bytes([aa, counter ^ 0x23])
    return out.hex()


if __name__ == "__main__":
    ok = 0
    for ts, sb3, sb2, cs in ROWS:
        got = gen(ts, sb3, sb2, 0xAD, bytes.fromhex(cs)[10:12], bytes.fromhex(cs)[16])
        same = got == cs
        ok += same
        if not same:
            print("MISMATCH", ts, sb3, sb2, cs, got)
    print("match", ok, "/", len(ROWS))
