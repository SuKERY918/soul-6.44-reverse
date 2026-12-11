import argparse
import json
import os
import struct

import capstone

TABLE = 0x7CA318
ENTRIES = 10
NIB_WRITERS = (0x504358, 0x5043F8, 0x5047C0, 0x505948, 0x505970)
HOST_SLOTS = ((0x3C1894, "默认"), (0x3CC5E4, "env_type==2"))
PORT_SITES = (0x505E04, 0x505850)


def load_base(image):
    side = image + ".json"
    if os.path.exists(side):
        with open(side, encoding="utf-8") as f:
            return json.load(f)["base"]
    return None


def cstr(img, off, n=96):
    z = img[off:off + n].find(b"\x00")
    return img[off:off + (z if z >= 0 else n)].decode("utf-8", "replace")


def hexstr(img, off):
    z = img[off:off + 200].find(b"\x00")
    t = img[off:off + z].decode("latin-1").strip()
    t = "".join(c for c in t if c in "0123456789abcdefABCDEF")
    if len(t) % 2:
        t = t[:-1]
    return "".join(chr(c ^ 0x34) for c in bytes.fromhex(t))


def ins_at(md, img, addr, n):
    return list(md.disasm(img[addr:addr + n], addr))


def main():
    ap = argparse.ArgumentParser(description="libIncite 运行期镜像复核：EnvDetection 注册表 / nativeAd·nativeAe / nib 写点 / 上报网关")
    ap.add_argument("image", nargs="?", default="_work/dump/inc_full.bin")
    ap.add_argument("--base", type=lambda s: int(s, 0), default=None)
    a = ap.parse_args()

    img = open(a.image, "rb").read()
    base = a.base if a.base is not None else load_base(a.image)
    if base is None:
        raise SystemExit("需要 --base（或同目录 <image>.json 带 base）")
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)

    print("== JNINativeMethod table @0x%X" % TABLE)
    for i in range(ENTRIES):
        name, sig, fn = struct.unpack_from("<QQQ", img, TABLE + i * 24)
        print("%d %-14s %-60s fn=0x%x" % (i, cstr(img, name - base), cstr(img, sig - base, 64), fn - base))

    print("== RegisterNatives site")
    for ins in ins_at(md, img, 0x4DB9A0, 0x40):
        print("%06x %-6s %s" % (ins.address, ins.mnemonic, ins.op_str))

    print("== entries")
    for addr in (0x4DB43C, 0x4DB624):
        print(hex(addr), " ".join("%s %s" % (i.mnemonic, i.op_str) for i in ins_at(md, img, addr, 0x40)[:4]))

    print("== trampoline 0x7C6E60 -> slot 0x7FC9E8")
    for ins in ins_at(md, img, 0x7C6E60, 0x10):
        print("%06x %-6s %s" % (ins.address, ins.mnemonic, ins.op_str))
    print("slot value 0x%x" % (struct.unpack_from("<Q", img, 0x7FC9E8)[0] - base))

    print("== nib writers")
    for addr in NIB_WRITERS:
        print(" ".join("%06x %s %s" % (i.address, i.mnemonic, i.op_str) for i in ins_at(md, img, addr, 0x10)[:3]))

    print("== hosts / port")
    for addr, tag in HOST_SLOTS:
        print(" %-6s %r" % (tag, hexstr(img, addr)))
    for addr in PORT_SITES:
        ins = ins_at(md, img, addr, 4)[0]
        print("%06x %s %s" % (ins.address, ins.mnemonic, ins.op_str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
