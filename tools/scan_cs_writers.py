#!/usr/bin/env python3
"""扫描 6.44.5 运行期镜像中 cs[1]/cs[10] 的读写点。

inc（libIncite）：0x7FB518 指针槽取用点、LDXRB OR 写入链、0x804000 页字节访问。
sp（libsoulpower）：0x50F6A0 指针槽取用点、0x518BD8/0x518BDC 访问。
"""
import argparse
import struct
import sys
from pathlib import Path

import capstone

MD = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
LDXRB = 0x085F7C00
LDXRB_MASK = 0xFFFFFC00
LOADS = {
    0x39400000: ("ldrb", 1),
    0xB9400000: ("ldr", 4),
    0xF9400000: ("ldr", 8),
}
STORES = {
    0x39000000: ("strb", 1),
    0xB9000000: ("str", 4),
}


def adrp_page(img, off):
    if off < 0 or off + 4 > len(img):
        return None
    w = struct.unpack_from("<I", img, off)[0]
    if (w & 0x9F000000) != 0x90000000:
        return None
    imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
    if imm & 0x100000:
        imm -= 0x200000
    return (off & ~0xFFF) + (imm << 12)


def insn(img, off, size=4):
    return list(MD.disasm(img[off:off + size], off))


def base_from_adrp(img, off, rn, max_back=6):
    want = f"x{rn}"
    for k in range(1, max_back + 1):
        cur = off - 4 * k
        if cur < 0:
            return None
        for i in insn(img, cur):
            if i.mnemonic == "adrp" and i.op_str.split(",")[0].strip() == want:
                return adrp_page(img, cur)
            if i.op_str.split(",")[0].strip() == want:
                return None
    return None


def slot_readers(img, page, imm):
    hits = []
    for off in range(0, len(img) - 8, 4):
        w = struct.unpack_from("<I", img, off)[0]
        if (w & 0xFFC00000) != 0xF9400000:
            continue
        rn, rt = (w >> 5) & 0x1F, w & 0x1F
        if (((w >> 10) & 0xFFF) << 3) != imm:
            continue
        if base_from_adrp(img, off, rn) != page:
            continue
        hits.append((off, f"ldr x{rt}, [x{rn}, #0x{imm:x}]"))
    return hits


def mem_access(img, page, imm, require_adrp=True):
    hits = []
    for off in range(0, len(img) - 4, 4):
        w = struct.unpack_from("<I", img, off)[0]
        top = w & 0xFFC00000
        if top in LOADS:
            kind, scale = LOADS[top]
        elif top in STORES:
            kind, scale = STORES[top]
        else:
            continue
        if (((w >> 10) & 0xFFF) * scale) != imm:
            continue
        page_ok = base_from_adrp(img, off, (w >> 5) & 0x1F) == page
        if require_adrp and not page_ok:
            continue
        hits.append((off, kind, w & 0x1F, (w >> 5) & 0x1F, page_ok))
    return hits


def orr_seed(img, orr_off, reg_text, back=80):
    for k in range(1, back + 1):
        cur = orr_off - 4 * k
        if cur < 0:
            return None
        for i in insn(img, cur):
            if i.mnemonic == "mov" and i.op_str.split(",")[0].strip() == reg_text:
                return i.op_str.split("#")[-1].strip()
    return None


def llsc_chain(img):
    sites = [off for off in range(0, len(img) - 4, 4)
             if (struct.unpack_from("<I", img, off)[0] & LDXRB_MASK) == LDXRB]
    chain = []
    for off in sites:
        seed = None
        reg = None
        for i in insn(img, off, 32):
            if i.mnemonic == "orr" and "#0x" in i.op_str:
                seed = "0x" + i.op_str.split("#")[-1].strip()
                break
            if i.mnemonic == "orr" and i.op_str.count("w") >= 3:
                reg = i.op_str.split(",")[-1].strip()
                break
        if seed is None and reg:
            got = orr_seed(img, off, reg)
            seed = f"0x{int(got, 16):02x} (mov {reg})" if got else f"reg {reg}"
        chain.append((off, seed))
    return chain


def dump(name, items, fmt):
    print(f"== {name} ==")
    for it in items:
        print("  " + fmt(it))
    print(f"  共 {len(items)} 处\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--inc", required=True, type=Path)
    ap.add_argument("--sp", required=True, type=Path)
    ap.add_argument("--inc-base", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--sp-base", type=lambda s: int(s, 0), default=None)
    args = ap.parse_args()
    for p in (args.inc, args.sp):
        if not p.is_file():
            sys.exit(f"missing {p}")
    inc, sp = args.inc.read_bytes(), args.sp.read_bytes()

    dump("inc 指针槽 0x7FB518 取用点",
         slot_readers(inc, 0x7FB000, 0x518), lambda h: f"{h[0]:06x}: {h[1]}")
    dump("inc LDXRB OR 写入链", llsc_chain(inc),
         lambda c: f"{c[0]:06x}: ldxrb/stxrb OR 种子 {c[1]}")
    dump("inc 0x804000 页字节访问",
         mem_access(inc, 0x804000, 0x500), lambda h: f"{h[0]:06x}: {h[1]:<4} w{h[2]}, [x{h[3]}, #0x500]")

    dump("sp 指针槽 0x50F6A0 取用点",
         slot_readers(sp, 0x50F000, 0x6A0), lambda h: f"{h[0]:06x}: {h[1]}")
    dump("sp 0x518BD8 字节访问（adrp 相邻）",
         mem_access(sp, 0x518000, 0xBD8), lambda h: f"{h[0]:06x}: {h[1]:<4} w{h[2]}, [x{h[3]}, #0xbd8]")
    dump("sp 0x518BD8 字节访问（含间接基址）",
         [h for h in mem_access(sp, 0x518000, 0xBD8, require_adrp=False) if not h[4]],
         lambda h: f"{h[0]:06x}: {h[1]:<4} w{h[2]}, [x{h[3]}, #0xbd8]")
    dump("sp 0x518BDC 字访问",
         mem_access(sp, 0x518000, 0xBDC, require_adrp=False),
         lambda h: f"{h[0]:06x}: {h[1]:<4} w{h[2]}, [x{h[3]}, #0xbdc]")

    if args.inc_base is not None:
        slot = struct.unpack_from("<Q", inc, 0x7FB518)[0]
        print(f"0x7FB518 槽值 = 0x{slot:x}（inc+0x{slot - args.inc_base:x}）")
        print(f"0x804500 dword = 0x{struct.unpack_from('<I', inc, 0x804500)[0]:08x}"
              f"（state=0x{inc[0x804500]:02x}, flag=0x{inc[0x804501]:02x}）")
    if args.sp_base is not None:
        slot = struct.unpack_from("<Q", sp, 0x50F6A0)[0]
        flag = struct.unpack_from("<I", sp, 0x518BD8)[0]
        print(f"0x50F6A0 槽值 = 0x{slot:x}（sp+0x{slot - args.sp_base:x}）")
        print(f"0x518BD8 dword = 0x{flag:08x}（byte=0x{flag & 0xff:02x}）"
              f"，0x518BDC = {struct.unpack_from('<i', sp, 0x518BDC)[0]}")


if __name__ == "__main__":
    main()
