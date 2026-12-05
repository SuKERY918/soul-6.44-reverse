"""把「bl <noreturn thunk> 紧跟下一个函数序言」的 bl 改成同目标 b。

IDA 自动分析会把这四条指令（例如 0x395c54 的 bl __stack_chk_fail）和下一个函数
（0x395c58 = SoulCrypt.g）粘成同一个函数，导致 define_func 失败、0x395c58 无法单独反编译。
改成 b 后函数边界恢复正常。
"""

import struct
import sys

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

CODE_START, CODE_END = 0x0, 0x4E4680
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)


def is_prologue(img, addr):
    ins = next(md.disasm(img[addr:addr + 4], addr), None)
    if ins is None:
        return False
    if ins.mnemonic == "sub" and ins.op_str.startswith("sp, sp, #"):
        return True
    if ins.mnemonic == "stp" and ins.op_str.startswith("x29, x30, [sp"):
        return True
    if ins.mnemonic == "str" and ins.op_str.startswith("x30, [sp"):
        return True
    if ins.mnemonic == "stp" and ins.op_str.startswith("x19, x20, [sp"):
        return True
    return False


def main():
    if len(sys.argv) != 4:
        print(__doc__)
        print("用法：python patch_bl_to_b.py <image.bin> <_sp_raw.elf> <_sp_fix.elf>")
        return 2
    img_path, src, dst = sys.argv[1], sys.argv[2], sys.argv[3]
    img = open(img_path, "rb").read()
    data = bytearray(open(src, "rb").read())

    patched = 0
    req_capstone = []
    off = CODE_START
    while off < CODE_END:
        ins = next(md.disasm(img[off:off + 4], off), None)
        if ins is not None and ins.mnemonic == "bl" and is_prologue(img, off + 4):
            enc = struct.unpack_from("<I", img, off)[0]
            struct.pack_into("<I", data, off, (enc - 0x80000000) & 0xFFFFFFFF)
            patched += 1
            req_capstone.append((off, ins.op_str))
        off += 4

    open(dst, "wb").write(data)
    print("patched", patched, "sites")
    for a, t in req_capstone[:20]:
        print(hex(a), "bl ->", t)
    return 0


if __name__ == "__main__":
    sys.exit(main())
