"""扫描 ARM64 镜像中的 adrp+add / adrp+ldr 引用，输出代码 -> 目标地址表。

用法：python tools/arm64_xref.py <image.bin> <start_hex> <end_hex> [--str]
  --str   只保留目标落在字符串内部的结果（按字符串起点对齐打印）
"""

import bisect
import re
import sys

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG


def build_strings(img):
    starts, texts = [], []
    for m in re.finditer(rb'[\x20-\x7e]{4,}', img):
        starts.append(m.start())
        texts.append(m.group().decode('ascii'))
    return starts, texts


def lookup(starts, texts, tgt):
    i = bisect.bisect_right(starts, tgt) - 1
    if i < 0:
        return None
    st = starts[i]
    if tgt < st + len(texts[i]):
        return texts[i]
    return None


def main():
    path, s, e = sys.argv[1], int(sys.argv[2], 16), int(sys.argv[3], 16)
    only_str = '--str' in sys.argv
    img = open(path, 'rb').read()
    starts, texts = build_strings(img)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    md.skipdata = True
    adrp = {}
    total = 0
    for insn in md.disasm(img[s:e], s):
        m = insn.mnemonic
        if m.startswith('.') or m == 'udf':
            continue
        ops = insn.operands
        if m == 'adrp' and len(ops) == 2 and ops[0].type == ARM64_OP_REG:
            adrp[ops[0].reg] = ops[1].imm
            continue
        tgt = kind = None
        if m == 'add' and len(ops) == 3 and ops[1].type == ARM64_OP_REG and ops[2].type == ARM64_OP_IMM \
                and ops[0].type == ARM64_OP_REG and ops[0].reg == ops[1].reg:
            base = adrp.get(ops[1].reg)
            if base is not None:
                tgt, kind = base + ops[2].imm, 'add'
        elif m == 'ldr' and len(ops) == 2 and ops[1].type == ARM64_OP_MEM:
            mem = ops[1].mem
            base = adrp.get(mem.base)
            if base is not None:
                tgt, kind = base + mem.disp, 'ldr'
        if tgt is None:
            continue
        total += 1
        txt = lookup(starts, texts, tgt)
        if only_str and txt is None:
            continue
        print(f'0x{insn.address:08x} {kind} -> 0x{tgt:08x} {txt[:110] if txt else ""}')
    print(f'# total_refs={total}', file=sys.stderr)


if __name__ == '__main__':
    main()
