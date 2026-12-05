"""从 imports.txt 生成 harness 用的 GOT 回填表 got_table.h。

imports.txt 由真机运行时反查得到（把镜像 RW 区里落在各 so 区间内的指针映射回 lib!symbol），
格式每行一条：0x510168 -> libc.so!__cxa_finalize+0x0
"""

import re
import sys

MANUAL = {
    0x510198: ("libc.so", "strlen"),
    0x5101A8: ("libc.so", "memcpy"),
    0x5102B0: ("libc.so", "memset"),
}


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        print("用法：python gen_got.py imports.txt got_table.h")
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    rows = {}
    for line in open(src, encoding="utf-8"):
        m = re.match(r"0x([0-9a-f]+) -> (\S+)!(\S+?)(?:\(?\+0x|$)", line.strip())
        if not m:
            continue
        slot = int(m.group(1), 16)
        lib, sym = m.group(2), m.group(3)
        if not (0x510000 <= slot < 0x515000):
            continue
        if sym.startswith("__libc_init"):
            continue
        rows[slot] = (lib, sym)
    rows.update(MANUAL)
    items = sorted(rows.items())
    with open(dst, "w", encoding="utf-8") as f:
        f.write("typedef struct { unsigned long slot; const char* lib; const char* sym; } got_ent;\n")
        f.write("static const got_ent GOT_TABLE[] = {\n")
        for slot, (lib, sym) in items:
            f.write('  {0x%x, "%s", "%s"},\n' % (slot, lib, sym))
        f.write("};\n")
        f.write("#define GOT_TABLE_LEN %d\n" % len(items))
    print("wrote", len(items), "entries ->", dst)
    return 0


if __name__ == "__main__":
    sys.exit(main())
