"""按 libsoulpower 的映射表把 /proc/<pid>/mem 的分段 dump 拼成 0x52c000 的镜像。

偏移表来自真机 /proc/<pid>/maps（基址 0x7b5683c000）：
    0x0        r-x 文件
    0x204000   r-x 文件 offset 0x204000（只有 1 页，用原始 .so 补）
    0x205000   r-x [anon:.bss]   0x262000
    0x467000   rwx [anon:.bss]   0x1000
    0x468000   r-x [anon:.bss]   0x7d000
    0x4e8000   rw- 文件 offset 0x204000
    0x518000   rw- 文件 offset 0x230000
    0x51b000   rw- [anon:.bss]
    0x526000   rw- 文件 offset 0x232000
    0x52a000   rw- 文件 offset 0x232000

用法：python assemble_full.py --dumps dumps --so libsoulpower.so --out soulpower_full.bin
"""

import argparse
import os

SIZE = 0x52C000

LAYOUT = [
    ("d_file.bin", 0x0, 0x0, 0x204000),          # 从 dump 拷 [0, 0x204000)
    ("d_anon1.bin", 0x205000, 0x0, 0x262000),
    ("d_rwx.bin", 0x467000, 0x0, 0x1000),
    ("d_anon2.bin", 0x468000, 0x0, 0x7D000),
    ("d_rw.bin", 0x4E8000, 0x0, 0x2D000),
    ("t_data.bin", 0x518000, 0x0, 0x3000),
    ("t_bss.bin", 0x51B000, 0x0, 0x8000),
    ("t_w1.bin", 0x526000, 0x0, 0x1000),
    ("t_w2.bin", 0x52A000, 0x0, 0x2000),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dumps", default="dumps")
    ap.add_argument("--so", required=True)
    ap.add_argument("--out", default="soulpower_full.bin")
    a = ap.parse_args()

    img = bytearray(SIZE)
    so = open(a.so, "rb").read()
    img[0x204000:0x205000] = so[0x204000:0x205000]
    for name, off, rel, size in LAYOUT:
        path = os.path.join(a.dumps, name)
        data = open(path, "rb").read()
        n = min(size, len(data))
        img[off:off + n] = data[rel:rel + n]
        print("%-14s -> 0x%06x  %d 字节" % (name, off, n))
    open(a.out, "wb").write(img)
    print("wrote %s %d" % (a.out, len(img)))


if __name__ == "__main__":
    main()
