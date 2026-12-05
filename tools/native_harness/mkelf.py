"""把解密镜像包装成 IDA 可加载的 ET_DYN：entry 0x18aa90、两个 PT_LOAD、无 section。

用法：python mkelf.py soulpower_full.bin _sp_raw.elf
"""

import struct
import sys

LOAD1 = (0, 0, 0, 0x4E4680, 0x4E4680, 5, 0x1000)          # RX 0..0x4e4680
LOAD2 = (0x4E8000, 0x4E8000, 0x4E8000, 0x2D000, 0x2D000, 6, 0x1000)  # RW


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    data = bytearray(open(src, "rb").read())

    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    hdr = ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3, 0xB7, 1, 0x18AA90, 0x40, 0, 0,
        64, 56, 2, 64, 0, 0,
    )
    phdr = b""
    for p in (LOAD1, LOAD2):
        phdr += struct.pack("<IIQQQQQQ", 1, p[5], p[0], p[1], p[2], p[3], p[4], p[6])
    assert len(hdr) == 64 and len(phdr) == 112
    data[0:64] = hdr
    data[0x40:0x40 + 112] = phdr
    open(dst, "wb").write(data)
    print("written", dst, len(data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
