"""把 mem_dump.py 产出的镜像包装成 IDA 可加载的 ET_DYN（单 PT_LOAD，覆盖整镜像）。

用法：python tools/mkelf_gen.py <image.bin> <image.bin.json> <out.elf> [entry_hex]
"""

import json
import struct
import sys


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    src, meta_path, dst = sys.argv[1], sys.argv[2], sys.argv[3]
    entry = int(sys.argv[4], 16) if len(sys.argv) > 4 else 0
    data = bytearray(open(src, 'rb').read())
    meta = json.load(open(meta_path))

    ident = b'\x7fELF' + bytes([2, 1, 1, 0]) + b'\x00' * 8
    hdr = ident + struct.pack('<HHIQQQIHHHHHH', 3, 0xB7, 1, entry, 0x40, 0, 0,
                              64, 56, 1, 64, 0, 0)
    phdr = struct.pack('<IIQQQQQQ', 1, 7, 0, 0, 0, len(data), len(data), 0x1000)
    assert len(hdr) == 64 and len(phdr) == 56
    data[0:64] = hdr
    data[0x40:0x40 + 56] = phdr
    open(dst, 'wb').write(data)
    print('written', dst, len(data), 'entry', hex(entry), 'base', hex(meta['base']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
