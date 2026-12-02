import struct

path = r'D:\workspace\Soul\extracted\lib\arm64-v8a\libsoulpower.so'
data = open(path, 'rb').read()
# .rela.dyn offset 0xee8 size 0x5fa0, .rela.plt 0x6e88 size 0
base = 0xee8
size = 0x5fa0
n = size // 24
for i in range(n):
    off, info, add = struct.unpack_from('<QQq', data, base + i*24)
    typ = info & 0xffffffff
    sym = info >> 32
    if 0x50f400 <= off <= 0x50f700 or 0x50f400 <= add <= 0x50f700:
        print(f"off={off:#x} type={typ} sym={sym} addend={add:#x}")
