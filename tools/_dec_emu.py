import struct
from capstone import *
img=open('_work/dump/incite_image.bin','rb').read()
raw=img[0x7fe079:0x7fe079+76]
dec=bytes((b-2)&0xff ^ 0x83 for b in raw)
print('raw:', raw.hex())
print('dec:', dec.hex())
open('_work/dump/nativeAc_76.bin','wb').write(dec)
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for i in md.disasm(dec, 0):
    print(f'{i.address:04x}: {i.mnemonic:8s} {i.op_str}')
