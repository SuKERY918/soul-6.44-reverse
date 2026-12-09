from capstone import *
import struct
d=open('_work/libs/libc.so','rb').read()
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
for a in (0xbbfec,0xc7330,0xa2dac,0xcb880,0x96740):
    print(f'===== 0x{a:x}')
    for i in md.disasm(d[a:a+48],a):
        print(f'  {i.address:06x} {i.mnemonic:8s}{i.op_str}')
img=open('_work/dump/soulpower_image.bin','rb').read()
print('qword_51A568 =',hex(struct.unpack_from('<Q',img,0x51a568)[0]))
print('qword_51A548[0..2] =',[hex(struct.unpack_from('<Q',img,0x51a548+8*k)[0]) for k in range(3)])
