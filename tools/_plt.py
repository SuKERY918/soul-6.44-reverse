from capstone import *
import struct
img=open('_work/dump/soulpower_image.bin','rb').read()
base=0x75a0cc3000
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for p in (0x4db630,0x4db640,0x4db2b0,0x4db300,0x4db310,0x4db320,0x4db330,0x4db340,0x4db430,0x4db4a0,0x4db5c0):
    ins=list(md.disasm(img[p:p+16], p))
    got=None
    for i in ins:
        print(f'  {i.address:06x} {i.mnemonic} {i.op_str}')
        if i.mnemonic=='ldr' and 'x17' in i.op_str and '[x16,' in i.op_str:
            got=int(i.op_str.split('#')[1].rstrip(']'),16)
    print('---')
