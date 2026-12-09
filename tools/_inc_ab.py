from capstone import *
img=open('_work/dump/incite_image.bin','rb').read()
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
for a in (0x4de790,0x4e0db0):
    print(f'===== 0x{a:x}')
    for i in md.disasm(img[a:a+60],a):
        print(f'  {i.address:06x} {i.mnemonic:8s}{i.op_str}')
