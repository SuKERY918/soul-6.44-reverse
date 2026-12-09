from capstone import *
img=open('_work/dump/incite_image.bin','rb').read()
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
for i in md.disasm(img[0x4db680:0x4db950],0x4db680):
    print(f'{i.address:06x} {i.mnemonic:8s}{i.op_str}')
