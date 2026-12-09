from capstone import *
img=open('_work/dump/incite_image.bin','rb').read()
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
a=0x264e14
print('bytes:',img[a:a+64].hex())
for i in md.disasm(img[a:a+160],a):
    print(f'{i.address:06x} {i.mnemonic:8s}{i.op_str}')
