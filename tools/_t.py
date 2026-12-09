from capstone import *
img=open('_work/dump/incite_image.bin','rb').read()
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.skipdata=True
for i in md.disasm(img[0x4db4b0:0x4db4e0], 0x4db4b0):
    print(hex(i.address), i.mnemonic, i.op_str, i.size)
print('---count scan---')
n=0
for i in md.disasm(img, 0):
    n+=1
    if n<5: print(hex(i.address), i.mnemonic, i.op_str)
print('total insns', n)
