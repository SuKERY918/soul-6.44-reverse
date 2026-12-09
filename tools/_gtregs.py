from capstone import *
img=open('_work/dump/gt_image.bin','rb').read()
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for s,e in [(0xcb980,0xcba20),(0xe6600,0xe66b0),(0xe63d0,0xe6480)]:
    print(f'===== 0x{s:x}-0x{e:x}')
    for i in md.disasm(img[s:e], s):
        print(f'  {i.address:06x}: {i.mnemonic:8s} {i.op_str}')
