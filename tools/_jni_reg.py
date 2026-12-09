from capstone import *
img=open('_work/dump/gt_image.bin','rb').read()
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
hits=[]
for off in range(0, len(img)-4, 4):
    for i in md.disasm(img[off:off+4], off):
        if i.mnemonic=='ldr' and '#0x6b8]' in i.op_str:
            hits.append((off,i.op_str))
print('ldr #0x6b8 hits:',len(hits))
for a,s in hits[:40]: print(f'  0x{a:06x} {s}')
