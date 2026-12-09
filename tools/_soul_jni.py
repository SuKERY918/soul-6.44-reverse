import struct
from capstone import *
img=open('_work/dump/soulpower_image.bin','rb').read()
for v in (0x3079f3,0x309360,0x3187e0):
    p=struct.pack('<I',v)
    j=-1; hits=[]
    while True:
        j=img.find(p,j+1)
        if j<0: break
        hits.append(j)
    print(f'vaddr 0x{v:x} 32bit-refs: {[hex(h) for h in hits][:12]}')
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
hits=[]
for off in range(0, len(img)-4, 4):
    for i in md.disasm(img[off:off+4], off):
        if i.mnemonic=='ldr' and '#0x6b8]' in i.op_str:
            hits.append((off,i.op_str))
print('ldr #0x6b8:',len(hits))
for a,s in hits[:20]: print(f'  0x{a:06x} {s}')
