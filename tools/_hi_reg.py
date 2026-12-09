from capstone import *
import struct
img=open('_work/dump/soulpower_image.bin','rb').read()
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail=True
s=0x3867C0; e=0x386B60
regs={}
for i in md.disasm(img[s:e], s):
    note=''
    if i.mnemonic=='adrp':
        parts=i.op_str.split(', ')
        if len(parts)==2:
            regs[parts[0]]=int(parts[1].lstrip('#'),16)
    elif i.mnemonic in ('add','ldr') and ', #' in i.op_str:
        pass
    if i.mnemonic=='add':
        parts=i.op_str.split(', ')
        if len(parts)==3 and parts[1] in regs and parts[2].startswith('#'):
            regs[parts[0]]=regs[parts[1]]+int(parts[2].lstrip('#'),16)
            a=regs[parts[0]]
            if 0x2f0000<a<0x340000 or 0x3a0000>a>0x300000:
                note=f'   <== 0x{a:x}'
    if i.mnemonic=='ldr' and ']' in i.op_str:
        note=''
    print(f'0x{i.address:06x}  {i.mnemonic:<8}{i.op_str}{note}')
