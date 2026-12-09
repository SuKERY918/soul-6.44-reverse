import sys
from capstone import *

img=open(sys.argv[1],'rb').read()
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
s=int(sys.argv[2],16); e=int(sys.argv[3],16)
regs={}
for i in md.disasm(img[s:e],s):
    note=''
    if i.mnemonic=='adrp':
        p=i.op_str.split(', ')
        if len(p)==2 and p[1].startswith('#'):
            try: regs[p[0]]=int(p[1].lstrip('#'),16)
            except: pass
    elif i.mnemonic=='add':
        p=i.op_str.split(', ')
        if len(p)==3 and p[1] in regs and p[2].startswith('#'):
            regs[p[0]]=regs[p[1]]+int(p[2].lstrip('#'),16)
            note=f'   ;=0x{regs[p[0]]:x}'
    print(f'{i.address:06x} {i.mnemonic:8s}{i.op_str}{note}')
