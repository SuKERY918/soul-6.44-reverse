from capstone import *
img=open('_work/dump/incite_image.bin','rb').read()
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.skipdata=True
res=[]
for insn in md.disasm(img[0:0x3c2a80],0):
    m=insn.mnemonic
    if m.startswith('.') or m=='udf': continue
    if m=='adrp' and '#0x7fb' in insn.op_str:
        res.append((insn.address, insn.op_str))
print('count',len(res))
for a,s in res: print(f'  0x{a:06x} {s}')
