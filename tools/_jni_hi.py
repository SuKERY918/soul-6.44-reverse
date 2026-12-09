from capstone import *
img=open('_work/dump/soulpower_image.bin','rb').read()
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
hits=[0x2754b0,0x2a4070,0x386790,0x38684c,0x3868e8,0x3869ec,0x386a64,0x386ae0,0x387680,0x38efc8,0x390cec,0x39412c,0x396904,0x39778c,0x397828,0x397a9c,0x3a111c,0x483afc,0x4dbd44,0x4ddd44]
for h in hits:
    s=max(0,h-0x80)
    regs={}
    out=[]
    for i in md.disasm(img[s:h+8], s):
        if i.mnemonic=='adrp':
            parts=i.op_str.split(', ')
            if len(parts)==2:
                regs[parts[0]]=int(parts[1].lstrip('#'),16)
        elif i.mnemonic=='add':
            parts=i.op_str.split(', ')
            if len(parts)==3 and parts[1] in regs and parts[2].startswith('#'):
                addr=regs[parts[1]]+int(parts[2].lstrip('#'),16)
                if 0x300000<addr<0x3a0000: out.append(hex(addr))
        if i.address==h: break
    print(f'0x{h:x} -> {out}')
