from capstone import *
img=open(r"_work\gt2.bin","rb").read()
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
s=0xE782C; e=0xEFA40
reg={}
seen=set()
def cs(a,lim=90):
    if a<0 or a>=len(img): return None
    z=img.find(b"\0",a); 
    if z<0 or z-a<2: return None
    t=img[a:min(z,a+lim)]
    if all(32<=c<127 or c in (9,10) for c in t): return t.decode()
    return None
for i in md.disasm(img[s:e],s):
    if i.mnemonic=='adrp':
        p=i.op_str.split(', ')
        if len(p)==2 and p[1].startswith('#'):
            reg[p[0]]=int(p[1].lstrip('#'),16)
    elif i.mnemonic=='add':
        p=i.op_str.split(', ')
        if len(p)==3 and p[1] in reg and p[2].startswith('#'):
            reg[p[0]]=reg[p[1]]+int(p[2].lstrip('#'),16)
            t=cs(reg[p[0]])
            if t and len(t)>=3 and reg[p[0]] not in seen:
                seen.add(reg[p[0]])
                print(f'{i.address:06x} 0x{reg[p[0]]:x} {t!r}')
