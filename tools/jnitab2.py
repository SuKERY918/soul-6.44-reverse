import sys
from capstone import *

img=open(sys.argv[1],'rb').read()
base=int(sys.argv[2],16)
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
pts=[int(x,16) for x in sys.argv[3:]]

def cstr(a):
    if a<base: return None
    a-=base
    if a<0 or a>=len(img): return None
    e=img.find(b'\0',a)
    if e<0 or e-a>120: return None
    try: return img[a:e].decode('utf-8')
    except: return None

for h in pts:
    s=max(0,h-0x120); regs={}; table=None; n=None
    for i in md.disasm(img[s:h+0x40],s):
        if i.mnemonic=='adrp':
            p=i.op_str.split(', ')
            if len(p)==2 and p[1].startswith('#'):
                try: regs[p[0]]=int(p[1].lstrip('#'),16)
                except: pass
        elif i.mnemonic in('add','ldr'):
            p=i.op_str.split(', ')
            if len(p)==3 and p[1] in regs and p[2].startswith('#'):
                try: v=regs[p[1]]+int(p[2].lstrip('#'),16)
                except: continue
                if i.mnemonic=='ldr':
                    if v+8<=len(img): v=int.from_bytes(img[v:v+8],'little')
                    else: continue
                regs[p[0]]=v
        elif i.mnemonic=='mov' and i.op_str.startswith('w3, #'):
            n=int(i.op_str.split('#')[1],16 if '0x' in i.op_str else 10)
        elif i.mnemonic=='ldp' and i.op_str.startswith('q0, q1, ['):
            r=i.op_str.split('[')[1].split(',')[0]
            if r in regs and 0x200000<regs[r]<len(img) and regs[r]%8==0:
                table=regs[r]
    print(f'== 0x{h:x} table={hex(table+base) if table else None} n={n}')
    if not table: continue
    for k in range(n if n else 8):
        q=table+k*24
        if q+24>len(img): break
        pn=int.from_bytes(img[q:q+8],'little')
        ps=int.from_bytes(img[q+8:q+16],'little')
        pf=int.from_bytes(img[q+16:q+24],'little')
        nm=cstr(pn); sg=cstr(ps)
        if not nm: break
        print(f'  [{k}] {nm} {sg} -> 0x{pf-base:x}')
