from capstone import *
img=open('_work/dump/incite_image.bin','rb').read()
md=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
s,e=0x4de790,0x4e0500
regs={}
found=[]
for i in md.disasm(img[s:e],s):
    if i.mnemonic=='adrp':
        p=i.op_str.split(', ')
        if len(p)==2: regs[p[0]]=int(p[1].lstrip('#'),16)
    elif i.mnemonic=='add':
        p=i.op_str.split(', ')
        if len(p)==3 and p[1] in regs and p[2].startswith('#'):
            a=regs[p[1]]+int(p[2].lstrip('#'),16)
            regs[p[0]]=a
            if 0x3c0000<=a<0x3d8000:
                z=img.find(b'\x00',a)
                try: t=img[a:z].decode('ascii')
                except Exception: continue
                if len(t)>2 and all(32<=ord(c)<127 for c in t): found.append((a,t))
seen=set(); out=[]
for a,t in found:
    if (a,t) in seen: continue
    seen.add((a,t)); out.append(f'{a:#x}\t{t}')
open('_work/strings/incite_nativeAb.txt','w',encoding='utf-8').write('\n'.join(out))
print(len(out),'strings'); print('\n'.join(out[:80]))
