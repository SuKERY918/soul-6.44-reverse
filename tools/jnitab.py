import sys,struct,capstone

md=capstone.Cs(capstone.CS_ARCH_ARM64,capstone.CS_MODE_ARM|capstone.CS_MODE_LITTLE_ENDIAN)
md.detail=True

def cstr(d,a,lim=200):
    if a<=0 or a>=len(d): return None
    e=d.find(b"\0",a)
    if e<0: e=min(len(d),a+lim)
    s=d[a:e]
    try: return s.decode("utf-8")
    except: return None

def resolve(d,addr,base,limit=60):
    """扫描 addr 之前 limit 条指令，返回 (table, n)"""
    cand={}
    start=max(0,addr-base-4*limit)
    code=d[start:addr-base+4]
    insns=list(md.disasm(code,base+start))
    for i in insns:
        if i.mnemonic=="adrp" and len(i.operands)==2 and i.operands[1].type==capstone.arm64.ARM64_OP_IMM:
            cand[i.reg]=i.operands[1].imm
    table=None;n=None
    for i in insns:
        if i.mnemonic in("add","ldr","mov") and len(i.operands)>=2:
            op=i.op_str.replace(" ","")
            for r in list(cand):
                if op.startswith(r+",#"):
                    imm=op.split("#")[1]
                    tgt=cand[r]+int(imm,16)
                    if i.mnemonic=="ldr":
                        if tgt-base+8<=len(d):
                            tgt=struct.unpack_from("<Q",d,tgt-base)[0]
                        else: continue
                    if tgt>base:
                        off=tgt-base
                        if off+8<=len(d):
                            v1=struct.unpack_from("<Q",d,off)[0]
                            v2=struct.unpack_from("<Q",d,off+8)[0]
                            if base<=v1<base+len(d) and base<=v2<base+len(d):
                                s1=cstr(d,v1-base);s2=cstr(d,v2-base)
                                if s1 and s2 and (s2.startswith("(") ):
                                    table=tgt
    for i in insns:
        if i.mnemonic=="mov" and i.op_str.replace(" ","")=="w3,#":
            pass
    for i in insns[::-1]:
        if i.mnemonic=="mov" and i.op_str.replace(" ","").startswith("w3,#"):
            n=int(i.op_str.split("#")[1],16 if "0x" in i.op_str else 10);break
    return table,n

def dump(path,base,regaddrs):
    d=open(path,"rb").read()
    for ra in regaddrs:
        t,n=resolve(d,ra,base)
        print(f"== reg 0x{ra:x} table={hex(t) if t else None} n={n}")
        if not t: continue
        off=t-base
        cnt=n if n and 0<n<64 else 12
        for k in range(cnt):
            q=off+k*24
            if q+24>len(d): break
            pn,ps,pf=struct.unpack_from("<QQQ",d,q)
            nm=cstr(d,pn-base);sg=cstr(d,ps-base)
            if not nm: break
            print(f"  [{k}] {nm} {sg} -> 0x{pf:x}")

if __name__=="__main__":
    path=sys.argv[1];base=int(sys.argv[2],16)
    rs=[int(x,16) for x in sys.argv[3:]]
    dump(path,base,rs)
