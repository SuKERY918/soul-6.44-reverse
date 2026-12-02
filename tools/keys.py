import os,re
roots=["jadx_src/sources/yz","jadx_src/sources/xz","jadx_src/sources/a00","jadx_src/sources/zz","jadx_src/sources/cn/soulapp/android/soulpower","jadx_src/sources/cn/soulapp/android/Incite","jadx_src/sources/ca"]
put=re.compile(r'\.put\(\s*"((?:[^"\\]|\\.)*)"\s*,',re.S)
for root in roots:
    for dp,dn,fn in os.walk(root):
        for f in sorted(fn):
            if not f.endswith(".java"): continue
            p=os.path.join(dp,f); src=open(p,encoding="utf-8",errors="replace").read()
            ks=[]
            for m in put.finditer(src):
                if m.group(1) not in ks: ks.append(m.group(1))
            if ks: print(f"{p}\t{len(ks)}\t{','.join(ks)}")
