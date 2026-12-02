import os,re,sys
roots=["jadx_src/sources/yz","jadx_src/sources/xz","jadx_src/sources/a00","jadx_src/sources/zz","jadx_src/sources/cn/soulapp/android/soulpower","jadx_src/sources/ca"]
out=[]
pat=re.compile(r'\.put\(\s*"([^"]+)"\s*,\s*(.+?)\);')
for root in roots:
    for dp,dn,fn in os.walk(root):
        for f in sorted(fn):
            if not f.endswith(".java"): continue
            p=os.path.join(dp,f)
            src=open(p,encoding="utf-8",errors="replace").read()
            # only methods returning JSONObject-ish
            keys=[]
            for m in pat.finditer(src):
                k=m.group(1); v=m.group(2).strip()
                keys.append((k,v))
            if keys:
                out.append((p,len(src),keys))
for p,n,keys in out:
    print(f"### {p} ({n}B, {len(keys)} puts)")
    seen=set()
    for k,v in keys:
        if k in seen: continue
        seen.add(k)
        print(f"  {k} = {v[:150]}")
