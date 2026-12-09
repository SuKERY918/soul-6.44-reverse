import re,sys
for name in ('incite','gt'):
    data=open(f'_work/dump/{name}_image.bin','rb').read()
    print(f'== {name} size=0x{len(data):x}')
    hits=[]
    for pat in (rb'https?://[\x20-\x7e]{4,120}', rb'soulapp[\x20-\x7e]{0,60}', rb'gbHost', rb'/api/', rb'risk_data', rb'\.so\b'):
        for m in re.finditer(pat, data):
            hits.append((m.start(), m.group()[:120]))
    seen=set()
    for off,s in sorted(hits):
        if off in seen: continue
        seen.add(off)
        try: print(f'0x{off:08x} {s.decode("utf-8","replace")}')
        except: pass
