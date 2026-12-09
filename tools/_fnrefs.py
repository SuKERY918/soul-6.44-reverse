import re
rows=[]
for line in open('_work/strings/incite_xrefs.txt',encoding='utf-8'):
    m=re.match(r'0x([0-9a-f]+) (\w+) -> 0x([0-9a-f]+) ?(.*)', line.rstrip('\n'))
    if m: rows.append((int(m.group(1),16), int(m.group(3),16), m.group(4)))
fns=[('nativeInit',0x4db48c),('nativeGetGbHost',0x4db4f4),('nativeAb',0x4db7fc),('nativeAc',0x4db388),
     ('nativeAd',0x4db43c),('nativeAe',0x4db624),('nativeAt',0x4db6ac),('nativeIp',0x4db7ac),
     ('nativeBb',0x4db8ec),('nativeAg',0x4db840)]
ends=[fns[i+1][1] for i in range(len(fns)-1)]+[0x4dba00]
for (n,a),e in zip(fns,ends):
    hit=[(c,t,s) for c,t,s in rows if a<=c<e]
    print(f'--- {n} fn=0x{a:x} range=0x{a:x}-0x{e:x} refs={len(hit)}')
    for c,t,s in hit[:24]: print(f'   0x{c:08x} -> 0x{t:08x} {s[:90]}')
