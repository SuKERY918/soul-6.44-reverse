import re
rows=[]
for line in open('_work/strings/incite_xrefs.txt',encoding='utf-8'):
    m=re.match(r'0x([0-9a-f]+) (\w+) -> 0x([0-9a-f]+) ?(.*)', line.rstrip('\n'))
    if m: rows.append((int(m.group(1),16), int(m.group(3),16), m.group(4)))
for name,a,e in [('emuFileChk',0x4cbefc,0x4cbefc+0xf74),('magiskChk',0x4dba1c,0x4dba1c+0x5e4),('gbHostSel',0x4ca440,0x4ca440+0x650),('isEmulator',0x4d348c,0x4d348c+0x1e0)]:
    hit=[(c,t,s) for c,t,s in rows if a<=c<e]
    print(f'--- {name} 0x{a:x}-0x{e:x} refs={len(hit)}')
    for c,t,s in hit: print(f'   0x{c:08x} -> 0x{t:08x} {s[:95]}')
