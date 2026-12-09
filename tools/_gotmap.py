import re
addrs={0x7647abbfec:'4DB630',0x7647ac7330:'4DB640',0x7647aa2dac:'4DB2B0',0x7647a96740:'4DB300',0x7462ace3e8:'4DB310',0x7647acb880:'4DB320',0x7462ace4bc:'4DB330',0x7462ad2cbc:'4DB340',0x7462ad417c:'4DB430',0x7462ad3164:'4DB4A0',0x7462ace260:'4DB5C0'}
segs=[]
for line in open('_work/dump/maps2.txt',encoding='utf-8',errors='replace'):
    m=re.match(r'([0-9a-f]+)-([0-9a-f]+) (\S+) ([0-9a-f]+) \S+ \S+\s*(.*)',line.strip())
    if m:
        segs.append((int(m.group(1),16),int(m.group(2),16),m.group(3),int(m.group(4),16),m.group(5).strip()))
for a,name in sorted(addrs.items()):
    hit=None
    for s,e,p,o,path in segs:
        if s<=a<e: hit=(s,e,p,o,path); break
    if hit:
        s,e,p,o,path=hit
        print(f'{name} 0x{a:x} -> {p} off=0x{a-s:x} fileoff=0x{o+(a-s):x} {path}')
    else:
        print(f'{name} 0x{a:x} -> NOT FOUND')
