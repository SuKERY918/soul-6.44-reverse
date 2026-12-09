import struct,re
img=open('_work/dump/incite_image.bin','rb').read()
base=0x73e3b66000
for got in (0x7fc9f0,0x7fb518,0x7fb510):
    v=struct.unpack_from('<Q',img,got)[0]
    print(f'GOT 0x{got:x} -> 0x{v:x}')
    segs=[]
    for line in open('_work/dump/maps2.txt',encoding='utf-8',errors='replace'):
        m=re.match(r'([0-9a-f]+)-([0-9a-f]+) (\S+) ([0-9a-f]+) \S+ \S+\s*(.*)',line.strip())
        if m: segs.append((int(m.group(1),16),int(m.group(2),16),m.group(3),int(m.group(4),16),m.group(5).strip()))
    for s,e,p,o,path in segs:
        if s<=v<e:
            print(f'   in {path} off=0x{o+(v-s):x} (inlib off 0x{(v-s):x})')
            break
    else:
        print('   not mapped (dumped image?)')
