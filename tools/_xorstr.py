import re,sys
img=open('_work/dump/incite_image.bin','rb').read()
out=[]
for m in re.finditer(rb'(?:[0-9a-f]{16,})', img):
    s=m.group()
    if len(s)%2: continue
    try: b=bytes.fromhex(s.decode())
    except: continue
    d=bytes(x^0x34 for x in b)
    if all(0x20<=c<0x7f or c in (9,10,13) for c in d):
        txt=d.decode('ascii')
        if sum(ch.isalpha() for ch in txt) > len(txt)*0.5:
            out.append((m.start(), txt))
for off,txt in out:
    print(f'0x{off:08x}\t{txt}')
print('count',len(out), file=sys.stderr)
