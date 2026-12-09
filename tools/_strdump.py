import re, os
def strings(path, minlen=5):
    data = open(path,'rb').read()
    out=[]
    for m in re.finditer(rb'[\x20-\x7e]{%d,}' % minlen, data):
        out.append((m.start(), m.group().decode('ascii')))
    return out
os.makedirs('_work/strings', exist_ok=True)
for name in ('incite','gt','soulpower'):
    ss = strings(f'_work/dump/{name}_image.bin', 5)
    with open(f'_work/strings/{name}_ascii.tsv','w',encoding='utf-8') as f:
        for off,s in ss:
            f.write(f'0x{off:08x}\t{s}\n')
    print(name, len(ss))
