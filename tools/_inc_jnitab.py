import struct
img=open('_work/dump/incite_image.bin','rb').read()
base=0x73e3b66000
off=0x7ca318
raw=img[off:off+240]
for k in range(10):
    n,s,f=struct.unpack_from('<QQQ',raw,k*24)
    def s_at(v):
        p=v-base if v>=base and (v-base)<len(img) else None
        if p is None or p>len(img): return f'0x{v:x}(out)'
        e=img.find(b'\x00',p)
        return img[p:e].decode('latin1')
    print(f'[{k}] name={s_at(n)!r} sig={s_at(s)!r} fn=0x{f-base:x}' if f>=base else f'[{k}] name={s_at(n)!r} sig={s_at(s)!r} fn(raw)=0x{f:x}')
