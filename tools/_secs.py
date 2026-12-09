import struct
d=open(r"_work\libs\libc.so","rb").read()
shoff=struct.unpack_from('<Q',d,0x28)[0]; shnum=struct.unpack_from('<H',d,0x3c)[0]; shstr=struct.unpack_from('<H',d,0x3e)[0]
so=shoff+shstr*64
str_off=struct.unpack_from('<Q',d,so+0x18)[0]
for i in range(shnum):
    o=shoff+i*64
    nm=struct.unpack_from('<I',d,o)[0]
    ty=struct.unpack_from('<I',d,o+4)[0]
    addr,off,size=struct.unpack_from('<QQQ',d,o+0x10)
    link=struct.unpack_from('<I',d,o+0x28)[0]
    ent=struct.unpack_from('<Q',d,o+0x38)[0]
    e=d.find(b'\x00',str_off+nm)
    print(f'{i:2d} {d[str_off+nm:e].decode("latin1"):20s} type={ty} off=0x{off:x} size=0x{size:x} ent={ent} link={link}')
