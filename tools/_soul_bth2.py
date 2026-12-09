import struct
img=open('_work/dump/soulpower_image.bin','rb').read()
for v in (0x3079f3,0x309360,0x3187e0):
    p=struct.pack('<Q',v)
    j=-1; hits=[]
    while True:
        j=img.find(p,j+1)
        if j<0: break
        hits.append(j)
    print(f'vaddr 0x{v:x} abs-refs: {[hex(h) for h in hits]}')
def dump(o,n,tag):
    print(f'--- {tag} 0x{o:x}')
    for k in range(0,n,16):
        chunk=img[o+k:o+k+16]
        print(f'  0x{o+k:06x} {chunk.hex()}  {chunk!r}')
dump(0x3079e0,64,'around bth str')
dump(0x3187c0,96,'around Hi class str')
