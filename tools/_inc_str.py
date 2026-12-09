import struct
img=open('_work/dump/incite_image.bin','rb').read()
for a in (0x3d5c7f,0x3d6000,0x3d5000):
    e=img.find(b'\x00',a)
    print(hex(a),'=',img[a:e][:100])
print('GOT 0x7fb3a0 ->',hex(struct.unpack_from('<Q',img,0x7fb3a0)[0]))
