img=open('_work/dump/soulpower_image.bin','rb').read()
for a in (0x30b198,0x31a0f8a,0x30b180,0x30b1a8):
    e=img.find(b'\x00',a)
    print(hex(a),'=',img[a:e][:120])
print('--- raw 0x30b180-0x30b1e0:',img[0x30b180:0x30b1e0])
