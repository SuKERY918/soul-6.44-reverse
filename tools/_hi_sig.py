img=open('_work/dump/soulpower_image.bin','rb').read()
for a in (0x31e3d3,0x30932a,0x3187f0):
    e=img.find(b'\x00',a)
    print(hex(a),'=',img[a:e][:80])
