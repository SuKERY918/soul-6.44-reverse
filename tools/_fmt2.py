img=open('_work/dump/soulpower_image.bin','rb').read()
for a in (0x30ae98,0x30ae80):
    e=img.find(b'\x00',a)
    print(hex(a),'=',img[a:e][:80])
print(img[0x30ae60:0x30aec0])
