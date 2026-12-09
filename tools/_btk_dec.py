img=open('_work/dump/soulpower_image.bin','rb').read()
raw=img[0x320ca0:0x320ca0+29]
print('cipher:',raw.hex())
print('x1F   :',bytes(b^0x1f for b in raw))
print('x1F try2:',bytes(b^0x1f for b in img[0x320cad:0x320cad+16]))
# 也看 0x320c80..0x320ce0
print('ctx:',img[0x320c80:0x320ce0])
