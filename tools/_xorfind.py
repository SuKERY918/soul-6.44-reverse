img=open('_work/dump/gt_image.bin','rb').read()
for key in range(256):
    dec=bytes(b^key for b in img)
    for pat in (b'bth\x00', b'btk\x00'):
        i=dec.find(pat)
        if i>=0:
            print('key',hex(key),pat,'at',hex(i))
print('done')
