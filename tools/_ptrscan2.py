import struct
img=open('_work/dump/incite_image.bin','rb').read()
base=0x73e3b66000
for name,off in [('ct_url',0x3d4531),('webct_url',0x3d312a),('domain_dc',0x3cf798),('path_risk',0x3d20c0),('im_soul',0x3cea57)]:
    p=struct.pack('<Q',base+off)
    hits=[i for i in range(len(img)-8) if img[i:i+8]==p]
    print(name, hex(off), [hex(h) for h in hits[:10]])
