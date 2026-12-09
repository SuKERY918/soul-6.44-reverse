import struct
img=open('_work/dump/incite_image.bin','rb').read()
base=0x73e3b66000
targets={'nativeIp':0x3c46c3,'nativeAc':0x3c8c13,'nativeGetGbHost':0x3c966f,'nativeAb':0x3c9fe4,'nativeAe':0x3c9fed,'nativeAt':0x3c9ff6,'nativeAg':0x3cf65b,'nativeInit':0x3d14dd,'nativeAd':0x3d3206,'nativeBb':0x3d4665}
for n,off in targets.items():
    absp=struct.pack('<Q', base+off)
    hits=[i for i in range(0,len(img)-8) if img[i:i+8]==absp]
    rel=struct.pack('<I', off)
    hits2=[i for i in range(0,len(img)-4) if img[i:i+4]==rel]
    print(n, hex(off), 'abs_ptr_hits', [hex(h) for h in hits[:6]], 'u32_hits', [hex(h) for h in hits2[:6]])
