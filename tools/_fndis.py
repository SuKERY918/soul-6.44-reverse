import struct
from capstone import *
img=open('_work/dump/incite_image.bin','rb').read()
base=0x73e3b66000
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail=True
fns=[('nativeInit',0x4db48c),('nativeGetGbHost',0x4db4f4),('nativeAb',0x4db7fc),('nativeAc',0x4db388),
     ('nativeAd',0x4db43c),('nativeAe',0x4db624),('nativeAt',0x4db6ac),('nativeIp',0x4db7ac),
     ('nativeBb',0x4db8ec),('nativeAg',0x4db840)]
for n,a in fns:
    print(f'===== {n} @0x{a:x}')
    c=0
    for i in md.disasm(img[a:a+0x120], a):
        if i.mnemonic.startswith('.'): continue
        print(f'  {i.address:06x}: {i.mnemonic:8s} {i.op_str}')
        c+=1
        if c>=28: break
print('off_7FB510 =', struct.unpack_from('<Q', img, 0x7fb510)[0].to_bytes(8,'little').hex())
print('xmm_7FE079 =', img[0x7fe079:0x7fe079+16].hex())
