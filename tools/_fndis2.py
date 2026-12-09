from capstone import *
img=open('_work/dump/incite_image.bin','rb').read()
md=Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for n,a in [('nativeIp',0x4db7ac),('nativeBb',0x4db8ec),('nativeAg',0x4db840),('nativeAb',0x4db7fc)]:
    print(f'===== {n} @0x{a:x}')
    c=0
    for i in md.disasm(img[a:a+0x100], a):
        print(f'  {i.address:06x}: {i.mnemonic:8s} {i.op_str}')
        c+=1
        if c>=30: break
