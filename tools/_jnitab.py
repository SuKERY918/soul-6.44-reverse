import struct
img=open('_work/dump/gt_image.bin','rb').read()
base=0x7441ec3000
off=0xf57f8
raw=img[off:off+96]
print('raw:',raw.hex())
for k in range(4):
    n,s,f=struct.unpack_from('<QQQ',raw,k*24)
    print(f'[{k}] name=0x{n:x} sig=0x{s:x} fn=0x{f:x}')
    for lbl,v in (('name',n),('sig',s)):
        vv=v-base if v>base else v
        if 0<=vv<len(img):
            end=img.find(b'\x00',vv)
            print(f'     {lbl} -> 0x{vv:x}: {img[vv:end][:60]!r}')
        else:
            print(f'     {lbl} out of image (0x{v:x})')
    print(f'     fn   -> 0x{f-base:x}' if f>base else f'     fn raw 0x{f:x}')
