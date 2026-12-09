import struct
img=open('_work/dump/soulpower_image.bin','rb').read()
base=0x75a0cc3000
for pat in (b'bth\x00', b'btk\x00'):
    i=-1
    while True:
        i=img.find(pat,i+1)
        if i<0: break
        print(f'{pat} at file 0x{i:x} vaddr 0x{i:x}')
        ptr=struct.pack('<Q', base+i)
        j=-1
        while True:
            j=img.find(ptr,j+1)
            if j<0: break
            print(f'   ptr ref at 0x{j:x} (module 0x{j:x})')
