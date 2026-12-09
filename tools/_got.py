import struct,re
img=open('_work/dump/soulpower_image.bin','rb').read()
base=0x75a0cc3000
got={0x510330:'4DB630',0x510338:'4DB640',0x510170:'4DB2B0',0x510198:'4DB300',0x5101a0:'4DB310',0x5101a8:'4DB320',0x5101b0:'4DB330',0x5101b8:'4DB340',0x510230:'4DB430',0x510268:'4DB4A0',0x5102f8:'4DB5C0'}
for off,name in got.items():
    v=struct.unpack_from('<Q',img,off)[0]
    print(f'{name}: GOT 0x{off:x} -> 0x{v:x} (mod 0x{v-base:x})')
