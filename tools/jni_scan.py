import sys
from capstone import *

img = open(sys.argv[1], 'rb').read()
base = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
hits = []
for off in range(0, len(img) - 4, 4):
    for i in md.disasm(img[off:off + 4], off):
        if i.mnemonic == 'ldr' and '#0x6b8]' in i.op_str:
            hits.append(off)
print(f'ldr #0x6b8 hits: {len(hits)}')
for h in hits:
    s = max(0, h - 0xc0)
    regs = {}
    out = []
    w3 = None
    for i in md.disasm(img[s:h + 12], s):
        if i.mnemonic == 'adrp':
            p = i.op_str.split(', ')
            if len(p) == 2:
                regs[p[0]] = int(p[1].lstrip('#'), 16)
        elif i.mnemonic == 'add':
            p = i.op_str.split(', ')
            if len(p) == 3 and p[1] in regs and p[2].startswith('#'):
                regs[p[0]] = regs[p[1]] + int(p[2].lstrip('#'), 16)
        elif i.mnemonic == 'mov' and i.op_str.startswith('w3, #'):
            w3 = i.op_str.split('#')[1]
        if i.address == h:
            break
    strs = []
    for r, a in regs.items():
        if 0x300000 < a < 0x800000 and a < len(img):
            e = img.find(b'\x00', a)
            if e > a and e - a < 80:
                try:
                    s2 = img[a:e].decode('ascii')
                    if all(32 <= ord(c) < 127 for c in s2) and len(s2) > 2:
                        strs.append(f'{r}=0x{a:x}:{s2}')
                except Exception:
                    pass
    print(f'0x{h:x} w3={w3} regs={strs[:8]}')
