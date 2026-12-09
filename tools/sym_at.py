import struct
import sys


def loadsym(path):
    d = open(path, 'rb').read()
    assert d[:4] == b'\x7fELF'
    phoff = struct.unpack_from('<Q', d, 0x20)[0]
    shoff = struct.unpack_from('<Q', d, 0x28)[0]
    phnum = struct.unpack_from('<H', d, 0x38)[0]
    shnum = struct.unpack_from('<H', d, 0x3c)[0]
    segs = []
    for i in range(phnum):
        o = phoff + i * 56
        p_type, p_flags = struct.unpack_from('<II', d, o)
        p_off, p_vaddr, _, p_filesz = struct.unpack_from('<QQQQ', d, o + 8)
        if p_type == 1:
            segs.append((p_off, p_vaddr, p_filesz))
    dyn = None
    for i in range(shnum):
        o = shoff + i * 64
        sh_type = struct.unpack_from('<I', d, o + 4)[0]
        sh_addr, sh_off, sh_size = struct.unpack_from('<QQQ', d, o + 0x10)
        sh_link, sh_info = struct.unpack_from('<II', d, o + 0x28)
        sh_entsize = struct.unpack_from('<Q', d, o + 0x38)[0]
        if sh_type == 2:
            dyn = (sh_addr, sh_off, sh_size, sh_link, sh_entsize)
            break
        if sh_type == 11 and dyn is None:
            dyn = (sh_addr, sh_off, sh_size, sh_link, sh_entsize)
    syms = []
    if dyn:
        s_addr, s_off, s_size, link, ent = dyn
        so = shoff + link * 64
        str_addr, str_off, str_size = struct.unpack_from('<QQQ', d, so + 0x10)
        for k in range(s_off, s_off + s_size, ent or 24):
            st_name, st_info, st_other, st_shndx = struct.unpack_from('<IBBH', d, k)
            st_value, st_size2 = struct.unpack_from('<QQ', d, k + 8)
            if st_name == 0:
                continue
            e = d.find(b'\x00', str_off + st_name)
            name = d[str_off + st_name:e].decode('latin1')
            syms.append((st_value, st_size2, name))
    return d, segs, syms


def foff2vaddr(segs, foff):
    for po, va, sz in segs:
        if po <= foff < po + sz:
            return va + (foff - po)
    return None


def lookup(syms, va):
    exact = [x for x in syms if x[0] == va and x[2]]
    if exact:
        return ('EXACT', exact[0][2], 0)
    best = None
    for sv, ssz, name in syms:
        if sv <= va < sv + (ssz if ssz else 1) and name:
            if best is None or sv > best[0]:
                best = (sv, name, va - sv)
    return best


if __name__ == '__main__':
    path = sys.argv[1]
    d, segs, syms = loadsym(path)
    for a in sys.argv[2:]:
        foff = int(a, 16)
        va = foff2vaddr(segs, foff)
        b = lookup(syms, va) if va is not None else None
        print(f'{path} off 0x{foff:x} va 0x{va:x} -> {b}')
