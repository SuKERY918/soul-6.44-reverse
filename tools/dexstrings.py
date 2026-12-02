import struct, sys, os, json, io

def uleb128(data, off):
    result = 0
    shift = 0
    while True:
        b = data[off]
        off += 1
        result |= (b & 0x7f) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, off

def dex_strings(path):
    data = open(path, 'rb').read()
    if data[:4] != b'dex\n':
        return []
    n, off = struct.unpack_from('<II', data, 0x38)
    out = []
    for i in range(n):
        sdata_off = struct.unpack_from('<I', data, off + i * 4)[0]
        _, p = uleb128(data, sdata_off)
        end = data.find(b'\0', p)
        raw = data[p:end]
        try:
            s = raw.decode('utf-8', 'surrogateescape')
        except Exception:
            s = raw.decode('latin-1')
        out.append(s)
    return out

if __name__ == '__main__':
    d = sys.argv[1]
    outdir = sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    for f in sorted(os.listdir(d)):
        if f.endswith('.dex'):
            ss = dex_strings(os.path.join(d, f))
            with open(os.path.join(outdir, f.replace('.dex', '.txt')), 'w', encoding='utf-8', errors='surrogateescape') as fh:
                fh.write('\n'.join(ss))
            print(f, len(ss), file=sys.stderr)
