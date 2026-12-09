import os
import re
import subprocess
import sys
import json

ADB = os.environ.get('ADB', r'D:\dev-tools\android-sdk\platform-tools\adb.exe')

LINE = re.compile(r'^([0-9a-f]+)-([0-9a-f]+) (\S{4}) ([0-9a-f]+) \S+ \S+\s*(.*)$')


def adb(args, binary=False):
    p = subprocess.run([ADB] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.decode('utf-8', 'replace'))
    return p.stdout if binary else p.stdout.decode('utf-8', 'replace')


def read_maps(pid):
    txt = adb(['exec-out', 'su', '-c', f'cat /proc/{pid}/maps'])
    out = []
    for ln in txt.splitlines():
        m = LINE.match(ln.strip())
        if not m:
            continue
        start, end, perms, off, path = m.groups()
        out.append({
            'start': int(start, 16), 'end': int(end, 16),
            'perms': perms, 'off': int(off, 16), 'path': path.strip(),
        })
    return out


def dd(pid, start, size):
    skip = start // 4096
    count = size // 4096
    raw = adb(['exec-out', 'su', '-c',
               f'dd if=/proc/{pid}/mem bs=4096 skip={skip} count={count} 2>/dev/null'],
              binary=True)
    return raw


def lib_segments(maps, libname):
    lib = [m for m in maps if m['path'].endswith('/' + libname)]
    if not lib:
        raise SystemExit(f'{libname} not mapped')
    base = min(m['start'] for m in lib)
    libset = {id(m) for m in lib}
    end = max(m['end'] for m in lib)
    bss = []
    for m in maps:
        if id(m) in libset or 'r' not in m['perms']:
            continue
        if m['path'] in ('', '[anon:.bss]') and base <= m['start'] < end:
            bss.append(m)
    return base, lib, bss, end


def main():
    if len(sys.argv) < 4:
        print('usage: mem_dump.py maps <pid> [lib] | dump <pid> <lib> <out.bin>')
        raise SystemExit(2)
    cmd, pid = sys.argv[1], sys.argv[2]
    maps = read_maps(pid)
    if cmd == 'maps':
        libname = sys.argv[3] if len(sys.argv) > 3 else None
        if libname:
            base, lib, bss, lend = lib_segments(maps, libname)
            segs = sorted(lib + bss, key=lambda m: m['start'])
            print(f'base=0x{base:x} elf_end=0x{lend-base:x}')
            for m in segs:
                live = m['path'] == '' or m['path'] == '[anon:.bss]'
                print(f"0x{m['start']:x}-0x{m['end']:x} {m['perms']} off=0x{m['off']:x} va=0x{m['start']-base:08x} sz=0x{m['end']-m['start']:x} {'bss' if live else m['path'].rsplit('/',1)[-1]}")
        else:
            for m in maps:
                print(f"0x{m['start']:x}-0x{m['end']:x} {m['perms']} off=0x{m['off']:x} {m['path']}")
        return

    libname, out = sys.argv[3], sys.argv[4]
    base, lib, bss, lend = lib_segments(maps, libname)
    segs = sorted(lib + bss, key=lambda m: m['start'])
    end = lend - base
    img = bytearray(end)
    meta = []
    for m in segs:
        va = m['start'] - base
        size = m['end'] - m['start']
        try:
            data = dd(pid, m['start'], size)
        except RuntimeError as e:
            print(f'skip va=0x{va:x}: {e}')
            continue
        if len(data) < size:
            print(f'short read va=0x{va:x}: {len(data)}/{size}')
            data = data + b'\0' * (size - len(data))
        img[va:va + size] = data[:size]
        meta.append({'va': va, 'size': size, 'perms': m['perms'], 'path': m['path']})
        print(f"va=0x{va:08x} sz=0x{size:x} {m['perms']} {'bss' if m['path'] in ('', '[anon:.bss]') else m['path']}")
    os.makedirs(os.path.dirname(out) or '.', exist_ok=True)
    open(out, 'wb').write(img)
    json.dump({'lib': libname, 'base': base, 'size': end, 'segs': meta},
              open(out + '.json', 'w'), indent=1)
    print(f'wrote {out} {len(img)} bytes base=0x{base:x}')


if __name__ == '__main__':
    main()
