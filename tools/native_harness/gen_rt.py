import re
import sys

src = sys.argv[1] if len(sys.argv) > 1 else 'imports.txt'
dst = sys.argv[2] if len(sys.argv) > 2 else 'rt_table.h'

rows = []
for line in open(src, encoding='utf-8'):
    m = re.match(r'0x([0-9a-f]+) -> (\S+)!(.+?)(\+\S+)?\s*(\(off .*\))?$', line.strip())
    if not m:
        continue
    rows.append((int(m.group(1), 16), m.group(2), m.group(3),
                 int(m.group(4), 16) if m.group(4) else 0))

rows.sort()
with open(dst, 'w', encoding='utf-8', newline='\n') as f:
    f.write('typedef struct { unsigned int slot; const char *lib; const char *sym; long add; } rt_ent;\n')
    f.write('static const rt_ent RT_TABLE[] = {\n')
    for slot, lib, sym, add in rows:
        f.write('  {0x%x, "%s", "%s", %d},\n' % (slot, lib, sym, add))
    f.write('};\n#define RT_TABLE_LEN ((int)(sizeof(RT_TABLE)/sizeof(RT_TABLE[0])))\n')
print('rows', len(rows))
