import sys
sys.path.insert(0,'tools')
from sym_at import loadsym
d,segs,syms=loadsym(r"_work\libs\libc.so")
print("segs",[(hex(a),hex(b),hex(c)) for a,b,c in segs])
print("nsyms",len(syms))
print("first",syms[:5])
print("around 0x35740:",[s for s in syms if abs(s[0]-0x35740)<0x40][:5])
print("max va",max(s[0] for s in syms))
