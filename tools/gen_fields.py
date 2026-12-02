import io
import os
import re

ROOT = r"D:\workspace\Soul"
SRC = os.path.join(ROOT, "jadx_src", "sources")

TARGETS = [
    ("a.java", r"cn\soulapp\android\soulpower\a.java", "GLOBLE_BASE extra_data"),
    ("yz/a.java", r"yz\a.java", "device_info"),
    ("yz/c.java", r"yz\c.java", "frigerprint"),
    ("a00/k.java", r"a00\k.java", "标识"),
    ("a00/s.java", r"a00\s.java", "硬件"),
    ("FingerService.java", r"cn\soulapp\baseutility\fingerprint\FingerService.java", "指纹体"),
    ("xz/b.java", r"xz\b.java", "信封"),
    ("uy/f.java", r"uy\f.java", "REST 头"),
]

PUT = re.compile(r'\.put\(\s*("(?:[^"\\]|\\.)*"|[A-Za-z0-9_.$]+)\s*,\s*(.+?)\)\s*;')
CONST = re.compile(r'(?:(?:public|private|protected)\s+)?static\s+final\s+String\s+(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"')
REF = re.compile(r'\b([A-Za-z_$][\w$]*)\.(\w+)\b')


def build_index():
    idx = {}
    for dirpath, _, names in os.walk(SRC):
        for n in names:
            if not n.endswith(".java"):
                continue
            cls = n[:-5]
            p = os.path.join(dirpath, n)
            try:
                txt = io.open(p, encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            for m in CONST.finditer(txt):
                idx.setdefault((cls, m.group(1)), m.group(2))
    return idx


def resolve(expr, idx):
    def rep(m):
        v = idx.get((m.group(1), m.group(2)))
        if v is None:
            return m.group(0)
        return '"%s"' % v
    for _ in range(3):
        new = REF.sub(rep, expr)
        if new == expr:
            break
        expr = new
    return expr


def scan(path, idx):
    out = []
    with io.open(path, encoding="utf-8", errors="replace") as f:
        for no, line in enumerate(f, 1):
            s = line.strip()
            for m in PUT.finditer(s):
                key = m.group(1)
                if not key.startswith('"'):
                    key = resolve(key, idx)
                val = resolve(m.group(2).rstrip(), idx)
                out.append((no, key, val))
    return out


def esc(s):
    return s.replace("|", "\\|")


def main():
    idx = build_index()
    lines = ["# 附录 A：字段 put 全量机器提取", ""]
    lines.append("由 `tools/gen_fields.py` 解析 jadx 源码生成并解析同名类中的 `static final String` 常量；`file:line` 为反编译行号，key 仍为 `Class.field` 形式时表示该常量未能在源码中定位（多在未反编译成功的类里）。")
    for label, rel, title in TARGETS:
        p = os.path.join(SRC, rel)
        if not os.path.exists(p):
            lines.append("\n## %s（缺失 %s）\n" % (label, rel))
            continue
        rows = scan(p, idx)
        lines.append("\n## %s — %s（%d 条）\n" % (label, title, len(rows)))
        lines.append("| # | 行 | key | 取值表达式 |")
        lines.append("|---|---|---|---|")
        for i, (no, key, val) in enumerate(rows, 1):
            k = key.strip('"') if key.startswith('"') else key
            lines.append("| %d | %d | `%s` | `%s` |" % (i, no, esc(k), esc(val[:170])))
    out = os.path.join(ROOT, "report", "appendix-A-fields.md")
    with io.open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    print(out, len(lines), len(idx))


if __name__ == "__main__":
    main()
