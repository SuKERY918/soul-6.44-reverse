"""生成附录 A（字段 put 全量机器提取）的生成器。

TARGETS 是 6.44.0 的类路径：入库的 docs/appendix-A-fields.md 即由 6.44.0 jadx
全量导出生成。6.44.5 的同类实现类名已变化（如 REST 头 ParamsInterceptor 为 jy/f、
指纹体在 cn.soulapp.baseutility.fingerprint.FingerService），需要自行映射后核对。

默认依次尝试 <repo>/jadx_src/sources、<workspace>/jadx_src/sources，可用 --src 指定；
输出默认 stdout，用 --out 可写文件（默认不覆盖 docs/appendix-A-fields.md）。
缺失源码根 exit 2；个别目标缺失时仍输出"缺失"段，末尾以非零码退出。
"""

import argparse
import os
import re
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]
CANDIDATE_SRC = (
    ROOT / "jadx_src" / "sources",
    ROOT.parent / "jadx_src" / "sources",
)

TARGETS = [
    ("a.java", "cn/soulapp/android/soulpower/a.java", "GLOBLE_BASE extra_data"),
    ("yz/a.java", "yz/a.java", "device_info"),
    ("yz/c.java", "yz/c.java", "frigerprint"),
    ("a00/k.java", "a00/k.java", "标识"),
    ("a00/s.java", "a00/s.java", "硬件"),
    ("FingerService.java", "cn/soulapp/baseutility/fingerprint/FingerService.java", "指纹体"),
    ("xz/b.java", "xz/b.java", "信封"),
    ("uy/f.java", "uy/f.java", "REST 头"),
]

PUT = re.compile(r'\.put\(\s*("(?:[^"\\]|\\.)*"|[A-Za-z0-9_.$]+)\s*,\s*(.+?)\)\s*;')
CONST = re.compile(r'(?:(?:public|private|protected)\s+)?static\s+final\s+String\s+(\w+)\s*=\s*"((?:[^"\\]|\\.)*)"')
REF = re.compile(r'\b([A-Za-z_$][\w$]*)\.(\w+)\b')


def resolve_src(cli_src):
    if cli_src:
        src = Path(cli_src)
        if not src.is_dir():
            print("错误: --src 目录不存在: %s" % src, file=sys.stderr)
            print("提示: 需要 6.44.0 jadx 全量导出源码根（未入库）", file=sys.stderr)
            return None
        return src
    for cand in CANDIDATE_SRC:
        if cand.is_dir():
            return cand
    print("错误: 找不到 6.44.0 jadx 源码根，候选目录均不存在:", file=sys.stderr)
    for cand in CANDIDATE_SRC:
        print("  " + str(cand), file=sys.stderr)
    print("提示: jadx 全量导出未入库（docs/appendix-A-fields.md 即由它生成），用 --src 指定", file=sys.stderr)
    return None


def build_index(src):
    idx = {}
    nfiles = 0
    for dirpath, _, names in os.walk(src):
        for n in names:
            if not n.endswith(".java"):
                continue
            nfiles += 1
            cls = n[:-5]
            p = Path(dirpath) / n
            try:
                txt = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for m in CONST.finditer(txt):
                idx.setdefault((cls, m.group(1)), m.group(2))
    return idx, nfiles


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
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print("警告: 读取失败，按缺失处理 %s: %s" % (path, exc), file=sys.stderr)
        return None
    for no, line in enumerate(text.splitlines(), 1):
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


def main(argv=None):
    p = argparse.ArgumentParser(description="生成附录 A：字段 put 全量机器提取表")
    p.add_argument("--src", help="6.44.0 jadx 源码根（默认自动探测）")
    p.add_argument("--out", help="输出 .md 路径（默认 stdout，不覆盖入库文档）")
    args = p.parse_args(argv)

    src = resolve_src(args.src)
    if src is None:
        return 2
    idx, nfiles = build_index(src)
    if nfiles == 0:
        print("错误: %s 下没有 .java 文件，源码根不正确" % src, file=sys.stderr)
        return 2

    lines = ["# 附录 A：字段 put 全量机器提取", ""]
    lines.append("由 `tools/gen_fields.py` 解析 jadx 源码生成并解析同名类中的 `static final String` 常量；`file:line` 为反编译行号，key 仍为 `Class.field` 形式时表示该常量未能在源码中定位（多在未反编译成功的类里）。")
    missing = []
    for label, rel, title in TARGETS:
        path = src / rel
        if not path.is_file():
            missing.append(rel)
            lines.append("\n## %s（缺失 %s）\n" % (label, rel))
            continue
        rows = scan(path, idx)
        if rows is None:
            missing.append(rel)
            lines.append("\n## %s（读取失败 %s）\n" % (label, rel))
            continue
        lines.append("\n## %s — %s（%d 条）\n" % (label, title, len(rows)))
        lines.append("| # | 行 | key | 取值表达式 |")
        lines.append("|---|---|---|---|")
        for i, (no, key, val) in enumerate(rows, 1):
            k = key.strip('"') if key.startswith('"') else key
            lines.append("| %d | %d | `%s` | `%s` |" % (i, no, esc(k), esc(val[:170])))

    payload = "\n".join(lines) + "\n"
    if args.out:
        out = Path(args.out)
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(payload, encoding="utf-8", newline="\n")
        except OSError as exc:
            print("错误: 写 %s 失败: %s" % (out, exc), file=sys.stderr)
            return 2
        print("已写入 %s（%d 行，索引 %d 项）" % (out, len(lines), len(idx)), file=sys.stderr)
    else:
        sys.stdout.write(payload)
        print("已输出 %d 行（src=%s，索引 %d 项）" % (len(lines), src, len(idx)), file=sys.stderr)

    if missing:
        print("警告: %d/%d 个目标类在 %s 中缺失（6.44.0 类路径）: %s"
              % (len(missing), len(TARGETS), src, ", ".join(missing)), file=sys.stderr)
        print("提示: 6.44.5 类名已变化，需另行映射核对", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
