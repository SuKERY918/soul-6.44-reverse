"""扫描 README.md 与 docs/**/*.md 的引用可用性。

检查项：
  错误（默认 exit 1）：Markdown 相对链接断链、表格列数不一致、docs 目录缺失/不可读。
  警告（默认 exit 0，--strict 时 exit 1）：正文/代码引用的 tools/、docs/、evidence/、
  samples/、analysis/ 路径不存在；旧 report/ 路径；正文（代码块外）硬编码 Windows 绝对路径。

用法：python tools/check_report.py [--strict]
"""

import argparse
import re
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
README = ROOT / "README.md"

LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)")
PATH_RE = re.compile(
    r"(?<![\w./\\-])((?:tools|docs|evidence|samples|analysis|requirements)[\\/]"
    r"[\w./\\\-\u4e00-\u9fa5]+\.(?:py|md|c|h|txt|json|apk|so|bin|csv))")
REPORT_RE = re.compile(r"(?<![\w./\\-])report[\\/][\w./\\\-\u4e00-\u9fa5]+")
ABS_RE = re.compile(r"(?<![\w])[A-Za-z]:[\\/](?:workspace|dev-tools|Program Files|Users)[\\/][^\s`'\"()（）]*")
TABLE_SEP_RE = re.compile(r"^\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?$")
FENCE_RE = re.compile(r"^\s*(```|~~~)")


def split_row(line):
    text = line.strip()
    if text.startswith("|"):
        text = text[1:]
    if text.endswith("|"):
        text = text[:-1]
    cols = []
    buf = []
    esc = False
    for ch in text:
        if esc:
            buf.append(ch)
            esc = False
        elif ch == "\\":
            buf.append(ch)
            esc = True
        elif ch == "|":
            cols.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    cols.append("".join(buf))
    return [c.strip() for c in cols]


def check_tables(name, lines, errors):
    in_fence = False
    block = []
    start = 0

    def flush():
        nonlocal block
        if len(block) >= 2:
            header_len = block[0][1]
            sep = any(TABLE_SEP_RE.match(raw) for _, _, raw in block[:3])
            if sep:
                for ln, cols, _ in block:
                    if cols != header_len:
                        errors.append("%s:%d 表格列数 %d != 表头 %d" % (name, ln, cols, header_len))
        block = []

    for idx, line in enumerate(lines, 1):
        if FENCE_RE.match(line):
            if in_fence:
                flush()
                in_fence = False
            else:
                flush()
                in_fence = True
            continue
        if in_fence:
            continue
        stripped = line.strip()
        if stripped.startswith("|") and stripped.count("|") >= 2:
            if not block:
                start = idx
            block.append((idx, len(split_row(line)), line))
        else:
            flush()
    flush()


def resolve_target(target, base):
    raw = target.split("#")[0].split("?")[0]
    if not raw:
        return True
    raw = raw.strip("<>")
    candidates = [base / raw, ROOT / raw, DOCS / raw, ROOT / "docs" / raw]
    return any(c.exists() for c in candidates)


def check_file(path, errors, warnings):
    name = path.relative_to(ROOT).as_posix()
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        errors.append("%s 读取失败: %s" % (name, exc))
        return 0
    check_tables(name, lines, errors)
    in_fence = False
    for idx, line in enumerate(lines, 1):
        if FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if not in_fence:
            for m in LINK_RE.finditer(line):
                target = m.group(1)
                if target.startswith(("http://", "https://", "mailto:", "file:", "#")):
                    continue
                if not resolve_target(target, path.parent):
                    errors.append("%s:%d 断链: %s" % (name, idx, target))
        for m in PATH_RE.finditer(line):
            ref = m.group(1)
            norm = ref.replace("\\", "/")
            if not (ROOT / norm).exists():
                warnings.append("%s:%d 引用不存在: %s" % (name, idx, ref))
        for m in REPORT_RE.finditer(line):
            if "|" in m.group(0):
                continue
            warnings.append("%s:%d 指向不存在的旧目录: %s" % (name, idx, m.group(0)))
        if not in_fence:
            for m in ABS_RE.finditer(line):
                warnings.append("%s:%d 硬编码绝对路径: %s" % (name, idx, m.group(0)))
    return len(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description="扫描 README.md 与 docs/**/*.md 的引用/表格/断链")
    p.add_argument("--strict", action="store_true", help="警告也作为失败（exit 1）")
    args = p.parse_args(argv)

    if not DOCS.is_dir():
        print("错误: docs 目录不存在: %s" % DOCS, file=sys.stderr)
        return 2
    files = ([README] if README.is_file() else []) + sorted(DOCS.glob("*.md"))
    if not files:
        print("错误: 未找到 README.md 或 docs/*.md", file=sys.stderr)
        return 2

    errors = []
    warnings = []
    total_lines = 0
    for path in files:
        total_lines += check_file(path, errors, warnings)

    print("范围       = README.md + docs/**/*.md")
    print("仓库根     = %s" % ROOT)
    print("文件数     = %d（%d 行）" % (len(files), total_lines))
    print("表格/断链  = 错误 %d 条" % len(errors))
    print("路径引用   = 警告 %d 条" % len(warnings))
    if warnings:
        print("\n警告汇总（%d 条，默认不阻塞）：" % len(warnings))
        for item in warnings:
            print("  " + item)
    if errors:
        print("\n错误汇总（%d 条，必须修复）：" % len(errors))
        for item in errors:
            print("  " + item)
        return 1
    if warnings and args.strict:
        print("\n--strict: 警告按失败处理", file=sys.stderr)
        return 1
    print("\n结论: 无断链/表格错误%s" % ("；警告 %d 条" % len(warnings) if warnings else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
