"""按 jadx 源码逐个类文件列出 `.put("k", ...)` 的 key（紧凑对照表）。

默认依次尝试的源码根：
  <repo>/jadx_src/sources
  <workspace>/jadx_src/sources
  <workspace>/_work/jadx/sources
可用 --src 指定；缺失源码根或扫不到任何 .put 时打印明确错误并以非零码退出。
输出可直接重定向：python tools/keys.py > keys.txt；也可用 --out 写入文件。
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
CANDIDATE_SRC = (
    ROOT / "jadx_src" / "sources",
    ROOT.parent / "jadx_src" / "sources",
    ROOT.parent / "_work" / "jadx" / "sources",
)
SUBROOTS = ("yz", "xz", "a00", "zz", "cn/soulapp/android/soulpower", "cn/soulapp/android/Incite", "ca")
PUT_RE = re.compile(r'\.put\(\s*"((?:[^"\\]|\\.)*)"\s*,')


def resolve_src(cli_src):
    if cli_src:
        src = Path(cli_src)
        if not src.is_dir():
            print("错误: --src 目录不存在: %s" % src, file=sys.stderr)
            print("提示: 需要 jadx 反编译源码根（内含 yz/xz/a00 等包目录）", file=sys.stderr)
            return None
        return src
    for cand in CANDIDATE_SRC:
        if cand.is_dir():
            return cand
    print("错误: 找不到 jadx 源码根，候选目录均不存在:", file=sys.stderr)
    for cand in CANDIDATE_SRC:
        print("  " + str(cand), file=sys.stderr)
    print("提示: jadx 全量导出未入库，用 --src 指定（或放到上述任一位置）", file=sys.stderr)
    return None


def main(argv=None):
    p = argparse.ArgumentParser(description="列出 jadx 源码各类中 .put(key, ...) 的 key")
    p.add_argument("--src", help="jadx 源码根（默认自动探测）")
    p.add_argument("--out", help="输出文件路径（默认 stdout）")
    args = p.parse_args(argv)

    src = resolve_src(args.src)
    if src is None:
        return 2
    roots = [src / s for s in SUBROOTS]
    if not any(r.is_dir() for r in roots):
        print("错误: %s 下没有 yz/xz/a00/zz/... 等预期包目录，源码根不正确" % src, file=sys.stderr)
        return 2
    for r in roots:
        if not r.is_dir():
            print("警告: 子目录不存在，跳过: %s" % r, file=sys.stderr)

    lines = []
    nfiles = 0
    nputs = 0
    for base in roots:
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.java")):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                print("警告: 读取失败，跳过 %s: %s" % (path, exc), file=sys.stderr)
                continue
            keys = PUT_RE.findall(text)
            nfiles += 1
            nputs += len(keys)
            rel = path.relative_to(src).as_posix()
            lines.append("%s\t%d\t%s" % (rel, len(keys), ",".join(k.replace('"', "") for k in keys)))

    if nputs == 0:
        print("错误: 扫描 %d 个文件，未找到任何 .put(key, ...)（源码根或版本不对？）" % nfiles, file=sys.stderr)
        return 1
    payload = "\n".join(lines) + "\n"
    if args.out:
        out = Path(args.out)
        try:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(payload, encoding="utf-8", newline="\n")
        except OSError as exc:
            print("错误: 写 %s 失败: %s" % (out, exc), file=sys.stderr)
            return 2
        print("已写入 %s；%d 个文件、%d 个 put" % (out, nfiles, nputs), file=sys.stderr)
    else:
        sys.stdout.write(payload)
        print("共 %d 个文件、%d 个 put（src=%s）" % (nfiles, nputs, src), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
