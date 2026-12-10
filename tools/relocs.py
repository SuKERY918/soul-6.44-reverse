"""打印 libsoulpower.so .rela.dyn 中落在指定偏移区间的重定位项。

输入是需要显式提供/放到默认位置的 libsoulpower.so（解密抽取件，未入库）：
默认 <repo>/extracted/lib/arm64-v8a/libsoulpower.so，可用 --so 覆盖。
缺失输入时打印明确错误并以非零码退出。
"""

import argparse
import struct
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SO = ROOT / "extracted" / "lib" / "arm64-v8a" / "libsoulpower.so"


def _int0(text):
    try:
        return int(text, 0)
    except ValueError:
        raise argparse.ArgumentTypeError("需要整数（可 0x 前缀）：%r" % (text,))


def main(argv=None):
    p = argparse.ArgumentParser(description="打印 .rela.dyn 重定位项（默认只看 0x50f400-0x50f700）")
    p.add_argument("--so", default=str(DEFAULT_SO), help="libsoulpower.so 路径（默认 %s）" % DEFAULT_SO)
    p.add_argument("--base", type=_int0, default=0xEE8, help=".rela.dyn 文件偏移（默认 0xee8）")
    p.add_argument("--size", type=_int0, default=0x5FA0, help=".rela.dyn 字节数（默认 0x5fa0）")
    p.add_argument("--lo", type=_int0, default=0x50F400, help="关注区间下界（默认 0x50f400）")
    p.add_argument("--hi", type=_int0, default=0x50F700, help="关注区间上界（默认 0x50f700）")
    args = p.parse_args(argv)

    path = Path(args.so)
    if not path.is_file():
        print("错误: 缺少输入 %s" % path, file=sys.stderr)
        print("提示: 该文件来自真机 dump 的 libsoulpower.so 解密镜像（未入库），用 --so 指定", file=sys.stderr)
        return 2
    try:
        data = path.read_bytes()
    except OSError as exc:
        print("错误: 读取 %s 失败: %s" % (path, exc), file=sys.stderr)
        return 2
    end = args.base + args.size
    if len(data) < end:
        print("错误: 文件只有 %d 字节，不足以覆盖 .rela.dyn [%#x, %#x)" % (len(data), args.base, end), file=sys.stderr)
        return 2

    n = args.size // 24
    hits = 0
    print("so   = %s（%d 字节）" % (path, len(data)))
    print("区间 = .rela.dyn [%#x, %#x)，%d 项；关注 off/addend ∈ [%#x, %#x]"
          % (args.base, end, n, args.lo, args.hi))
    for i in range(n):
        off, info, add = struct.unpack_from("<QQq", data, args.base + i * 24)
        typ = info & 0xFFFFFFFF
        sym = info >> 32
        if args.lo <= off <= args.hi or args.lo <= add <= args.hi:
            hits += 1
            print("off=%#x type=%d sym=%d addend=%#x" % (off, typ, sym, add))
    print("命中 %d 项" % hits)
    if hits == 0:
        print("警告: 区间内无重定位项，检查 --so/--base/--size/--lo/--hi 是否匹配该 so 版本", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
