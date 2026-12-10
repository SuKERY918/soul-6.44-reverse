"""对 evidence/cs-oracle.json 的 22 组 6.44.0 真机样本做 12 字节可预测断言。

断言范围仅 [2..9] 与 [12..15]（共 12 字节）。counter=[1]、salt2=[10..11]、aa=[16]
是 22 组样本中的观测注入值，不参与推导。

"22/22" 的含义：给定观测注入，公式对 22 组样本各自的 12 个可预测字节逐字节命中；
它不等于"cs 18 字节全部复现"。salt2 的语义见 evidence/cs-native-6445.txt §6：
[10]=libIncite[0x804500] 低字节（进程盐）、[11]=栈盐，都不是 aa。
"""

import argparse
import json
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import cs_spec

ORACLE_JSON = ROOT / "evidence" / "cs-oracle.json"
PREDICTED = list(range(2, 10)) + list(range(12, 16))
INJECT_COUNTER = 0xAD
INJECT_SALT2 = b"\x00\x20"
INJECT_AA = 0x00


def _int0(text):
    try:
        return int(text, 0)
    except ValueError:
        raise argparse.ArgumentTypeError("需要整数（可 0x 前缀）：%r" % (text,))


def _hex_salt(text):
    try:
        b = bytes.fromhex(text)
    except ValueError:
        raise argparse.ArgumentTypeError("--salt 需要 4 位 hex：%r" % (text,))
    if len(b) != 2:
        raise argparse.ArgumentTypeError("--salt 需要 2 字节（4 位 hex）：%r" % (text,))
    return b


def load_rows(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    rows = []
    for i, item in enumerate(data, 1):
        if len(item) != 4:
            raise ValueError("第 %d 行不是 [ts, Q, H, cs]：%r" % (i, item))
        ts, q, h, cs = item
        exp = bytes.fromhex(str(cs))
        if len(exp) != 18:
            raise ValueError("第 %d 行 cs 长度 %d 字节（应为 18）：%r" % (i, len(exp), cs))
        rows.append((int(ts), str(q), str(h), exp))
    return rows


def main(argv=None):
    p = argparse.ArgumentParser(description="22 组真机 oracle 的 12 个可预测字节断言")
    p.add_argument("--oracle", default=str(ORACLE_JSON), help="默认 evidence/cs-oracle.json")
    p.add_argument("--counter", type=_int0, default=INJECT_COUNTER, help="注入字节[1]（观测值）")
    p.add_argument("--salt", type=_hex_salt, default=INJECT_SALT2, help="注入字节[10..11]（观测值）")
    p.add_argument("--aa", type=_int0, default=INJECT_AA, help="注入字节[16]（观测值）")
    args = p.parse_args(argv)

    path = Path(args.oracle)
    if not path.is_file():
        print("错误: 缺少 oracle 输入 %s" % path, file=sys.stderr)
        print("提示: python tools/cs_oracle_from_evidence.py <cs-oracle.txt> %s" % path, file=sys.stderr)
        return 2
    try:
        rows = load_rows(path)
    except (ValueError, json.JSONDecodeError) as exc:
        print("错误: %s" % exc, file=sys.stderr)
        return 2

    counter = args.counter
    salt2 = args.salt
    aa = args.aa
    print("oracle     = %s" % path)
    print("统计口径   = 仅 [2..9][12..15] 共 12 字节；22/22 表示 22 组样本各自 12 字节全命中")
    print("注入(观测) = counter=0x%02x salt2=%s aa=0x%02x（不参与推导，[10..11] 语义 UNVERIFIED）"
          % (counter, salt2.hex(), aa))
    print("说明       = 该结果不能写成 cs 18 字节完全复现；[10..11] 由调用方注入")

    inj_bad = []
    for idx, (ts, q, h, exp) in enumerate(rows, 1):
        if (exp[1], exp[10:12], exp[16]) != (counter & 0xFF, salt2, aa & 0xFF):
            inj_bad.append((idx, exp[1], exp[10:12].hex(), exp[16]))
    if inj_bad:
        print("注入不一致: %d/%d 组与给定注入不符（前 3 条：%s）"
              % (len(inj_bad), len(rows), inj_bad[:3]))
        return 1
    print("注入一致性 = %d/%d 组样本的 [1]/[10..11]/[16] 均等于观测注入" % (len(rows), len(rows)))

    ok = 0
    for idx, (ts, q, h, exp) in enumerate(rows, 1):
        got = cs_spec.gen_cs(ts, q, h, counter, salt2, aa)
        bad = [i for i in PREDICTED if got[i] != exp[i]]
        if bad:
            print("样本 %02d ts=%d Q=%r H=%r FAIL 不一致字节: %s"
                  % (idx, ts, q, h, ", ".join("[%d] 计算=%02x 期望=%02x" % (i, got[i], exp[i]) for i in bad)))
        else:
            print("样本 %02d ts=%d Q=%r H=%r PASS 12/12" % (idx, ts, q, h))
            ok += 1
    total = len(rows)
    print("结果: %d/%d PASS" % (ok, total))
    if ok != total:
        print("结论: 可预测字节存在不一致，算法或注入口径需复核", file=sys.stderr)
        return 1
    print("结论: 12 个可预测字节 %d/%d 命中（[10..11] 仍属注入，UNVERIFIED）" % (ok, total))
    return 0


if __name__ == "__main__":
    sys.exit(main())
