"""6.44.0 真机 4 条 cs 样本逐字节比对（输入 evidence/cs-samples.txt）。

逐字节口径：
  [0]      常量 0x02                 -> 断言
  [1]      counter（观测注入）        -> 注入，不推导
  [2..9]   m1/p1 交错（可复算）       -> 断言
  [10..11] 语义 UNVERIFIED           -> 注入，不计入失败
  [12..15] m2（可复算但样本入参 sb3 不可得）-> 6.44.0 残差未闭合，计入失败
  [16]     InfoGather.aa（观测注入）   -> 注入
  [17]     counter ^ 0x23            -> 断言

默认模式：存在任一 mismatch 即 exit 1（满足"mismatch 必须非零退出"）。
--allow-known-residual：仅用于回归——要求 [0]/[2..9]/[17] 全过、且不一致只出现在 [12..15] 时 exit 0，
并在输出中明确"6.44.0 残差未闭合"，不改变 UNVERIFIED 结论。
"""

import argparse
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import cs_spec

DEFAULT_SAMPLES = ROOT / "evidence" / "cs-samples.txt"

UA_TEMPLATE = ("cn.soulapp.android/b25cff Mozilla/5.0 (Linux; Android 17; PLQ110 Build/CP2A.260605.016; wv) "
               "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/144.0.7559.132 Mobile Safari/537.36 "
               "SoulBegin-Android-6.44.0-%s-SoulEnd")
AID = "10000003"
AV = "6.44.0"
DI = "aw/8V5yE89oDAL8Re0p3b1ST"
SDI = "UExRMTEwNjdAja8EY1-JLg__9a5f9beff2103fa90fca8c0f3c42dc72"
CANDIDATE_PATH = "/api/v1/preAppUpgrade/bundlePatches"

META = {
    "1a2367c010e": {"net": "wifi", "sb3_source": "docs/12.4.3 抓包 path（已确认）"},
    "1a2367c040c": {"net": "wifi", "sb3_source": "sb3 不可得（残差样本，仅 01 的 path 有文档）"},
    "1a2368fd160": {"net": "wifi", "sb3_source": "sb3 不可得（残差样本）"},
    "1a236a0928a": {"net": "4g", "sb3_source": "sb3 不可得；UA 网段=4g（docs/11 第 81 行）"},
}

PREDICTED_API = list(range(2, 10))
RESIDUAL = list(range(12, 16))


def load_samples(path):
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) != 5 or not parts[0].isdigit():
            continue
        at, cs = parts[3].lower(), parts[4].lower()
        if len(cs) != 36:
            continue
        try:
            raw = bytes.fromhex(cs)
        except ValueError:
            continue
        if len(raw) != 18:
            continue
        rows.append((parts[0], at, raw))
    return rows


def expected_h(at, net):
    return UA_TEMPLATE % net + AID + at + AV + DI + SDI


def describe(i, got, exp):
    if i == 0:
        return "常量"
    if i == 1:
        return "注入 counter"
    if 2 <= i <= 9:
        return "m1/p1 交错"
    if i in (10, 11):
        return "注入（UNVERIFIED）"
    if 12 <= i <= 15:
        return "m2"
    if i == 16:
        return "注入 aa"
    return "counter^0x23"


def main(argv=None):
    p = argparse.ArgumentParser(description="6.44.0 真机 4 条 cs 样本逐字节比对")
    p.add_argument("--cs-samples", default=str(DEFAULT_SAMPLES), help="默认 evidence/cs-samples.txt")
    p.add_argument("--allow-known-residual", action="store_true",
                   help="仅回归用：不一致只在 [12..15] 时 exit 0（已知残差）")
    args = p.parse_args(argv)

    path = Path(args.cs_samples)
    if not path.is_file():
        print("错误: 缺少样本输入 %s" % path, file=sys.stderr)
        return 2
    try:
        rows = load_samples(path)
    except OSError as exc:
        print("错误: 读取 %s 失败: %s" % (path, exc), file=sys.stderr)
        return 2
    if len(rows) != 4:
        print("错误: %s 解析到 %d 条样本（应为 4 条）" % (path, len(rows)), file=sys.stderr)
        return 2

    print("样本文件   = %s" % path)
    print("口径       = [2..9][12..15] 可复算；[1][10..11][16] 观测注入；[10..11] 语义 UNVERIFIED")
    print("H 构造     = 排序后 header 值直接拼接：User-Agent+aid+at+av+di+sdi（tk 空省略）")
    print("说明       = 4 条样本的 sb3 入参不可得，[12..15] 预期不吻合（6.44.0 残差）")

    hard_fail = 0
    residual_fail = 0
    for no, at, exp in rows:
        meta = META.get(at)
        if meta is None:
            print("样本 %s at=%s FAIL: 缺少该样本的 H 元信息（net/sb3 来源）" % (no, at))
            hard_fail += 1
            continue
        ts = int(at, 16) // 1000
        h = expected_h(at, meta["net"])
        got = cs_spec.gen_cs(ts, CANDIDATE_PATH, h, exp[1], exp[10:12], exp[16])
        api_bad = [i for i in PREDICTED_API if got[i] != exp[i]]
        res_bad = [i for i in RESIDUAL if got[i] != exp[i]]
        skel_bad = [i for i in (0, 1, 16, 17) if got[i] != exp[i]]
        if api_bad or skel_bad:
            hard_fail += 1
        if res_bad:
            residual_fail += 1
        status = "PASS" if not (api_bad or skel_bad or res_bad) else "FAIL"
        print("样本 %s at=%s ts=%d UA=%s  %s" % (no, at, ts, meta["net"], status))
        print("  H   = %r" % h)
        print("  计算 = %s" % got.hex())
        print("  实际 = %s" % exp.hex())
        for i in range(18):
            same = got[i] == exp[i]
            if i in (10, 11):
                text = "跳过（注入/未定，不计入失败）"
            elif i in RESIDUAL:
                text = "一致" if same else "不一致 -> 6.44.0 残差未闭合"
            else:
                text = "一致" if same else "不一致"
            print("    [%02d] 计算=%02x 实际=%02x  %-30s %s" % (i, got[i], exp[i], describe(i, got, exp), text))
        print("  结构字节: [0]/[2..9]/[17] %s；注入: [1]=0x%02x [10..11]=%s [16]=0x%02x"
              % ("PASS" if not (api_bad or skel_bad) else "FAIL",
                 exp[1], exp[10:12].hex(), exp[16]))
        print("  sb3 来源: %s" % meta["sb3_source"])

    total = len(rows)
    print("汇总: 结构断言 %d/%d PASS；[12..15] 残差 %d/%d 未闭合"
          % (total - hard_fail, total, residual_fail, total))
    if hard_fail:
        print("结论: 存在结构字节不一致，算法/注入口径需复核", file=sys.stderr)
        return 1
    if residual_fail:
        print("结论: 6.44.0 残差未闭合（[12..15]，sb3 入参不可得）；其余 12 个可预测字节 %d/%d 命中"
              % (total, total), file=sys.stderr)
        if args.allow_known_residual:
            print("模式: --allow-known-residual -> 按已知残差回归通过（不改变 UNVERIFIED 结论）")
            return 0
        print("提示: 默认模式 mismatch 必须非零退出；仅回归时可加 --allow-known-residual", file=sys.stderr)
        return 1
    print("结论: 4 条样本 18 字节全部一致（残差已闭合）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
