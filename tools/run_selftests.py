"""离线自检统一入口：一次跑完全部可离线复算的断言脚本。

用法：
  python tools/run_selftests.py            # 跑全部用例
  python tools/run_selftests.py --list     # 只列用例
  python tools/run_selftests.py --only cs  # 按名称子串筛选

状态口径：PASS=exit 0；SKIP=exit 2（缺未入库输入/参数不满足，脚本自身已给出原因）；
FAIL=其他非零退出（真实断言失败）。退出码：0=无 FAIL；1=有 FAIL；2=入口自身错误。
"""

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable
TIMEOUT = 600

CASES = [
    {
        "name": "cs_spec",
        "desc": "6.44.5 harness 三向量硬断言",
        "args": ["tools/cs_spec.py", "selftest"],
        "stat": re.compile(r"selftest (\d+)/(\d+) PASS"),
        "label": "cs_spec 三向量",
    },
    {
        "name": "cs_oracle",
        "desc": "22 组 oracle × 12 个可预测字节（[2..9][12..15]）",
        "args": ["tools/verify_cs_oracle.py"],
        "stat": re.compile(r"结果: (\d+)/(\d+) PASS"),
        "label": "cs oracle 12 字节回归",
    },
    {
        "name": "cs_device",
        "desc": "6.44.0 4 样本结构回归（[12..15] 残差已知、不计失败）",
        "args": ["tools/verify_cs_device.py", "--allow-known-residual"],
        "stat": re.compile(r"结构断言 (\d+)/(\d+) PASS"),
        "label": "cs device 结构断言",
    },
    {
        "name": "cs_native_6445",
        "desc": "6.44.5 真机 4 样本逐字节 + §10.2 三条 [2..9] 断言",
        "args": ["tools/verify_cs_native_6445.py"],
        "stat": re.compile(r"verify_cs_native_6445: (\d+)/(\d+) PASS"),
        "label": "cs 6.44.5 真机样本",
    },
    {
        "name": "hi_fp",
        "desc": "Hi.btk/bth（含 19 品牌厂商码）与指纹 key（hex^0x34、DES/ECB/PKCS5 签名）",
        "args": ["tools/hi_calc.py", "selftest"],
        "stat": re.compile(r"selftest (\d+)/(\d+) PASS"),
        "label": "hi_calc",
    },
    {
        "name": "soulcrypt_fp",
        "desc": "7 字段指纹 AES 向量 4/4",
        "args": ["tools/soulcrypt_fp.py", "selftest"],
        "stat": re.compile(r"selftest (\d+)/(\d+)"),
        "label": "soulcrypt_fp",
    },
    {
        "name": "collect_crypto",
        "desc": "采集体 sign/enc/dec 向量对拍",
        "args": ["tools/collect_crypto.py", "verify"],
        "stat": re.compile(r"\[verify\] (pass|fail)"),
        "label": "collect_crypto",
    },
    {
        "name": "known_keys",
        "desc": "4 组 DES 密钥往返与签名确定性断言",
        "args": ["tools/known_keys.py"],
        "stat": re.compile(r"结果: (\d+)/(\d+) PASS"),
        "label": "known_keys",
    },
    {
        "name": "gen_evidence_login",
        "desc": "4 份 6.44.0 证据文件与内置内容逐字节一致",
        "args": ["tools/gen_evidence_login.py", "--check"],
        "stat": re.compile(r"结果: (PASS|FAIL)"),
        "label": "evidence 证据文件",
    },
    {
        "name": "collect_body",
        "desc": "采集上报体 AES/gzip/base64/JSON 断言（需未入库抓包）",
        "args": ["tools/verify_collect_body.py"],
        "stat": None,
        "label": "collect_body",
        "skip_if_missing": True,
    },
    {
        "name": "check_report",
        "desc": "README/docs 表格列数、相对链接、路径引用",
        "args": ["tools/check_report.py"],
        "stat": None,
        "label": "check_report",
    },
    {
        "name": "check_anchors",
        "desc": "docs 源码锚点 file:line 与 jadx 树对账（需 _work/jadx/sources）",
        "args": ["tools/check_anchors.py"],
        "stat": re.compile(r"实校验 (\d+) 条"),
        "label": "check_anchors 锚点",
    },
    {
        "name": "check_anchors_fixture",
        "desc": "check_anchors 解析规则夹具自测（纯离线，不依赖 jadx 树）",
        "args": ["tools/test_check_anchors.py"],
        "stat": re.compile(r"断言 (\d+) 项"),
        "label": "check_anchors 夹具",
    },
    {
        "name": "apk_manifest",
        "desc": "APK 内二进制 AndroidManifest 解析与 docs/15 §15.3.3 断言（需 samples/Soul_6.44.5.apk）",
        "args": ["tools/apk_manifest.py", "--selftest"],
        "stat": re.compile(r"清单断言 (\d+)/(\d+) PASS"),
        "label": "apk_manifest",
    },
]


def run_case(case):
    cmd = [PY, "-B", str(ROOT / case["args"][0])] + list(case["args"][1:])
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    try:
        proc = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=TIMEOUT)
    except OSError as exc:
        return "FAIL", "", "无法启动: %s" % exc
    out = proc.stdout or ""
    err = proc.stderr or ""
    if proc.returncode == 0:
        return "PASS", out, err
    if proc.returncode == 2:
        return "SKIP", out, err
    return "FAIL", out, err


def first_reason(err, out):
    for line in (err.splitlines() + out.splitlines()):
        s = line.strip()
        if s.startswith("错误") or s.startswith("提示") or "缺少输入" in s:
            return s
    for line in reversed([x for x in (err + out).splitlines() if x.strip()]):
        return line.strip()
    return "（无输出）"


def main(argv=None):
    p = argparse.ArgumentParser(description="离线自检统一入口")
    p.add_argument("--list", action="store_true", help="只列出用例")
    p.add_argument("--only", help="只跑名称/描述含该子串的用例")
    p.add_argument("--quiet", action="store_true", help="不打印每个用例的原始输出尾部")
    args = p.parse_args(argv)

    cases = CASES
    if args.only:
        needle = args.only.lower()
        cases = [c for c in cases if needle in c["name"].lower() or needle in c["desc"].lower()]
        if not cases:
            print("错误: --only %r 未匹配任何用例" % args.only, file=sys.stderr)
            return 2
    if args.list:
        for c in cases:
            print("%-18s %s" % (c["name"], c["desc"]))
        return 0
    if not (ROOT / "tools" / "cs_spec.py").is_file():
        print("错误: 仓库结构异常，找不到 tools/cs_spec.py（ROOT=%s）" % ROOT, file=sys.stderr)
        return 2

    print("离线自检（ROOT=%s，python=%s）" % (ROOT, PY))
    print("=" * 78)
    results = []
    for c in cases:
        status, out, err = run_case(c)
        stat = ""
        if c.get("stat") and status == "PASS":
            m = c["stat"].search(out)
            if m:
                groups = [g for g in m.groups() if g is not None]
                if len(groups) == 2 and all(g.isdigit() for g in groups):
                    stat = "%s/%s" % (groups[0], groups[1])
                else:
                    stat = " ".join(groups)
        detail = ""
        if status == "SKIP":
            detail = first_reason(err, out)
        results.append((c, status, stat, detail, out, err))
        line = "[%s] %-18s %s" % (status, c["name"], c["desc"])
        if stat:
            line += "  → " + stat
        print(line)
        if status == "SKIP":
            print("        原因: " + detail)
        if status == "FAIL":
            if detail:
                print("        原因: " + detail)
            if not args.quiet:
                tail = [x for x in (out + err).splitlines() if x.strip()][-15:]
                for t in tail:
                    print("        | " + t)

    npass = sum(1 for r in results if r[1] == "PASS")
    nskip = sum(1 for r in results if r[1] == "SKIP")
    nfail = sum(1 for r in results if r[1] == "FAIL")
    print("=" * 78)
    print("汇总: PASS %d / SKIP %d / FAIL %d（共 %d）" % (npass, nskip, nfail, len(results)))

    print("关键断言:")
    for c, status, stat, detail, out, err in results:
        if c["name"] in ("cs_oracle", "soulcrypt_fp", "known_keys", "cs_spec", "cs_device",
                         "collect_crypto", "gen_evidence_login"):
            if status == "PASS":
                print("  %-22s PASS %s" % (c["label"], ("（%s）" % stat) if stat else ""))
            else:
                print("  %-22s %s %s" % (c["label"], status, ("（%s）" % detail) if detail else ""))

    if nskip:
        print("SKIP 说明: 缺未入库输入（dump/抓包/设备）时按 SKIP 计入，不视为失败。")
    if nfail:
        print("结果: FAIL（%d 项），详见上方 [FAIL] 用例输出" % nfail)
        return 1
    print("结果: PASS（未发现失败断言）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
