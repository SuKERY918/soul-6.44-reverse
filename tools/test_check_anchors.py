import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = "tests/anchors/sources"
FAILS = []
ASSERTS = 0


def run(docs_dir, *extra):
    cmd = [sys.executable, "-B", str(ROOT / "tools/check_anchors.py"),
           "--src", SRC, "--docs-dir", docs_dir, "--json", "--no-semantic", *extra]
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    data = json.loads(p.stdout) if p.stdout.strip().startswith("{") else None
    return p.returncode, data, (p.stderr or "").strip()


def check(cond, msg):
    global ASSERTS
    ASSERTS += 1
    if not cond:
        FAILS.append(msg)
        print(f"  FAIL {msg}")


rc, good, err = run("tests/anchors/good/docs")
check(rc == 0, f"合法夹具应 exit 0，实际 {rc} {err}")
check(good is not None, "合法夹具未输出 JSON")
if good:
    check(good["problems"] == [], f"合法夹具不应有异常：{good['problems']}")
    check(good["pair_warnings"] == [], f"合法夹具不应有 PAIR 告警：{good['pair_warnings']}")
    check(len(good["checks"]) == 5, f"合法夹具应校验 5 条锚点，实际 {len(good['checks'])}")
    check(good["stats"]["historical"] >= 1, "旧值未被识别为历史值")
    check(good["stats"]["map_refs"] == 1, "映射行未解析")
    check(good["stats"]["line_claims"] == 1 and good["lines_claims"] == [], "合法行数声明被误报")
    hows = {c["how"] for c in good["checks"]}
    check({"exact", "suffix", "ctx"} <= hows, f"解析方式不全：{sorted(hows)}")

rc, bad, err = run("tests/anchors/bad/docs")
check(rc == 1, f"坏夹具应 exit 1，实际 {rc} {err}")
check(bad is not None, "坏夹具未输出 JSON")
if bad:
    kinds = {p["kind"] for p in bad["problems"]}
    check("OUT_OF_RANGE" in kinds, f"未报越界：{sorted(kinds)}")
    check("BLANK_LINE" in kinds, f"未报空行：{sorted(kinds)}")
    check(any(p["kind"] == "RESOLVE_FAILED" and p["detail"] == "ambiguous" for p in bad["problems"]),
          "未报同名类 ambiguous")
    check(len(bad["lines_claims"]) == 1, f"行数声明应报 1 条，实际 {len(bad['lines_claims'])}")
    check(all(p["doc"] != "docs/03-skip.md" for p in bad["problems"]), "skip 标记文档仍被扫描")
    pairs = bad["pair_warnings"]
    check(len(pairs) == 1, f"PAIR 应只报第 4 行那条，实际 {len(pairs)}")
    if pairs:
        check(pairs[0]["line"] == 3, f"PAIR 行号应为 3，实际 {pairs[0]['line']}")

rc, strict, _ = run("tests/anchors/bad/docs", "--strict-pairs")
check(rc == 1, f"--strict-pairs 应 exit 1，实际 {rc}")
if strict:
    check(any(p["kind"] == "PAIR" for p in strict["problems"]), "strict 模式未把 PAIR 升级为失败")

if FAILS:
    print(f"结果: FAIL（{len(FAILS)} 处）")
    sys.exit(1)
print(f"结果: PASS（夹具 2 组，断言 {ASSERTS} 项）")
