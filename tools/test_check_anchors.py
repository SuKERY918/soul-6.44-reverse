import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = "tests/anchors/sources"
FAILS = []


def run(docs_dir):
    cmd = [sys.executable, "-B", str(ROOT / "tools/check_anchors.py"),
           "--src", SRC, "--docs-dir", docs_dir, "--json", "--no-semantic"]
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    data = json.loads(p.stdout) if p.stdout.strip().startswith("{") else None
    return p.returncode, data, (p.stderr or "").strip()


def fail(msg):
    FAILS.append(msg)
    print(f"  FAIL {msg}")


def check(cond, msg):
    if not cond:
        fail(msg)


def kind_set(problems):
    return {p["kind"] for p in problems}


rc, good, err = run("tests/anchors/good/docs")
check(rc == 0, f"合法夹具应 exit 0，实际 {rc} {err}")
check(good is not None, "合法夹具未输出 JSON")
if good:
    check(good["problems"] == [], f"合法夹具不应有异常：{good['problems']}")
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
    kinds = kind_set(bad["problems"])
    check("OUT_OF_RANGE" in kinds, f"未报越界：{sorted(kinds)}")
    check("BLANK_LINE" in kinds, f"未报空行：{sorted(kinds)}")
    check(any(p["kind"] == "RESOLVE_FAILED" and p["detail"] == "ambiguous" for p in bad["problems"]),
          "未报同名类 ambiguous")
    check(len(bad["lines_claims"]) == 1, f"行数声明应报 1 条，实际 {len(bad['lines_claims'])}")
    check(all(p["doc"] != "docs/03-skip.md" for p in bad["problems"]), "skip 标记文档仍被扫描")

if FAILS:
    print(f"结果: FAIL（{len(FAILS)} 处）")
    sys.exit(1)
print("结果: PASS（夹具 2 组，断言 14 项）")
