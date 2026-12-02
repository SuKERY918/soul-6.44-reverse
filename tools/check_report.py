import pathlib
import re

ROOT = pathlib.Path(r"D:\workspace\Soul")
REPORT = ROOT / "report"


def strip_code(line: str) -> str:
    return re.sub(r"`[^`]*`", "X", line)


def check_tables():
    bad = []
    for f in sorted(REPORT.glob("*.md")):
        lines = f.read_text("utf-8").splitlines()
        block = []
        start = 0
        for i, line in enumerate(lines + [""]):
            if line.lstrip().startswith("|"):
                if not block:
                    start = i
                block.append(line)
                continue
            if len(block) >= 2:
                counts = set()
                for b in block:
                    core = b.strip().strip("|")
                    if set(core.replace("|", "").replace("-", "").replace(":", "").strip()) == set():
                        continue
                    counts.add(len(strip_code(b).split("|")))
                if len(counts) > 1:
                    bad.append((f.name, start + 1, sorted(counts)))
            block = []
    return bad


def check_refs():
    missing = []
    pat = re.compile(r"(?:report/|analysis/)?((?:\d\d-[\w\-\.\u4e00-\u9fa5]+|appendix-A-fields|README)\.md|evidence/[\w\-\.]+|tools/[\w\-\.]+)")
    for f in sorted(REPORT.glob("*.md")):
        text = f.read_text("utf-8")
        for m in pat.finditer(text):
            ref = m.group(1)
            if ref.startswith("evidence/"):
                candidates = [REPORT / ref]
            elif ref.startswith("tools/"):
                candidates = [ROOT / ref, ROOT / "analysis" / ref]
            elif ref == "README.md":
                candidates = [REPORT / "README.md"]
            else:
                candidates = [REPORT / ref]
            if not any(c.exists() for c in candidates):
                missing.append((f.name, ref))
    return missing


if __name__ == "__main__":
    bad = check_tables()
    print("bad tables:", len(bad))
    for item in bad[:10]:
        print("  ", item)
    missing = check_refs()
    print("missing refs:", len(missing))
    for item in missing[:10]:
        print("  ", item)

