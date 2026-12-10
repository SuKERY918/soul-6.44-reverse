#!/usr/bin/env python3
"""校验报告中的 Java 锚点。

支持 5 种写法：`X.java:N[-M]`、`pkg.Cls.java:N`（点分包名）、`:N[-M]` 简写、`Xxx.method :N`、
`Cls.java:N → Cls.method(...)` 映射行；类引用（`pkg/Cls`、`pkg.Cls`、`Cls.java`、`Cls`）用作上下文。
同时校验 `NNN 行` 行数声明。

锚点解析依赖 6.44.5 的 jadx 树（未入库）。树不存在时按 SKIP 口径 exit 2。
文档首 6 行含 `check_anchors: skip` 时整篇跳过（用于 6.44.0 基线等非本树锚点）。

解析规则：
1. 显式路径（含 `/`，或 `_work/jadx/sources/...` 这类源根前缀）先剥前缀再按路径解析；点分包名转换成斜杠；
2. 只有文件名（`b.java:49`）时按后缀匹配全部同名文件，用"最近上下文目录 + 该行是否存在且非空"打分；
3. 裸简写 `:N` 按上下文栈（本文档最近出现过的类引用，新→旧）逐个取证，取第一个行号落在文件内且非空行的；
4. `Cls.method :N` 优先当"当前上下文里的调用点"校验（该行含 `Cls.method` 或 `.method(`），
   当前上下文里找不到才退化为 `Cls.java:N` 本体校验；
5. `锚点 → Cls.method(...)` 额外做语义校验：该行必须真的出现 `.method(`，否则报 SEMANTIC（行号漂移）。
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SRC = ("_work/jadx/sources", "jadx_src/sources")
SRC_ROOTS = (
    "_work/jadx/sources/",
    "_work/jadxni/sources/",
    "_work/jadx644/sources/",
    "jadx_src/sources/",
    "sources/",
)
TARGETS = ("README.md", "docs", "analysis")
CTX_STACK_MAX = 8

ANCHOR_RE = re.compile(r"(?<![\w$.])((?:[A-Za-z0-9_$]+/)*[A-Za-z0-9_$]+(?:\.[A-Za-z0-9_$]+)*\.java):(\d+)(?:-(\d+))?")
SHORT_RE = re.compile(r"`:(\d+)(?:-(\d+))?`")
SPAN_RE = re.compile(r"`([^`\n]+)`")
PACKAGE_REF_RE = re.compile(r"^(?:[A-Za-z0-9_$]+/)+[A-Za-z0-9_$]+$")
DOTTED_REF_RE = re.compile(r"^[A-Za-z0-9_$]+(?:\.[A-Za-z0-9_$]+)+$")
METHOD_RE = re.compile(r"^([A-Za-z_$][\w$]*)(?:\.([A-Za-z_$][\w$]*))?\s*:\s*(\d+)(?:-(\d+))?$")
CALL_RE = re.compile(r"^((?:[\w$]+/)*[\w$.]+)\.([A-Za-z_$][\w$]*)\([^)]*\)$")
MAP_RE = re.compile(
    r"(?<![\w$.])((?:[A-Za-z0-9_$]+/)*[A-Za-z0-9_$]+\.java|[A-Z][\w$]*):(\d+)\s*`?\s*(?:→|⇒|->)\s*`?\s*"
    r"([A-Za-z_$][\w$.]*)\.([A-Za-z_$][\w$]*)\s*\("
)
BARE_REF_RE = re.compile(r"^((?:[\w$]+/)+[\w$]+):(\d+)(?:-(\d+))?$")
LINES_RE = re.compile(r"(?<![\d.])(\d{2,6})\s*行(?!\s*号)")
SKIP_MARK = "check_anchors: skip"
HIST_BEFORE = ("原", "原为", "旧值", "旧锚", "旧版", "旧文档", "早期", "基线为", "基线", "6.44")
HIST_AFTER = ("→", "⇒", "->", "=>", "更正为", "改为", "更新为", "改成", "修正为")
PAIR_STOP = {"get", "put", "set", "add", "new", "run", "call", "if", "for", "while", "return",
             "equals", "toString", "hashCode", "arg", "ctx", "java", "android"}


class Source:
    def __init__(self, src):
        self.src = src
        self.by_base = {}
        self.total = 0
        self._lines = {}
        for dirpath, _dirnames, filenames in os.walk(src):
            for fn in filenames:
                if not fn.endswith(".java"):
                    continue
                rel = os.path.relpath(os.path.join(dirpath, fn), src).replace("\\", "/")
                self.by_base.setdefault(fn, []).append(rel)
                self.total += 1
        for pool in self.by_base.values():
            pool.sort()

    def has_class(self, simple):
        return (simple + ".java") in self.by_base

    def lines(self, rel):
        if rel not in self._lines:
            try:
                self._lines[rel] = (self.src / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                self._lines[rel] = []
        return self._lines[rel]

    def fits(self, rel, l1, l2):
        body = self.lines(rel)
        total = len(body)
        if total == 0 or not (1 <= l1 <= total and 1 <= l2 <= total):
            return False
        return bool(body[l1 - 1].strip()) and bool(body[l2 - 1].strip())

    @staticmethod
    def _norm(ref):
        r = ref.replace("\\", "/")
        changed = True
        while changed:
            changed = False
            for p in SRC_ROOTS:
                if r.startswith(p):
                    r = r[len(p):]
                    changed = True
        if r.endswith(".java"):
            if "/" not in r and r.count(".") > 1:
                parts = r[:-5].split(".")
                r = "/".join(parts[:-1]) + "/" + parts[-1] + ".java"
            return r
        if "/" in r:
            return r + ".java"
        return r.replace(".", "/") + ".java"

    def resolve(self, ref, ctx_dirs, l1=None, l2=None, hint=""):
        """返回 (rel, how, cands)；rel 为 None 时 how ∈ {ambiguous, missing}。"""
        rel = self._norm(ref)
        if (self.src / rel).is_file():
            return rel, "exact", []
        segs = rel.split("/")
        base = segs[-1]
        pool = self.by_base.get(base, [])
        if not pool:
            return None, "missing", []
        cands = [p for p in pool if p == rel or p.endswith("/" + rel)]
        if not cands and len(segs) >= 2:
            tail = "/".join(segs[-2:])
            cands = [p for p in pool if p == tail or p.endswith("/" + tail)]
        if not cands:
            cands = pool
        if len(cands) == 1:
            return cands[0], "suffix", []

        def score(p):
            named = 0 if (hint and (p in hint or p.replace("/", ".") in hint)) else 1
            d = os.path.dirname(p)
            ctx_idx = ctx_dirs.index(d) if d in ctx_dirs else 99
            fit = 0 if (l1 is not None and self.fits(p, l1, l2 if l2 is not None else l1)) else 1
            return (named, fit, ctx_idx, p)

        ranked = sorted(cands, key=score)
        if len(ranked) > 1 and score(ranked[0])[:3] == score(ranked[1])[:3]:
            return None, "ambiguous", ranked[:8]
        return ranked[0], "score", ranked[:8]


def iter_docs(include_analysis=True, only=None, docs_dirs=None):
    if docs_dirs:
        paths = []
        for sub in docs_dirs:
            d = (Path(sub) if Path(sub).is_absolute() else ROOT / sub)
            if d.is_file():
                paths.append(d)
            elif d.is_dir():
                paths.extend(sorted(d.glob("*.md")))
    else:
        paths = [ROOT / "README.md"]
        for sub in ("docs", "analysis"):
            if sub == "analysis" and not include_analysis:
                continue
            d = ROOT / sub
            if d.is_dir():
                paths.extend(sorted(d.glob("*.md")))
    only_name = Path(only).name if only else None
    seen = set()
    for p in paths:
        if not p.is_file() or p in seen:
            continue
        if only is not None and not (p.name == only_name or p.name.startswith(only_name)):
            continue
        seen.add(p)
        yield p


def is_historical(line, start, end):
    after = line[end:end + 14].lstrip("` \t")
    if any(after.startswith(mark) for mark in HIST_AFTER):
        return True
    before = line[max(0, start - 16):start].rstrip("` \t")
    return any(before.endswith(mark) for mark in HIST_BEFORE)


MAP_TAIL_RE = re.compile(
    r"((?:[\w$]+/)*[\w$]+(?:\.java)?):(\d+)(?:-(\d+))?\s*`?\s*(?:→|⇒|->)\s*`?$")


def map_source(line, pos):
    """简写 `:N` 若紧跟在「旧锚 →」之后，返回旧锚引用的类名，让简写落在同一类里。"""
    m = MAP_TAIL_RE.search(line[max(0, pos - 60):pos])
    if not m:
        return None
    return m.group(1)


class Ctx:
    def __init__(self):
        self.stack = []

    def push(self, rel):
        if not rel:
            return
        self.stack = [r for r in self.stack if r != rel]
        self.stack.append(rel)
        if len(self.stack) > CTX_STACK_MAX:
            self.stack = self.stack[-CTX_STACK_MAX:]

    def dirs(self):
        out = []
        for rel in reversed(self.stack):
            d = os.path.dirname(rel)
            if d not in out:
                out.append(d)
        return out

    def top(self):
        return self.stack[-1] if self.stack else None

    def pick_fit(self, src, l1, l2):
        for rel in reversed(self.stack):
            if src.fits(rel, l1, l2):
                return rel
        return None


def line_tokens(line, skip_span):
    """抽取同一行里可与源码对照的标识符/字符串字面量（排除锚点自身与类名）。"""
    toks = set()
    for m in SPAN_RE.finditer(line):
        if m.start() == skip_span or m.start() < skip_span < m.end():
            continue
        body = m.group(1).strip()
        cm = re.match(r"^([A-Za-z_$][\w$.]*)\(", body)
        if cm:
            toks.add(cm.group(1).rsplit(".", 1)[-1])
            continue
        if re.fullmatch(r"[A-Za-z_$][\w$]{3,}", body):
            toks.add(body)
    for m in re.finditer(r'"([^"\n]{2,40})"', line):
        toks.add(m.group(1))
    return {t for t in toks if not t.startswith("check_anchors")}


def check_semantic(line, span_start, rel, l1, l2, src, doc, no, anchor, text):
    toks = line_tokens(line, span_start)
    if not toks:
        return None
    body = src.lines(rel)
    lo = max(1, l1 - 1)
    hi = min(len(body), l2 + 1)
    window = "\n".join(body[lo - 1:hi])
    hits = [t for t in toks if t in window]
    if hits:
        return None
    return {"doc": doc, "line": no, "anchor": anchor, "kind": "SEMANTIC",
            "detail": f"{rel}:{l1}-{l2} 未出现同行标识符 {', '.join(sorted(toks)[:4])}",
            "candidates": [], "text": text}


def check_pair(line, span_end, rel, l1, l2, src, doc, no, anchor, text):
    """锚点紧跟 `Cls.method(` 时，要求该行确含 `method(`——比全行标识符启发式精确得多。"""
    tail = line[span_end:span_end + 28]
    if tail[:1] == "`":
        tail = tail[1:]
    m = SPAN_RE.search(tail)
    if not m:
        return None
    if not re.fullmatch(r"[\s的：:,，]*", tail[:m.start()]):
        return None
    body = m.group(1).strip()
    cm = re.match(r"^(?:[A-Za-z_$][\w$]*\.)*([A-Za-z_$][\w$]*)\s*\(", body)
    if not cm:
        return None
    method = cm.group(1)
    if len(method) < 2 or method in PAIR_STOP:
        return None
    lines = src.lines(rel)
    window = "\n".join(lines[max(0, l1 - 1):min(len(lines), l2)])
    if f"{method}(" in window:
        return None
    return {"doc": doc, "line": no, "anchor": anchor, "kind": "PAIR",
            "detail": f"{rel}:{l1} 未出现文档声明的调用 {method}(", "candidates": [], "text": text}


def ref_token(token, src):
    """把反引号里的一个 token 解析成 ('class', name, method, l1, l2) 或 ('path', ref)。"""
    t = token.strip()
    if not t or ANCHOR_RE.fullmatch(t) or t.startswith(":"):
        return None
    if t.startswith(("docs/", "analysis/", "README")):
        return None
    m = BARE_REF_RE.fullmatch(t)
    if m and ("/" in m.group(1) or src.has_class(m.group(1))):
        return ("class", m.group(1), None, int(m.group(2)), int(m.group(3) or m.group(2)))
    m = METHOD_RE.match(t)
    if m and (m.group(1)[0].isupper() or src.has_class(m.group(1))):
        name, method, l1, l2 = m.group(1), m.group(2), int(m.group(3)), int(m.group(4) or m.group(3))
        if method is None and not (src.has_class(name) or PACKAGE_REF_RE.match(name) or DOTTED_REF_RE.match(name)):
            return None
        return ("class", name, method, l1, l2)
    m = CALL_RE.match(t)
    if m:
        ref = m.group(1)
        while ref:
            if src.has_class(ref.rsplit("/", 1)[-1]):
                return ("path", ref)
            if "." not in ref:
                break
            ref = ref.rsplit(".", 1)[0]
        return None
    if t.endswith(".java") and "/" in t:
        return ("path", t)
    if PACKAGE_REF_RE.match(t) or DOTTED_REF_RE.match(t):
        return ("path", t)
    if re.fullmatch(r"[A-Z][\w$]*", t) and src.has_class(t):
        return ("path", t)
    return None


def check_line(doc, no, anchor, rel, l1, l2, src, checks, problems, stats, how="", text=""):
    total = len(src.lines(rel))
    stats["checked"] += 1
    if total == 0:
        problems.append({"doc": doc, "line": no, "anchor": anchor, "kind": "READ_FAILED",
                         "detail": rel, "candidates": [], "text": text})
        return False
    if not (1 <= l1 <= total and 1 <= l2 <= total):
        problems.append({"doc": doc, "line": no, "anchor": anchor, "kind": "OUT_OF_RANGE",
                         "detail": f"{rel} 共 {total} 行", "candidates": [], "text": text})
        return False
    body = src.lines(rel)
    blanks = [n for n in (l1, l2) if not body[n - 1].strip()]
    if blanks:
        problems.append({"doc": doc, "line": no, "anchor": anchor, "kind": "BLANK_LINE",
                         "detail": f"{rel} 第 {','.join(map(str, blanks))} 行为空行",
                         "candidates": [], "text": text})
        return False
    stats["by_" + (how or "exact")] = stats.get("by_" + (how or "exact"), 0) + 1
    checks.append({"doc": doc, "line": no, "anchor": anchor, "class": rel, "how": how,
                   "l1": l1, "l2": l2,
                   "text1": body[l1 - 1].strip()[:140], "text2": body[l2 - 1].strip()[:140]})
    return True


def scan_doc(path, src, checks, problems, claims, stats, id_warns=None, pair_warns=None):
    id_warns = id_warns if id_warns is not None else []
    pair_warns = pair_warns if pair_warns is not None else []
    text = path.read_text(encoding="utf-8", errors="replace").splitlines()
    doc = os.path.relpath(path, ROOT).replace("\\", "/")
    if any(SKIP_MARK in ln for ln in text[:6]):
        stats["skipped_docs"] += 1
        return
    ctx = Ctx()
    for no, line in enumerate(text, 1):
        stripped = line.strip()
        if not stripped:
            continue
        maps = [m for m in MAP_RE.finditer(line)]
        map_spans = [(m.start(), m.end()) for m in maps]
        events = [(m.start(), "map", m) for m in maps]
        for m in ANCHOR_RE.finditer(line):
            if not any(a <= m.start() < b for a, b in map_spans):
                events.append((m.start(), "anchor", m))
        for m in SHORT_RE.finditer(line):
            if not any(a <= m.start() < b for a, b in map_spans):
                events.append((m.start(), "short", m))
        for m in SPAN_RE.finditer(line):
            if any(a <= m.start() < b for a, b in map_spans):
                continue
            tok = ref_token(m.group(1), src)
            if tok:
                events.append((m.start(), "ref", (m, tok, m.group(1).strip())))
        events.sort(key=lambda e: e[0])

        resolved_here = []
        for pos, kind, payload in events:
            if kind == "map":
                m = payload
                stats["map_refs"] += 1
                ref, l1, cls, method = m.group(1), int(m.group(2)), m.group(3), m.group(4)
                rel, how, cands = src.resolve(ref, ctx.dirs(), l1, l1, stripped)
                if rel is None:
                    problems.append({"doc": doc, "line": no, "anchor": f"{ref}:{l1}",
                                     "kind": "RESOLVE_FAILED", "detail": how,
                                     "candidates": cands[:8], "text": stripped[:120]})
                    continue
                ctx.push(rel)
                resolved_here.append((m.end(), rel))
                if not check_line(doc, no, f"{ref}:{l1}", rel, l1, l1, src, checks, problems,
                                  stats, how, stripped[:120]):
                    continue
                body = src.lines(rel)
                if f".{method}(" in body[l1 - 1] or f"{method}(" in body[l1 - 1]:
                    continue
                stats["semantic_fail"] += 1
                problems.append({"doc": doc, "line": no, "anchor": f"{ref}:{l1}",
                                 "kind": "SEMANTIC",
                                 "detail": f"{rel}:{l1} 不含 {cls.split('.')[-1]}.{method}(",
                                 "candidates": [], "text": stripped[:120]})
            elif kind == "anchor":
                m = payload
                ref, l1 = m.group(1), int(m.group(2))
                l2 = int(m.group(3) or m.group(2))
                stats["anchors"] += 1
                if is_historical(line, m.start(), m.end()):
                    stats["historical"] += 1
                    continue
                rel, how, cands = src.resolve(ref, ctx.dirs(), l1, l2, stripped)
                if rel is None:
                    problems.append({"doc": doc, "line": no, "anchor": m.group(0),
                                     "kind": "RESOLVE_FAILED", "detail": how,
                                     "candidates": cands[:8], "text": stripped[:120]})
                    continue
                ctx.push(rel)
                resolved_here.append((m.end(), rel))
                if check_line(doc, no, m.group(0), rel, l1, l2, src, checks, problems, stats, how, stripped[:120]):
                    w = check_semantic(line, m.start(), rel, l1, l2, src, doc, no, m.group(0), stripped[:120])
                    if w:
                        id_warns.append(w)
                    w = check_pair(line, m.end(), rel, l1, l2, src, doc, no, m.group(0), stripped[:120])
                    if w:
                        pair_warns.append(w)
            elif kind == "short":
                m = payload
                stats["shorts"] += 1
                if is_historical(line, m.start(), m.end()):
                    stats["historical"] += 1
                    continue
                l1 = int(m.group(1))
                l2 = int(m.group(2) or m.group(1))
                rel, how = None, "ctx"
                src_ref = map_source(line, m.start())
                if src_ref:
                    rel, _h, _c = src.resolve(src_ref, ctx.dirs(), l1, l2, line)
                    how = "mapped"
                if rel is None:
                    how = "ctx"
                    rel = ctx.pick_fit(src, l1, l2)
                if rel is None:
                    rel = ctx.top()
                if rel is None:
                    problems.append({"doc": doc, "line": no, "anchor": m.group(0),
                                     "kind": "NO_CONTEXT", "detail": "简写前没有可解析的类锚点",
                                     "candidates": [], "text": stripped[:120]})
                    continue
                resolved_here.append((m.end(), rel))
                anchor = f"{rel}:{l1}" + (f"-{l2}" if m.group(2) else "")
                if check_line(doc, no, anchor, rel, l1, l2, src, checks, problems, stats, how, stripped[:120]):
                    w = check_semantic(line, m.start(), rel, l1, l2, src, doc, no, m.group(0), stripped[:120])
                    if w:
                        id_warns.append(w)
                    w = check_pair(line, m.end(), rel, l1, l2, src, doc, no, m.group(0), stripped[:120])
                    if w:
                        pair_warns.append(w)
            else:
                m, tok, raw = payload
                if tok[0] == "class":
                    _, name, method, l1, l2 = tok
                    stats["method_refs"] += 1
                    if is_historical(line, m.start(), m.end()):
                        stats["historical"] += 1
                        continue
                    if method:
                        site = None
                        top = ctx.top()
                        if top:
                            body = src.lines(top)
                            if 1 <= l1 <= len(body):
                                src_line = body[l1 - 1]
                                if (f"{name}.{method}(" in src_line or f".{method}(" in src_line
                                        or f"{name}.{method} (" in src_line):
                                    site = top
                        if site:
                            resolved_here.append((m.end(), site))
                            anchor = f"{site}:{l1}"
                            check_line(doc, no, m.group(0), site, l1, l2, src, checks, problems,
                                       stats, "callsite", stripped[:120])
                            continue
                    rel, how, cands = src.resolve(name, ctx.dirs(), l1, l2, stripped)
                    if rel is None:
                        problems.append({"doc": doc, "line": no, "anchor": m.group(0),
                                         "kind": "RESOLVE_FAILED", "detail": how,
                                         "candidates": cands[:8], "text": stripped[:120]})
                        continue
                    ctx.push(rel)
                    resolved_here.append((m.end(), rel))
                    if check_line(doc, no, m.group(0), rel, l1, l2, src, checks, problems, stats, how, stripped[:120]):
                        w = check_semantic(line, m.start(), rel, l1, l2, src, doc, no, m.group(0), stripped[:120])
                        if w:
                            id_warns.append(w)
                else:
                    rel, _how, _cands = src.resolve(tok[1], ctx.dirs())
                    if rel:
                        ctx.push(rel)
                        resolved_here.append((m.end(), rel))

        pending = list(LINES_RE.finditer(line))
        for m in pending:
            before = line[max(0, m.start() - 1):m.start()]
            if before == "第":
                continue
            prev = [(end, rel) for end, rel in resolved_here if end <= m.start()]
            if not prev:
                continue
            end, rel = prev[-1]
            if m.start() - end > 48:
                continue
            claim = int(m.group(1))
            pool = src.by_base.get(os.path.basename(rel), [rel])
            actual = len(src.lines(rel))
            if actual == 0:
                continue
            stats["line_claims"] += 1
            if claim == actual:
                continue
            alt = [p for p in pool if len(src.lines(p)) == claim]
            if alt:
                continue
            claims.append({
                "doc": doc, "line": no, "claim": claim, "actual": actual,
                "class": rel, "text": stripped[:120],
            })


def pick_src(arg):
    if arg:
        p = Path(arg)
        return p if p.is_absolute() else ROOT / p
    for cand in DEFAULT_SRC:
        if (ROOT / cand).is_dir():
            return ROOT / cand
    return None


def tree_args_warning(src_dir):
    mf = src_dir.parent / "build.json"
    if not mf.is_file():
        return ""
    try:
        info = json.loads(mf.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if "--no-imports" not in info.get("args", []):
        return (f"{mf.name} 的 args 缺 --no-imports，行号口径与 docs/ 不一致"
                "（用 tools/jadx_build.py 重建）")
    return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", help="jadx 树 sources 目录")
    ap.add_argument("--only", help="只扫描该文档（按文件名）")
    ap.add_argument("--docs-dir", action="append",
                    help="只扫描该目录下的 .md（可多次；默认仓库根 README + docs/ + analysis/）")
    ap.add_argument("--no-analysis", action="store_true")
    ap.add_argument("--no-lines", action="store_true", help="跳过 NNN 行 行数声明校验")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--dump", metavar="DOC", help="打印该文档全部锚点及对应源码行")
    ap.add_argument("--max-show", type=int, default=0, help="最多打印多少条异常（0=全部）")
    ap.add_argument("--show-text", action="store_true", help="异常行附文档原文片段")
    ap.add_argument("--no-semantic", action="store_true", help="SEMANTIC 仅告警，不影响退出码")
    ap.add_argument("--ids", action="store_true", help="额外用同行标识符核对锚点内容（告警）")
    ap.add_argument("--strict-pairs", action="store_true",
                    help="把「锚点紧跟 Cls.method( 但该行无此调用」的 PAIR 告警升级为失败")
    args = ap.parse_args()

    src_dir = pick_src(args.src)
    if src_dir is None or not src_dir.is_dir():
        print(f"[check_anchors] 未找到 jadx 树（候选：{', '.join(DEFAULT_SRC)}），跳过", file=sys.stderr)
        return 2
    src = Source(src_dir)
    if not src.total:
        print(f"[check_anchors] {src_dir} 下没有 .java 文件，跳过", file=sys.stderr)
        return 2
    warn = tree_args_warning(src_dir)
    if warn:
        print(f"[check_anchors] 警告: {warn}", file=sys.stderr)

    checks, problems, claims, id_warns, pair_warns = [], [], [], [], []
    stats = {"anchors": 0, "shorts": 0, "method_refs": 0, "map_refs": 0, "checked": 0,
             "line_claims": 0, "historical": 0, "skipped_docs": 0, "semantic_fail": 0}
    for path in iter_docs(include_analysis=not args.no_analysis, only=args.only,
                          docs_dirs=args.docs_dir):
        scan_doc(path, src, checks, problems, claims, stats, id_warns if args.ids else None, pair_warns)
    if args.no_lines:
        claims = []
    warns = []
    if args.no_semantic:
        warns = [p for p in problems if p["kind"] == "SEMANTIC"]
        problems = [p for p in problems if p["kind"] != "SEMANTIC"]
    if args.strict_pairs:
        problems.extend(pair_warns)
        pair_warns = []

    if args.dump:
        want = args.dump.replace("\\", "/")
        hits = [c for c in checks if want in c["doc"]]
        for c in hits:
            print(f"{c['doc']}:{c['line']}  {c['anchor']}  [{c['how']}]")
            print(f"    [{c['l1']}] {c['text1']}")
            if c["l2"] != c["l1"]:
                print(f"    [{c['l2']}] {c['text2']}")
        print(f"共 {len(hits)} 条")
        return 0

    rel_src = os.path.relpath(src_dir, ROOT).replace("\\", "/")
    if args.json:
        print(json.dumps({
            "src": rel_src, "java_files": src.total, "stats": stats,
            "anchors_ok": len(checks), "checks": checks, "problems": problems,
            "warnings": warns + pair_warns + id_warns, "pair_warnings": pair_warns,
            "lines_claims": claims,
        }, ensure_ascii=False, indent=2))
    else:
        print(f"[check_anchors] src = {rel_src}（{src.total} 个 .java）")
        print(f"锚点 {stats['anchors']} / 简写 {stats['shorts']} / 方法引用 {stats['method_refs']}"
              f" / 映射行 {stats['map_refs']}（历史值跳过 {stats['historical']}，"
              f"整篇跳过 {stats['skipped_docs']}）→ 实校验 {stats['checked']} 条；"
              f"行数声明 {stats['line_claims']} 条")
        show = problems if not args.max_show else problems[:args.max_show]
        for p in show:
            extra = f"（候选：{'; '.join(p['candidates'][:4])}）" if p.get("candidates") else ""
            line_text = f"  | {p['text']}" if args.show_text and p.get("text") else ""
            print(f"  FAIL {p['doc']}:{p['line']}  {p['anchor']}  [{p['kind']}] {p['detail']}{extra}{line_text}")
        if args.max_show and len(problems) > args.max_show:
            print(f"  ... 另有 {len(problems) - args.max_show} 条锚点异常未显示")
        for w in warns:
            print(f"  WARN {w['doc']}:{w['line']}  {w['anchor']}  [SEMANTIC] {w['detail']}")
        for w in pair_warns:
            print(f"  WARN {w['doc']}:{w['line']}  {w['anchor']}  [PAIR] {w['detail']}  | {w['text']}")
        for w in id_warns:
            print(f"  WARN {w['doc']}:{w['line']}  {w['anchor']}  [IDS] {w['detail']}  | {w['text']}")
        for c in claims:
            print(f"  FAIL {c['doc']}:{c['line']}  声明 {c['claim']} 行 ≠ {c['class']} 实际 {c['actual']} 行  | {c['text']}")
        if not problems and not claims:
            print("  OK 全部锚点与行数声明通过")
    return 1 if (problems or claims) else 0


if __name__ == "__main__":
    sys.exit(main())
