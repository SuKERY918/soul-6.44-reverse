#!/usr/bin/env python3
"""把样本 APK 反编译成 jadx 树，并记录可复核的构建清单。

行号口径与 docs/ 保持一致：`--no-res --no-imports --show-bad-code`。
没有 `_work/jadx/sources` 时，仓库里的 `keys.py`/`extract_puts.py`/`gen_fields.py`、
`check_anchors.py` 都会跳过；本脚本负责把这条前置补齐。
"""
import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_APK = ROOT / "samples" / "Soul_6.44.5.apk"
DEFAULT_OUT = ROOT / "_work" / "jadx"
MANIFEST = "build.json"
CANONICAL_ARGS = ["--no-res", "--no-imports", "--show-bad-code"]


def parse_sample_readme(path):
    if not path.is_file():
        return {}
    text = path.read_text(encoding="utf-8", errors="replace")
    out = {}
    m = re.search(r"\|\s*SHA-256\s*\|\s*`?([0-9a-fA-F]{64})`?\s*\|", text)
    if m:
        out["sha256"] = m.group(1).upper()
    m = re.search(r"\|\s*大小\s*\|\s*([\d,]+)\s*字节\s*\|", text)
    if m:
        out["size"] = int(m.group(1).replace(",", ""))
    return out


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest().upper()


def find_jadx(arg):
    cands = []
    if arg:
        cands.append(Path(arg))
    env = os.environ.get("JADX_HOME")
    if env:
        cands.extend([Path(env) / "bin" / "jadx.bat", Path(env) / "lib"])
    for pat in ("D:/reverse-tools/jadx-*/lib/jadx-*-all.jar", "C:/reverse-tools/jadx-*/lib/jadx-*-all.jar",
                str(ROOT / "tools" / "jadx-*" / "lib" / "jadx-*-all.jar")):
        for hit in sorted(glob.glob(pat), reverse=True):
            cands.append(Path(hit))
    for name in ("jadx.bat", "jadx"):
        w = shutil.which(name)
        if w:
            cands.append(Path(w))
    for c in cands:
        if c.is_file() and c.suffix == ".jar":
            return "jar", c
        if c.is_dir() and (c / "jadx-*-all.jar").parent.is_dir():
            jars = sorted(glob.glob(str(c / "jadx-*-all.jar")))
            if jars:
                return "jar", Path(jars[-1])
        if c.is_file() and c.suffix in (".bat", ".cmd", ".exe") or (c.is_file() and c.name == "jadx"):
            return "bin", c
    return None, None


def java_cmd(kind, path, args):
    if kind == "jar":
        java = shutil.which("java") or "java"
        xmx = os.environ.get("JADX_XMX", "16g")
        return [java, f"-Xmx{xmx}", "-cp", str(path), "jadx.cli.JadxCLI"] + args
    return [str(path)] + args


def count_java(src):
    return sum(1 for _ in src.rglob("*.java"))


def check_tree(out):
    src = out / "sources"
    manifest_path = out / MANIFEST
    if not manifest_path.is_file():
        print(f"[jadx_build] {manifest_path} 不存在", file=sys.stderr)
        return 2
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not src.is_dir():
        print(f"[jadx_build] {src} 不存在", file=sys.stderr)
        return 2
    n = count_java(src)
    print(f"[jadx_build] 树 {src}：{n} 个 .java（清单 {manifest.get('java_files')}）")
    print(f"[jadx_build] APK {manifest.get('apk')} sha256={manifest.get('apk_sha256')}")
    if "error_count" in manifest:
        print(f"[jadx_build] 清单记录反编译失败类 {manifest['error_count']} 个（exit {manifest.get('exit_code')}）")
    ok = n == manifest.get("java_files") and manifest.get("apk_sha256")
    return 0 if ok else 1


def run_build(apk, out, jadx_arg, threads, force, expect):
    if out.exists() and any(out.iterdir()) and not force:
        print(f"[jadx_build] {out} 已存在（--force 覆盖）；先跑 --check", file=sys.stderr)
        return 1
    kind, path = find_jadx(jadx_arg)
    if path is None:
        print("[jadx_build] 找不到 jadx（--jadx / JADX_HOME / D:/reverse-tools/jadx-*）", file=sys.stderr)
        return 2
    size = apk.stat().st_size
    print(f"[jadx_build] apk = {apk}（{size:,} 字节）")
    t0 = time.time()
    digest = sha256_file(apk)
    print(f"[jadx_build] sha256 = {digest}（{time.time() - t0:.1f}s）")
    if expect.get("size") and size != expect["size"]:
        print(f"[jadx_build] 大小与 samples/README.md 不符：{size} != {expect['size']}", file=sys.stderr)
        return 1
    if expect.get("sha256") and digest != expect["sha256"]:
        print(f"[jadx_build] SHA-256 与 samples/README.md 不符：{digest} != {expect['sha256']}", file=sys.stderr)
        return 1

    out.mkdir(parents=True, exist_ok=True)
    args = ["-d", str(out)] + CANONICAL_ARGS + ["-j", str(threads), str(apk)]
    cmd = java_cmd(kind, path, args)
    print(f"[jadx_build] {' '.join(cmd[:3])} … -d {out} {' '.join(CANONICAL_ARGS)} -j {threads}")
    log_path = out.parent / "jadx.log"
    t1 = time.time()
    last = 0
    with open(log_path, "w", encoding="utf-8", errors="replace") as log:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                encoding="utf-8", errors="replace", bufsize=1)
        for line in proc.stdout:
            log.write(line)
            log.flush()
            m = re.search(r"progress: (\d+) of (\d+)", line)
            if m:
                pct = int(m.group(1)) * 100 // max(1, int(m.group(2)))
                if pct >= last + 5:
                    last = pct
                    print(f"[jadx_build] {pct}%（{int(m.group(1))}/{m.group(2)}）{time.time() - t1:.0f}s")
        code = proc.wait()
    elapsed = time.time() - t1
    src = out / "sources"
    n = count_java(src) if src.is_dir() else 0
    bad = 0
    if log_path.is_file():
        log_text = log_path.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"finished with errors, count: (\d+)", log_text)
        bad = int(m.group(1)) if m else 0
    manifest = {
        "apk": str(apk.relative_to(ROOT)) if apk.is_relative_to(ROOT) else str(apk),
        "apk_size": size,
        "apk_sha256": digest,
        "jadx": str(path),
        "jadx_kind": kind,
        "args": CANONICAL_ARGS + ["-j", str(threads)],
        "sources": str(src.relative_to(ROOT)) if src.is_dir() else "",
        "java_files": n,
        "error_count": bad,
        "elapsed_sec": round(elapsed),
        "exit_code": code,
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "note": "--no-imports 与 docs/ 行号口径一致；改这个参数会让全仓锚点失效",
    }
    (out / MANIFEST).write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[jadx_build] exit={code}，{n} 个 .java，失败类 {bad}，用时 {elapsed:.0f}s，清单写入 {out / MANIFEST}")
    if code not in (0, 3):
        return 1
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apk", default=str(DEFAULT_APK))
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--jadx", help="jadx 的 all.jar 或 bin/jadx.bat")
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--check", action="store_true", help="只校验已有树与清单")
    ap.add_argument("--no-verify-apk", action="store_true", help="跳过 SHA-256 与 samples/README.md 比对")
    args = ap.parse_args()

    apk = Path(args.apk)
    out = Path(args.out)
    if args.check:
        return check_tree(out)
    if not apk.is_file():
        print(f"[jadx_build] APK 不存在：{apk}（git lfs pull）", file=sys.stderr)
        return 2
    expect = {} if args.no_verify_apk else parse_sample_readme(ROOT / "samples" / "README.md")
    return run_build(apk, out, args.jadx, args.threads, args.force, expect)


if __name__ == "__main__":
    sys.exit(main())
