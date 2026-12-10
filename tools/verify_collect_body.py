"""校验采集上报体：AES-CBC 往返、gzip+base64 内层与明文一致性、JSON 结构。

输入（未入库，需真机抓包落盘）：
  <dir>/collect_ct.bin   抓包里的 AES 密文
  <dir>/collect_body.bin 上报 body（gzip 后 base64 文本）
默认目录 <workspace>/dyn（workspace=仓库根的上一级），可用 --dir 覆盖。
缺失输入时打印明确错误并以非零码退出；任一断言失败 exit 1。
"""

import argparse
import base64
import gzip
import json
import sys
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]


def _default_dir():
    for cand in (ROOT / "_work" / "dyn", ROOT / "dyn", ROOT.parent / "dyn"):
        if (cand / "collect_ct.bin").is_file() or (cand / "collect_body.bin").is_file():
            return cand
    return ROOT.parent / "dyn"


DEFAULT_DIR = _default_dir()

KEY = b"L8rFMb79q.-mCZsi"
IV = b"aTACefKpu2Z-im-i"


def fail(msg):
    print("FAIL " + msg)
    return False


def main(argv=None):
    p = argparse.ArgumentParser(description="采集上报体结构与加解密断言")
    p.add_argument("--dir", default=str(DEFAULT_DIR), help="包含 collect_ct.bin/collect_body.bin 的目录")
    args = p.parse_args(argv)

    dyn = Path(args.dir)
    ct_path = dyn / "collect_ct.bin"
    body_path = dyn / "collect_body.bin"
    has_ct = ct_path.is_file()
    has_body = body_path.is_file()
    if not has_ct and not has_body:
        print("错误: 缺少输入 %s, %s" % (ct_path, body_path), file=sys.stderr)
        print("提示: 采集报文来自真机抓包（未入库），用 --dir 指定目录", file=sys.stderr)
        return 2
    ct = body = None
    try:
        if has_ct:
            ct = ct_path.read_bytes()
        if has_body:
            body = body_path.read_bytes()
    except OSError as exc:
        print("错误: 读取输入失败: %s" % exc, file=sys.stderr)
        return 2

    ok = True
    plain = None
    if has_ct:
        try:
            plain = unpad(AES.new(KEY, AES.MODE_CBC, IV).decrypt(ct), 16)
        except ValueError as exc:
            print("错误: 密文无法按 AES-CBC/PKCS7 解密: %s" % exc, file=sys.stderr)
            return 2
        rerun = AES.new(KEY, AES.MODE_CBC, IV).encrypt(pad(plain, 16))
        print("plain_len=%d ct_len=%d" % (len(plain), len(ct)))
        if rerun == ct:
            print("PASS aes_cbc_reencrypt")
        else:
            ok = fail("aes_cbc_reencrypt 重加密结果与 collect_ct.bin 不一致")
    else:
        print("SKIP aes_cbc_reencrypt（缺 collect_ct.bin）")

    if has_body:
        try:
            inner = gzip.decompress(body)
        except OSError as exc:
            ok = fail("body gunzip 失败: %s" % exc)
            inner = b""
        if inner:
            print("body_gunzip_len=%d head=%r" % (len(inner), inner[:12]))
            b64 = b"".join(inner.split())
            try:
                decoded = base64.b64decode(b64, validate=True)
            except ValueError as exc:
                decoded = b""
                ok = fail("body 内层不是合法 base64: %s" % exc)
            if decoded:
                print("decoded_len=%d" % len(decoded))
                if ct is not None:
                    if decoded == ct:
                        print("PASS body_inner_equals_ct")
                    else:
                        ok = fail("body 内层解码结果与 collect_ct.bin 不一致")
                else:
                    print("SKIP body_inner_equals_ct（缺 collect_ct.bin）")
    else:
        print("SKIP body gunzip（缺 collect_body.bin）")

    if plain is not None:
        try:
            obj = json.loads(plain.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            ok = fail("明文不是合法 UTF-8 JSON: %s" % exc)
            obj = None
        if isinstance(obj, dict):
            extra = obj.get("extra_data")
            print("json_type=%r extra_keys=%s root_keys=%d"
                  % (obj.get("type"), len(extra) if isinstance(extra, (dict, list)) else "N/A", len(obj)))
            if "extra_data" in obj and "type" in obj:
                print("PASS json_structure")
            else:
                ok = fail("JSON 缺少 type/extra_data 字段")
        elif obj is not None:
            ok = fail("JSON 根不是对象")
    else:
        print("SKIP json_structure（缺 collect_ct.bin）")

    print("结果: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
