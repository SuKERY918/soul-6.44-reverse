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
DEFAULT_DIR = ROOT.parent / "dyn"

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
    missing = [str(x) for x in (ct_path, body_path) if not x.is_file()]
    if missing:
        print("错误: 缺少输入 %s" % ", ".join(missing), file=sys.stderr)
        print("提示: 采集报文来自真机抓包（未入库），用 --dir 指定目录", file=sys.stderr)
        return 2
    try:
        ct = ct_path.read_bytes()
        body = body_path.read_bytes()
    except OSError as exc:
        print("错误: 读取输入失败: %s" % exc, file=sys.stderr)
        return 2

    ok = True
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
            if decoded == ct:
                print("PASS body_inner_equals_ct")
            else:
                ok = fail("body 内层解码结果与 collect_ct.bin 不一致")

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

    print("结果: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
