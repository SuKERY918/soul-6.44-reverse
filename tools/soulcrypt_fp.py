"""SoulCrypt.h / g(String) 指纹体算法：构造、加密、解密、校验。

结论（见 docs/13-指纹体加密.md）：h 不是恒等变换。

    body = Base64( AES-128-CBC/PKCS7( key, iv, json[:-1] + tail + "}" ) )
    tail = ,"btid":"<boot_id>","drmid":"<widevine base64>","smb":"<mac 派生>","smn":"<socid/serial 派生>"

用法：
    python tools/soulcrypt_fp.py selftest
    python tools/soulcrypt_fp.py decrypt <body-file>          # 解开指纹体
    python tools/soulcrypt_fp.py build <json-file> --btid ... # 生成 body
"""

import argparse
import base64
import json
import os
import sys

KEY = b"!n.2q6q6krWF7_WE"
IV = b"6a54475536776e79"
FIELDS = ("btid", "drmid", "smb", "smn")


def build_plaintext(json_text, btid="", drmid="", smb="", smn=""):
    """复刻 g(String)：去掉一个尾部 '}'，追加 ",field":"value" 四段后补回 '}'。"""
    s = json_text
    if isinstance(s, bytes):
        s = s.decode("utf-8")
    idx = s.rfind("}")
    if idx != -1:
        s = s[:idx] + s[idx + 1:]
    out = [s]
    for name, value in (("btid", btid), ("drmid", drmid), ("smb", smb), ("smn", smn)):
        out.append(',"%s":"%s"' % (name, value))
    out.append("}")
    return "".join(out).encode("utf-8")


def _aes():
    try:
        from Crypto.Cipher import AES
    except ImportError:  # pragma: no cover
        return None
    return AES


def encrypt(json_text, btid="", drmid="", smb="", smn=""):
    """返回 AES-128-CBC/PKCS7 密文（即 SoulCrypt.h 的返回值）。"""
    pt = build_plaintext(json_text, btid, drmid, smb, smn)
    AES = _aes()
    if AES is None:
        raise RuntimeError("需要 pycryptodome")
    pad = 16 - len(pt) % 16
    return AES.new(KEY, AES.MODE_CBC, IV).encrypt(pt + bytes([pad]) * pad)


def body(json_text, btid="", drmid="", smb="", smn=""):
    """返回 Java 层 Base64.encodeToString(..., 0) 的结果。"""
    return base64.b64encode(encrypt(json_text, btid, drmid, smb, smn)).decode("ascii")


def decrypt_body(body_b64):
    """body -> 明文 JSON（含 btid/drmid/smb/smn 四段）。"""
    AES = _aes()
    if AES is None:
        raise RuntimeError("需要 pycryptodome")
    raw = base64.b64decode(body_b64.strip())
    if len(raw) % 16:
        raise ValueError("body 不是 16 的整数倍：%d" % len(raw))
    pt = AES.new(KEY, AES.MODE_CBC, IV).decrypt(raw)
    pad = pt[-1]
    if not 1 <= pad <= 16 or pt[-pad:] != bytes([pad]) * pad:
        raise ValueError("PKCS7 填充非法")
    return pt[:-pad]


def split_tail(pt):
    """拆出尾部四个字段，返回 (head_json_text, {field: value})。"""
    text = pt.decode("utf-8")
    for name in reversed(FIELDS):
        key = ',"%s":"' % name
        i = text.rfind(key)
        if i < 0:
            raise ValueError("缺少字段 %s" % name)
        j = text.find('"', i + len(key))
        if j < 0:
            raise ValueError("字段 %s 未闭合" % name)
        value = text[i + len(key):j]
        if name == "btid":
            text = text[:i] + "}"
            return text, {"btid": value}
        tail_text = text[i:j + 1]
        text = text[:i]
        del tail_text
    raise ValueError("unreachable")


def parse_body(body_b64):
    """把 body 拆成 head JSON 与四个 native 字段。"""
    pt = decrypt_body(body_b64)
    text = pt.decode("utf-8")
    fields = {}
    for name in reversed(FIELDS):
        key = ',"%s":"' % name
        i = text.rfind(key)
        if i < 0:
            raise ValueError("缺少字段 %s" % name)
        j = text.find('"', i + len(key))
        fields[name] = text[i + len(key):j]
        text = text[:i]
    head = text + "}"
    return head, fields


VECTORS = [
    # (说明, 输入 JSON, 四字段, 明文, 密文 hex)
    (
        "gds: drmid/smb 置空",
        '{"a":1,"b":"x"}',
        dict(btid="38360d2d-58d6-43f7-8aa3-deccb8651bb0", drmid="", smb="",
             smn="aa83937f9289be9413ef79faf9d565c521810c0d2"),
        '{"a":1,"b":"x","btid":"38360d2d-58d6-43f7-8aa3-deccb8651bb0","drmid":"","smb":"","smn":"aa83937f9289be9413ef79faf9d565c521810c0d2"}',
        "e40399e629c3c25c9d84b358c8d3cccd33fa49cfce5635f8a370a63f992379a629f84b6cf301b8505d3bcb8ac13c28ca21078f41df9d51bdebceea39cdee7305e5fe8b99e13ea6d4f792ba7c97d4f733876dc9664059fd57f11005e81786328575bc51a3c239521b71631926768fd97fa67244104d0b520483709920104f79385477480f73e86e7bd96b15812bbfa3e9",
    ),
    (
        "gd: 只置空 drmid",
        '{"a":1,"b":"x"}',
        dict(btid="38360d2d-58d6-43f7-8aa3-deccb8651bb0", drmid="",
             smb="4f516d68d85af152c80447985d2aa8121cbf3b7cb0b4",
             smn="aa83937f9289be9413ef79faf9d565c521810c0d2"),
        '{"a":1,"b":"x","btid":"38360d2d-58d6-43f7-8aa3-deccb8651bb0","drmid":"","smb":"4f516d68d85af152c80447985d2aa8121cbf3b7cb0b4","smn":"aa83937f9289be9413ef79faf9d565c521810c0d2"}',
        "e40399e629c3c25c9d84b358c8d3cccd33fa49cfce5635f8a370a63f992379a629f84b6cf301b8505d3bcb8ac13c28ca21078f41df9d51bdebceea39cdee7305cdbe8156fa50b56471a6521c31e285676a91ebdb18a2abb79d08837eabebb2c270e9d75ac073a5a46c2bfba8b13351ed1933eb30451a96805c9028668e75d42a5324295622bbe60e73321c5f4ca09dcc64f07daa5dd03fcda157394204ff331401115136e4b3e2a8975bbfb3de76e51d",
    ),
    (
        "g3: 注入 app 缓存的 drmid",
        '{"a":1,"b":"x"}',
        dict(btid="38360d2d-58d6-43f7-8aa3-deccb8651bb0",
             drmid="HVSWMgTH2b0BK3edNEaLFMnIqCaGJYDNG0qJV1N3A+Y=",
             smb="4f516d68d85af152c80447985d2aa8121cbf3b7cb0b4",
             smn="aa83937f9289be9413ef79faf9d565c521810c0d2"),
        '{"a":1,"b":"x","btid":"38360d2d-58d6-43f7-8aa3-deccb8651bb0","drmid":"HVSWMgTH2b0BK3edNEaLFMnIqCaGJYDNG0qJV1N3A+Y=","smb":"4f516d68d85af152c80447985d2aa8121cbf3b7cb0b4","smn":"aa83937f9289be9413ef79faf9d565c521810c0d2"}',
        "e40399e629c3c25c9d84b358c8d3cccd33fa49cfce5635f8a370a63f992379a629f84b6cf301b8505d3bcb8ac13c28ca21078f41df9d51bdebceea39cdee7305ee9698da18d57aca64aef817c74450004f069148ba6787e92537698286d4780517787fb43d0c5fb4be8dc4f6d93ff014a9c1184093b481cc5abee981c29428ae821d7cdb6ea6177d167c404fedf722c0478c1bd99b462f3c06e32043c5f7772711a39b81ba5b743e4dd584d0c5526d6ce7848fdb1199f4336b59a84bfbf675046fe7cff9efea4e371ed0e5aab7a8074da46169ad2b02b0e059510f02ca600345",
    ),
]

AES_VECTOR = ("hello", "6beddc74e90b91fb47c240f436fcbcc5")


def selftest():
    ok = 0
    AES = _aes()
    if AES is None:
        print("需要 pycryptodome")
        return 1
    raw = AES.new(KEY, AES.MODE_CBC, IV).encrypt(b"hello" + b"\x0b" * 11)
    if raw.hex() == AES_VECTOR[1]:
        ok += 1
    else:
        print("AES 向量不符: %s" % raw.hex())
    for name, src, fields, want_pt, want_ct in VECTORS:
        got_pt = build_plaintext(src, **fields).decode()
        got_ct = encrypt(src, **fields).hex()
        if got_pt != want_pt:
            print("[%s] 明文不符\n  got  %s\n  want %s" % (name, got_pt, want_pt))
            continue
        if got_ct != want_ct:
            print("[%s] 密文不符" % name)
            continue
        body_b64 = base64.b64encode(bytes.fromhex(want_ct)).decode()
        head, back = parse_body(body_b64)
        if head != json.dumps(json.loads(src), separators=(",", ":")):
            print("[%s] 反解 head 不符: %s" % (name, head))
            continue
        if back != fields:
            print("[%s] 反解字段不符: %s" % (name, back))
            continue
        ok += 1
    print("selftest %d/%d" % (ok, len(VECTORS) + 1))
    return 0 if ok == len(VECTORS) + 1 else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("selftest")
    d = sub.add_parser("decrypt")
    d.add_argument("body_file")
    d.add_argument("--json", action="store_true", help="只打印 head JSON")
    b = sub.add_parser("build")
    b.add_argument("json_file")
    b.add_argument("--btid", default="")
    b.add_argument("--drmid", default="")
    b.add_argument("--smb", default="")
    b.add_argument("--smn", default="")
    a = ap.parse_args()
    if a.cmd == "selftest":
        return selftest()
    if a.cmd == "decrypt":
        text = open(a.body_file, "r", encoding="utf-8").read()
        head, fields = parse_body(text)
        if a.json:
            print(head)
        else:
            print("head:", head)
            for k in FIELDS:
                print("%s: %s" % (k, fields[k]))
        return 0
    if a.cmd == "build":
        src = open(a.json_file, "r", encoding="utf-8").read()
        print(body(src, a.btid, a.drmid, a.smb, a.smn))
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
