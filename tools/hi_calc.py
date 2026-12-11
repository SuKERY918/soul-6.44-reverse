"""Hi.btk / Hi.bth 与指纹 native key 的离线复算（Soul 6.44.5）。

数据来源：evidence/native-hi-fingerprint-6445.txt（libsoulpower 运行期镜像静态复核）。

用法：
  python tools/hi_calc.py btk
  python tools/hi_calc.py bth --t 1796210426000 --arg2 0 --w22 0
  python tools/hi_calc.py bth --t 1796210426000 --arg2 0 --brand OnePlus
  python tools/hi_calc.py vendor --brand OnePlus
  python tools/hi_calc.py key
  python tools/hi_calc.py sign --device-id 00112233445566 --ms 1796210426000
  python tools/hi_calc.py selftest
"""

import argparse
import base64
import sys

BTK_CIPHER = bytes.fromhex(
    "7c7072727071406c7a7c6a6d766b66406d766c74406b76727a40777a67"
)
KEY_HEX = "475b4158554444050607157417"
KEY_XOR = 0x34
MAGIC = 0x45E7B272F608770F

VENDOR_TABLE = [
    ("huawei", 1),
    ("xiaomi", 2),
    ("redmi", 2),
    ("oppo", 3),
    ("realme", 3),
    ("vivo", 4),
    ("samsung", 5),
    ("honor", 6),
    ("meizu", 7),
    ("oneplus", 8),
    ("zte", 9),
    ("nubia", 9),
    ("google", 10),
    ("pixel", 10),
    ("wiko", 11),
    ("hinova", 11),
    ("sony", 12),
    ("tianyi", 13),
    ("lenovo", 14),
]
VENDOR_UNKNOWN = 15


def btk():
    return bytes(b ^ 0x1F for b in BTK_CIPHER).decode()


def vendor_haystack(brand):
    return brand.lower() + "|"


def vendor(brand, prop_brand=None):
    brand_lc = brand.lower()
    if prop_brand is not None and prop_brand.lower() != brand_lc:
        return 0, None
    hay = vendor_haystack(brand)
    for keyword, code in VENDOR_TABLE:
        if keyword in hay:
            return code, keyword
    return VENDOR_UNKNOWN, None


def bth(t, arg2=0, w22=None, brand=None):
    if w22 is None:
        w22 = vendor(brand)[0] if brand is not None else 0
    buf = "%x" % t
    chk = (w22 ^ (((t // 60000) ^ arg2) & 0xF)) & 0xFFFFFFFF
    ch = ord("0") + chk if chk < 10 else 0x57 + chk
    if len(buf) <= 1:
        return buf
    return buf[:-2] + chr(ch) + buf[-1]


def key():
    return bytes(b ^ KEY_XOR for b in bytes.fromhex(KEY_HEX)).decode()


def _des_encrypt(data: bytes, key8: bytes) -> bytes:
    from Crypto.Cipher import DES

    return DES.new(key8, DES.MODE_ECB).encrypt(data)


def sign(device_id: str, ms: int) -> str:
    plain = ("%s-%d" % (device_id, ms)).encode()
    pad = 8 - len(plain) % 8
    plain += bytes([pad]) * pad
    return base64.b64encode(_des_encrypt(plain, key().encode()[:8])).decode()


def selftest() -> int:
    cases = []

    cases.append(("btk 明文", btk() == "common_security_risk_time_hex"))

    k = key()
    cases.append(("key 明文", k == "soulapp123!@#"))
    cases.append(("key 13 字节", len(k) == 13))

    sample = 1796210426000
    got = bth(sample)
    cases.append(("bth 长度不变", len(got) == len("%x" % sample)))
    cases.append(("bth 仅倒数第二位变", got[:-2] + got[-1] == ("%x" % sample)[:-2] + ("%x" % sample)[-1]))
    chk = (0 ^ (((sample // 60000) ^ 0) & 0xF))
    want = chr(ord("0") + chk) if chk < 10 else chr(0x57 + chk)
    cases.append(("bth chk 字符", got[-2] == want))
    cases.append(("bth 短串早退", bth(0) == "0" and bth(5) == "5"))

    brand_got = {}
    for brand, want_code in (
        ("OnePlus", 8),
        ("HUAWEI", 1),
        ("Redmi", 2),
        ("OPPO", 3),
        ("realme", 3),
        ("vivo", 4),
        ("Samsung", 5),
        ("HONOR", 6),
        ("Meizu", 7),
        ("ZTE", 9),
        ("Nubia", 9),
        ("Google", 10),
        ("Pixel", 10),
        ("WIKO", 11),
        ("HiNova", 11),
        ("Sony", 12),
        ("Tianyi", 13),
        ("Lenovo", 14),
        ("Xiaomi", 2),
        ("Nokia", 15),
    ):
        brand_got[brand] = vendor(brand)[0]
        cases.append(("vendor %s->%d" % (brand, want_code), brand_got[brand] == want_code))
    cases.append(("vendor 先序优先", vendor("xiaomi")[0] == 2 and vendor("redmi")[0] == 2))
    cases.append(("vendor brand!=propbrand 返回 0", vendor("OnePlus", "Samsung")[0] == 0))
    cases.append(("vendor brand==propbrand", vendor("OnePlus", "oneplus")[0] == 8))
    cases.append(("vendor 未知", vendor("Nokia")[0] == VENDOR_UNKNOWN))
    cases.append(("bth brand 等价", bth(sample, 0, brand="OnePlus") == bth(sample, 0, w22=8)))

    s1 = sign("00112233445566", sample)
    s2 = sign("00112233445566", sample)
    cases.append(("sign 确定性", s1 == s2))
    raw = base64.b64decode(s1)
    cases.append(("sign 8 字节对齐", len(raw) == 32 and len(raw) % 8 == 0))
    from Crypto.Cipher import DES

    pt = DES.new(k.encode()[:8], DES.MODE_ECB).decrypt(raw)
    cases.append(("sign 可解回", pt.rstrip(b"\x00").startswith(b"00112233445566-")))
    cases.append(("sign PKCS5", pt[-1] == 8 - len(b"00112233445566-1796210426000") % 8))

    ok = 0
    for name, passed in cases:
        print("[%s] %s" % ("PASS" if passed else "FAIL", name))
        ok += 1 if passed else 0
    print("selftest %d/%d PASS" % (ok, len(cases)))
    return 0 if ok == len(cases) else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("btk")
    p = sub.add_parser("bth")
    p.add_argument("--t", type=int, required=True)
    p.add_argument("--arg2", type=int, default=0)
    p.add_argument("--w22", type=int, default=None)
    p.add_argument("--brand", default=None)
    p = sub.add_parser("vendor")
    p.add_argument("--brand", required=True)
    p.add_argument("--brand-prop", default=None)
    sub.add_parser("key")
    p = sub.add_parser("sign")
    p.add_argument("--device-id", required=True)
    p.add_argument("--ms", type=int, required=True)
    sub.add_parser("selftest")
    a = ap.parse_args()

    if a.cmd == "btk":
        print(btk())
    elif a.cmd == "bth":
        print(bth(a.t, a.arg2, a.w22, a.brand))
    elif a.cmd == "vendor":
        code, keyword = vendor(a.brand, a.brand_prop)
        print("%d %s" % (code, keyword or "-"))
    elif a.cmd == "key":
        print(key())
    elif a.cmd == "sign":
        print(sign(a.device_id, a.ms))
    elif a.cmd == "selftest":
        return selftest()
    return 0


if __name__ == "__main__":
    sys.exit(main())
