import base64
import sys
import time

from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad

KEYS = {
    "analytics_des": b"soulapp123!@#",
    "analytics_cik": b"scoiuklapp!@#",
    "im_des_main": b"123!@#zaqXSWqwer",
    "im_des_alt": b"123zaqwsx",
}


def des_ecb(key, data, decrypt=False):
    cipher = DES.new(key[:8], DES.MODE_ECB)
    if decrypt:
        return unpad(cipher.decrypt(data), 8)
    return cipher.encrypt(pad(data, 8))


def b64(data):
    return base64.b64encode(data).decode()


def fence_sign(ts_ms=None, key=KEYS["analytics_des"]):
    ts_ms = int(ts_ms if ts_ms is not None else time.time() * 1000)
    return b64(des_ecb(key, ("1000003-%d" % ts_ms).encode()))


def analytics_encrypt(text, key=KEYS["analytics_des"]):
    return b64(des_ecb(key, text.encode()))


def im_encrypt(text, which="main"):
    key = KEYS["im_des_main"] if which == "main" else KEYS["im_des_alt"]
    return b64(des_ecb(key, text.encode()))


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    print("key table")
    for name, key in KEYS.items():
        print("  %-14s %-18r len=%d des_key=%r" % (name, key, len(key), key[:8]))
    print()
    checks = []
    ts = 1730000000123
    print("fence sign      ts=%d -> %s" % (ts, fence_sign(ts)))
    print("analytics des   'hello' -> %s" % analytics_encrypt("hello"))
    print("im des main     'hello' -> %s" % im_encrypt("hello", "main"))
    print("im des alt      'hello' -> %s" % im_encrypt("hello", "alt"))
    print()
    raw = des_ecb(KEYS["im_des_main"], b"roundtrip")
    rt = des_ecb(KEYS["im_des_main"], raw, True)
    print("roundtrip       %r" % rt)
    checks.append(("DES-ECB 往返 im_des_main", rt == b"roundtrip"))
    checks.append(("fence sign 确定性", fence_sign(ts) == fence_sign(ts)))
    checks.append(("4 组密钥均为 8 字节前缀", all(len(k) >= 8 for k in KEYS.values())))
    for key_name, key in KEYS.items():
        enc = des_ecb(key, b"probe")
        checks.append(("roundtrip %s" % key_name, des_ecb(key, enc, True) == b"probe"))
    fails = 0
    for name, ok in checks:
        print("%s %s" % ("PASS" if ok else "FAIL", name))
        fails += 0 if ok else 1
    print("结果: %d/%d PASS" % (len(checks) - fails, len(checks)))
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
