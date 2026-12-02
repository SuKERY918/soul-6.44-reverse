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
    ts = 1730000000123
    print("fence sign      ts=%d -> %s" % (ts, fence_sign(ts)))
    print("analytics des   'hello' -> %s" % analytics_encrypt("hello"))
    print("im des main     'hello' -> %s" % im_encrypt("hello", "main"))
    print("im des alt      'hello' -> %s" % im_encrypt("hello", "alt"))
    print()
    raw = des_ecb(KEYS["im_des_main"], b"roundtrip")
    print("roundtrip       %r" % des_ecb(KEYS["im_des_main"], raw, True))
    assert des_ecb(KEYS["im_des_main"], raw, True) == b"roundtrip"
    assert fence_sign(ts) == fence_sign(ts)
    print("ok")


if __name__ == "__main__":
    main()
