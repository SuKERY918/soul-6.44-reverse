import argparse
import base64
import binascii
import gzip
import json
import pathlib
import sys

from Crypto.Cipher import AES, DES
from Crypto.Util.Padding import pad, unpad

AES_KEY = b"L8rFMb79q.-mCZsi"
AES_IV = b"aTACefKpu2Z-im-i"
DES_SECRET = b"soulapp123!@#"
DES_KEY = DES_SECRET[:8]

VECTORS = [
    ("aes", "hello", "37cada4bfc75944a6303e7a06adc57ab"),
    ("des", "10000003-1730000000000", "QH6O4VR7I/Fv3t09R/NE0FQfiC79Wdbo"),
]


def aes_encrypt(plain: bytes) -> bytes:
    return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(pad(plain, 16))


def aes_decrypt(cipher: bytes) -> bytes:
    return unpad(AES.new(AES_KEY, AES.MODE_CBC, AES_IV).decrypt(cipher), 16)


def des_encrypt(plain: bytes) -> str:
    return base64.b64encode(DES.new(DES_KEY, DES.MODE_ECB).encrypt(pad(plain, 8))).decode()


def des_decrypt(text: str) -> bytes:
    return unpad(DES.new(DES_KEY, DES.MODE_ECB).decrypt(base64.b64decode(text)), 8)


def sign(appid: str, millis: int) -> str:
    return des_encrypt(f"{appid}-{millis}".encode()).strip()


def encode_body(payload: dict) -> str:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode()
    return base64.b64encode(gzip.compress(aes_encrypt(raw))).decode()


def decode_body(b64: str) -> dict:
    return json.loads(aes_decrypt(gzip.decompress(base64.b64decode(b64))).decode())


def verify() -> int:
    ok = True
    for kind, plain, expect in VECTORS:
        if kind == "aes":
            got = binascii.hexlify(aes_encrypt(plain.encode())).decode()
        else:
            got = des_encrypt(plain.encode())
        same = got == expect
        ok = ok and same
        print(f"[{kind}] {'ok' if same else 'FAIL'} got={got} expect={expect}")
    print("[verify]", "pass" if ok else "fail")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_sign = sub.add_parser("sign")
    p_sign.add_argument("appid")
    p_sign.add_argument("millis", type=int)

    p_enc = sub.add_parser("enc")
    p_enc.add_argument("json_file")

    p_dec = sub.add_parser("dec")
    p_dec.add_argument("b64_file")

    sub.add_parser("verify")

    args = ap.parse_args()
    if args.cmd == "sign":
        print(sign(args.appid, args.millis))
    elif args.cmd == "enc":
        payload = json.loads(pathlib.Path(args.json_file).read_text("utf-8"))
        print(encode_body(payload))
    elif args.cmd == "dec":
        text = pathlib.Path(args.b64_file).read_text("utf-8").strip()
        print(json.dumps(decode_body(text), ensure_ascii=False, indent=2))
    else:
        return verify()
    return 0


if __name__ == "__main__":
    sys.exit(main())
