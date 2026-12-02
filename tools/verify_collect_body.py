import base64
import gzip
import json
import pathlib

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

DYN = pathlib.Path(r"D:\workspace\Soul\dyn")
KEY = b"L8rFMb79q.-mCZsi"
IV = b"aTACefKpu2Z-im-i"
ct = (DYN / "collect_ct.bin").read_bytes()
body = (DYN / "collect_body.bin").read_bytes()

plain = unpad(AES.new(KEY, AES.MODE_CBC, IV).decrypt(ct), 16)
rerun = AES.new(KEY, AES.MODE_CBC, IV).encrypt(pad(plain, 16))
print("plain_len", len(plain), "ct_len", len(ct), "reencrypt_matches", rerun == ct)

inner = gzip.decompress(body)
print("body_gunzip_len", len(inner), "base64_like", inner[:12])
b64 = b"".join(inner.split())
decoded = base64.b64decode(b64)
print("decoded_len", len(decoded), "equals_ct", decoded == ct)

obj = json.loads(plain.decode())
print("json_ok", obj["type"], "extra_keys", len(obj["extra_data"]), "root_keys", len(obj))
