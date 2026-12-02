import argparse
import base64
import sys
from hashlib import md5
from urllib.parse import unquote

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

T1 = "42765183"
T2 = "25387164"
SEC_A = b"SoulPowerful"
SEC_B = b"kG@yGB9"
COUNTER = 0xAB
SALT = b"\x00\x46"
STATE_BYTE = 0x77
PERM1 = [int(d) - 1 for d in T1]
PERM2 = [int(d) - 1 for d in T2]

REST_HEADER_KEYS = ["tk", "di", "sdi", "aid", "av", "at", "User-Agent"]


def rest_header_blob(headers):
    out = []
    for k in sorted(REST_HEADER_KEYS):
        v = headers.get(k)
        if v:
            out.append(v)
    return "".join(out)


def rest_path_query(path, query_pairs):
    seen = {}
    names = []
    for k, v in query_pairs:
        seen[k] = unquote(v) if "%" in v else v
        names.append(k)
    names.sort()
    if not names:
        return path
    return path + "?" + "&".join("%s=%s" % (n, seen[n]) for n in names)


def gen_cs(ts_sec, sb3, sb2, counter=COUNTER, salt=SALT, state=STATE_BYTE,
           perm1=None, perm2=None, sec_a=SEC_A, sec_b=SEC_B):
    perm1 = PERM1 if perm1 is None else perm1
    perm2 = PERM2 if perm2 is None else perm2
    sb2 = sb2.encode() if isinstance(sb2, str) else sb2
    sb3 = sb3.encode() if isinstance(sb3, str) else sb3
    w = format(ts_sec & 0xFFFFFFFF, "08x")
    xs = "".join(w[i] for i in perm1)
    ys = "".join(w[i] for i in perm2)
    m1 = md5(sb2 + sec_a).digest()
    m2 = md5(sb3 + ys.encode() + sec_b).digest()
    out = [0x02, counter & 0xFF]
    for i in range(4):
        out.append(m1[i])
        out.append(int(xs[2 * i:2 * i + 2], 16))
    out += list(salt[:2])
    out += list(m2[:4])
    out += [state & 0xFF, (counter ^ 0x23) & 0xFF]
    return bytes(out).hex()


def _des(key):
    key = key.encode("utf-8") if isinstance(key, str) else key
    key = key[:8]
    try:
        from Crypto.Cipher import DES
        return DES.new(key, DES.MODE_ECB)
    except ImportError:
        pass
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        return Cipher(algorithms.TripleDES(key + key), modes.ECB())
    except ImportError:
        raise SystemExit("需要 pycryptodome 或 cryptography 才能计算 DES")


def des_ecb_b64(data, key):
    if isinstance(data, str):
        data = data.encode("utf-8")
    pad = 8 - len(data) % 8
    data = data + bytes([pad]) * pad
    c = _des(key)
    try:
        raw = c.encrypt(data)
    except AttributeError:
        enc = c.encryptor()
        raw = enc.update(data) + enc.finalize()
    return base64.b64encode(raw).decode()


def fingerprint_sign(url, ts_ms, key):
    return des_ecb_b64(url + "-" + str(ts_ms), key)


def collect_sign(appid, ts_ms, native_key):
    return des_ecb_b64(appid + "-" + str(ts_ms), native_key)


def parse_headers(text):
    out = {}
    for part in text.split(","):
        if not part.strip():
            continue
        k, v = part.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def parse_query(text):
    pairs = []
    for part in text.split("&"):
        if not part.strip():
            continue
        k, v = part.split("=", 1)
        pairs.append((k, v))
    return pairs


def cmd_selftest(args):
    ts = 1791000000
    sb3 = "/v3/account/token?bik=32755"
    sb2 = ("tkvalue1234deviceidvalue5678sdiabcdef0123456789aid0000av6.37.0"
           "at18ab3c4d5e6SoulBegin-Android-6.37.0-wifi-SoulEnd")
    print("ts   =", ts)
    print("sb3  =", sb3)
    print("sb2  =", sb2)
    print("cs   =", gen_cs(ts, sb3.encode(), sb2.encode()))
    print("len  =", len(gen_cs(ts, sb3.encode(), sb2.encode())) // 2, "bytes")
    print("ref  =", "见 ref-repo/appendix/cs_offline.py 同样输入的输出（应完全一致）")


def cmd_rest(args):
    headers = parse_headers(args.headers)
    if args.at:
        headers["at"] = args.at
    blob = rest_header_blob(headers)
    pq = rest_path_query(args.path, parse_query(args.query))
    ts_sec = int(args.at, 16) // 1000
    print("sb2 =", blob)
    print("sb3 =", pq)
    print("cs  =", gen_cs(ts_sec, pq.encode(), blob.encode(),
                          counter=args.counter, state=args.state))


def cmd_diff(args):
    headers = parse_headers(args.headers)
    if args.at:
        headers["at"] = args.at
    blob = rest_header_blob(headers)
    pq = rest_path_query(args.path, parse_query(args.query))
    ts_sec = int(args.at, 16) // 1000
    got = gen_cs(ts_sec, pq.encode(), blob.encode(),
                 counter=args.counter, state=args.state)
    obs = args.observed.lower()
    print("sb2     =", blob)
    print("sb3     =", pq)
    print("calc    =", got)
    print("observed=", obs)
    if len(obs) != len(got):
        print("长度不同：observed %d hex, calc %d hex" % (len(obs), len(got)))
        return
    bad = []
    for i in range(0, len(got), 2):
        if got[i:i + 2] != obs[i:i + 2]:
            bad.append((i // 2, got[i:i + 2], obs[i:i + 2]))
    if not bad:
        print("完全一致：6.44 仍使用 6.37 的算法与常量")
        return
    print("不一致字节（下标, 计算值, 实际值）：")
    for i, a, b in bad:
        print("  %2d  %s  %s" % (i, a, b))
    if all(i >= 2 for i, _, _ in bad) and all(i < 16 for i, _, _ in bad):
        print("前 2 字节与末 2 字节一致、中间不一致：结构未变，改的是 sb2/sb3 口径或 md5 常量")
    else:
        print("骨架字节也不一致：算法结构或状态位/计数器已改")


def main(argv=None):
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("selftest")
    s.set_defaults(func=cmd_selftest)

    for name, fn in (("rest", cmd_rest), ("diff", cmd_diff)):
        q = sub.add_parser(name)
        q.add_argument("--at", required=True)
        q.add_argument("--path", required=True)
        q.add_argument("--query", default="")
        q.add_argument("--headers", default="")
        q.add_argument("--counter", type=lambda v: int(v, 0), default=COUNTER)
        q.add_argument("--state", type=lambda v: int(v, 0), default=STATE_BYTE)
        if name == "diff":
            q.add_argument("--observed", required=True)
        q.set_defaults(func=fn)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
