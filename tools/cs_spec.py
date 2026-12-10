"""Soul 6.44.5 `cs` 18 字节签名算法（口径：_work/verify/canonical.md §1.2）。

可复算字节：[0]=0x02 常量；[2..9]=m1/p1 交错；[12..15]=m2；[17]=counter^0x23。
调用方注入字节：[1]=counter（进程态字节，真机 0xad/0xaf，逐进程不同）；
[10]=libIncite[0x804500] 低字节（进程盐；GOT 0x51A418 → incite 0x39C0 → 0x501F70，
6.44.5 真机实测 0x804500=0x477 → 0x77）；
[11]=栈盐（高 4 位=栈地址派生的 3 位十进制个位，低 4 位=0x381848 返回值高 4 位）；
[16]=InfoGather.aa 静态字节（需真实 JavaVM，harness 桩值 0x11）。
[10..11] 都不是 aa：6.44.0 oracle 22 组恒为 a0 00 而 [16]=00（证据见 evidence/cs-native-6445.txt §6）。

PERM 映射（用 22 组 oracle 与 3 组 harness 向量复核）：w="%08x" % ts_sec，
p1=bytes.fromhex("".join(w[i] for i in PERM1))，m2 的 ys="".join(w[i] for i in PERM2)，
不存在 bswap32 步骤（旧文档的 bswap 表述与数据不符）。
"""

import argparse
import base64
import sys
from hashlib import md5
from pathlib import Path
from urllib.parse import unquote

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]
EVID = ROOT / "evidence"
NATIVE_EVIDENCE = EVID / "cs-native-6445.txt"

PERM1_STR = "42765183"
PERM2_STR = "25387164"
PERM1 = [int(c) - 1 for c in PERM1_STR]
PERM2 = [int(c) - 1 for c in PERM2_STR]
SEC_A = b"SoulPowerful"
SEC_B = b"kG@yGB9"

REST_HEADER_KEYS = ["tk", "di", "sdi", "aid", "av", "at", "User-Agent"]

BYTE_NOTES = [
    "[0] 常量 0x02",
    "[1] counter 注入（进程态）",
    "[2..9] m1/p1 交错（可复算）",
    "[10] libIncite[0x804500] 低字节（进程盐，6.44.5 真机 0x77）",
    "[11] 栈盐：var_A8[2] 数字<<4 | sub_4DB5A0() 高 4 位",
    "[12..15] m2（可复算）",
    "[16] aa 注入（InfoGather.aa）",
    "[17] counter^0x23",
]

EMBEDDED_VECTORS = [
    (1796210426, "/p", "abc", "02afd1fbe9fefbf67aa0a6288e0d580a118c"),
    (1796210426, "/p", "abd", "02afd2fbaafe8bf6fba03a688e0d580a118c"),
    (1796210427, "/p", "abc", "02afd1fbe9fefbf67ab0877846566415118c"),
]


class CsInputError(ValueError):
    pass


def _as_bytes(v):
    if isinstance(v, bytes):
        return v
    if isinstance(v, bytearray):
        return bytes(v)
    if isinstance(v, str):
        return v.encode("utf-8")
    raise CsInputError("入参必须是 str/bytes：%r" % (v,))


def _check_counter(counter):
    if counter is None:
        raise CsInputError("counter（字节[1]）不可推导：必须传观测值（0-255）")
    if not isinstance(counter, int) or not 0 <= counter <= 0xFF:
        raise CsInputError("counter 必须是 0-255 的整数：%r" % (counter,))
    return counter


def _check_salt2(salt2):
    if salt2 is None:
        raise CsInputError("salt2=cs[10..11] 不可复算（[10]=libIncite[0x804500] 进程盐、[11]=栈盐）：必须传观测字节（2 字节）")
    if isinstance(salt2, int):
        if not 0 <= salt2 <= 0xFFFF:
            raise CsInputError("salt2 整数必须是 0-0xFFFF：%r" % (salt2,))
        return salt2.to_bytes(2, "big")
    b = bytes(salt2)
    if len(b) != 2:
        raise CsInputError("salt2 必须是 2 字节：%r" % (b,))
    return b


def _check_aa(aa):
    if aa is None:
        raise CsInputError("[16] aa 来自 InfoGather.aa 静态字节、不可推导：必须传 aa（0-255）")
    if isinstance(aa, (bytes, bytearray, str)):
        b = _as_bytes(aa)
        if len(b) != 1:
            raise CsInputError("aa 必须是 1 字节或整数：%r" % (b,))
        return b[0]
    if not isinstance(aa, int) or not 0 <= aa <= 0xFF:
        raise CsInputError("aa 必须是 0-255 的整数：%r" % (aa,))
    return aa


def header_blob(headers):
    out = []
    for k in sorted(REST_HEADER_KEYS):
        v = headers.get(k)
        if v:
            out.append(v)
    return "".join(out)


def path_query(path, query_pairs):
    seen = {}
    names = []
    for k, v in query_pairs:
        seen[k] = unquote(v) if "%" in v else v
        names.append(k)
    names.sort()
    if not names:
        return path
    return path + "?" + "&".join("%s=%s" % (n, seen[n]) for n in names)


def perm_bytes(ts_sec, perm):
    w = format(ts_sec & 0xFFFFFFFF, "08x")
    return bytes.fromhex("".join(w[i] for i in perm))


def gen_cs(ts_sec, Q, H, counter, salt2=None, aa=None):
    """返回 18 字节 cs；salt2/aa 为观测注入，counter 必须由调用方给出。"""
    ts_sec = int(ts_sec)
    if ts_sec == 0:
        return b""
    counter = _check_counter(counter)
    salt2 = _check_salt2(salt2)
    aa = _check_aa(aa)
    q = _as_bytes(Q)
    h = _as_bytes(H)
    p1 = perm_bytes(ts_sec, PERM1)
    w = format(ts_sec & 0xFFFFFFFF, "08x")
    ys = "".join(w[i] for i in PERM2).encode()
    m1 = md5(h + SEC_A).digest()
    m2 = md5(q + ys + SEC_B).digest()
    out = bytearray(18)
    out[0] = 0x02
    out[1] = counter
    for i in range(4):
        out[2 + 2 * i] = m1[i]
        out[3 + 2 * i] = p1[i]
    out[10:12] = salt2
    out[12:16] = m2[:4]
    out[16] = aa
    out[17] = counter ^ 0x23
    return bytes(out)


def gen_cs_hex(ts_sec, Q, H, counter, salt2=None, aa=None):
    return gen_cs(ts_sec, Q, H, counter, salt2, aa).hex()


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


def read_native_vectors(path):
    if not path.is_file():
        return None
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = [p.strip() for p in line.strip().strip("|").split("|")]
        if len(parts) != 4:
            continue
        if not parts[0].isdigit():
            continue
        cs = parts[3].lower()
        if len(parts[0]) < 9 or len(cs) != 36:
            continue
        try:
            bytes.fromhex(cs)
        except ValueError:
            continue
        rows.append((int(parts[0]), parts[1], parts[2], cs))
    return rows or None


def check_vector(idx, ts, q, h, cs_hex):
    exp = bytes.fromhex(cs_hex)
    counter, salt2, aa = exp[1], exp[10:12], exp[16]
    got = gen_cs(ts, q, h, counter, salt2, aa)
    checks = [
        ("[0]", got[0] == exp[0]),
        ("[2..9]", got[2:10] == exp[2:10]),
        ("[12..15]", got[12:16] == exp[12:16]),
        ("[16]", got[16] == aa),
        ("[17]", got[17] == counter ^ 0x23),
        ("[1]", got[1] == counter),
    ]
    bad = [name for name, ok in checks if not ok]
    status = "PASS" if not bad else "FAIL(" + ",".join(bad) + ")"
    print("向量%d ts=%d Q=%r H=%r  %s  注入[1]=0x%02x [10..11]=%s [16]=0x%02x"
          % (idx, ts, q, h, status, counter, salt2.hex(), aa))
    if bad:
        for i in range(18):
            print("    [%02d] 计算=%02x 期望=%02x %s"
                  % (i, got[i], exp[i], "" if got[i] == exp[i] else "<-- 不一致"))
    return not bad


def cmd_selftest(args):
    path = Path(args.evidence) if args.evidence else NATIVE_EVIDENCE
    vectors = read_native_vectors(path)
    if vectors:
        print("向量来源: %s（§5 harness 实测）" % path)
    else:
        vectors = EMBEDDED_VECTORS
        print("向量来源: 内置（与 %s §5 同源；文件缺失或无表格）" % NATIVE_EVIDENCE)
    print("算法口径: PERM1=%s PERM2=%s SEC_A=%s SEC_B=%s；无 bswap32"
          % (PERM1_STR, PERM2_STR, SEC_A.decode(), SEC_B.decode()))
    print("注入项: [1] counter、[10] incite[0x804500] 进程盐、[11] 栈盐、[16] aa（均需观测）")
    ok = 0
    for idx, (ts, q, h, cs) in enumerate(vectors, 1):
        if check_vector(idx, ts, q, h, cs):
            ok += 1
    short = gen_cs(0, "x", "y", 0xAF, b"\x00\x00", 0)
    print("结构检查 ts=0 -> %r（native h 对 ts==0 返回空串）" % short)
    total = len(vectors)
    print("selftest %d/%d %s" % (ok, total, "PASS" if ok == total else "FAIL"))
    return 0 if ok == total else 1


def _inject(args):
    counter = _check_counter(args.counter)
    salt2 = _check_salt2(args.salt)
    aa = _check_aa(args.aa)
    return counter, salt2, aa


def cmd_rest(args):
    counter, salt2, aa = _inject(args)
    headers = parse_headers(args.headers)
    if args.at:
        headers["at"] = args.at
    blob = header_blob(headers)
    pq = path_query(args.path, parse_query(args.query))
    ts_sec = int(args.at, 16) // 1000
    cs = gen_cs(ts_sec, pq, blob, counter, salt2, aa)
    print("at      =", args.at, "-> ts_sec =", ts_sec)
    print("sb2(H)  =", blob)
    print("sb3(Q)  =", pq)
    print("注入    = counter=0x%02x salt2=%s aa=0x%02x" % (counter, salt2.hex(), aa))
    print("cs      =", cs.hex())
    print("说明    = [2..9][12..15] 可复算；[1][10..11][16] 为观测注入")
    return 0


def cmd_diff(args):
    counter, salt2, aa = _inject(args)
    headers = parse_headers(args.headers)
    if args.at:
        headers["at"] = args.at
    blob = header_blob(headers)
    pq = path_query(args.path, parse_query(args.query))
    ts_sec = int(args.at, 16) // 1000
    got = gen_cs(ts_sec, pq, blob, counter, salt2, aa)
    obs_hex = args.observed.strip().lower()
    try:
        obs = bytes.fromhex(obs_hex)
    except ValueError:
        print("错误: --observed 不是偶数长度 hex：%r" % (obs_hex,), file=sys.stderr)
        return 2
    print("at      =", args.at, "-> ts_sec =", ts_sec)
    print("sb2(H)  =", blob)
    print("sb3(Q)  =", pq)
    print("注入    = counter=0x%02x salt2=%s aa=0x%02x" % (counter, salt2.hex(), aa))
    print("calc    =", got.hex())
    print("observed=", obs_hex)
    if len(obs) != len(got):
        print("错误: 长度不同（observed %d 字节, calc %d 字节）" % (len(obs), len(got)), file=sys.stderr)
        return 1
    bad = [(i, got[i], obs[i]) for i in range(18) if got[i] != obs[i]]
    for i in range(18):
        mark = "一致" if got[i] == obs[i] else "不一致"
        print("  [%02d] 计算=%02x 实际=%02x  %-4s %s" % (i, got[i], obs[i], mark, BYTE_NOTES[
            0 if i == 0 else 1 if i == 1 else 2 if i <= 9 else 3 if i <= 11 else 4 if i <= 15 else 5 if i == 16 else 6]))
    pred_bad = [i for i in range(2, 16) if i not in (10, 11) and got[i] != obs[i]]
    if not bad:
        print("结论: 18/18 字节一致")
        return 0
    if not pred_bad:
        print("结论: 可复算 12 字节一致；差异仅在注入项 [1]/[10..11]/[16]")
        return 0
    print("结论: 可复算字节不一致（%s）" % ", ".join("[%d]" % i for i in pred_bad))
    return 1


def _hex_salt(text):
    try:
        b = bytes.fromhex(text)
    except ValueError:
        raise argparse.ArgumentTypeError("--salt 需要 4 位 hex（2 字节），如 0020")
    if len(b) != 2:
        raise argparse.ArgumentTypeError("--salt 需要 2 字节（4 位 hex）：%r" % (text,))
    return b


def _int0(text):
    try:
        return int(text, 0)
    except ValueError:
        raise argparse.ArgumentTypeError("需要整数（可 0x 前缀）：%r" % (text,))


def main(argv=None):
    p = argparse.ArgumentParser(description="Soul 6.44.5 cs 18 字节算法（可复算 12 字节 + 注入字节）")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("selftest", help="用 evidence/cs-native-6445.txt §5 三组 harness 向量硬断言")
    s.add_argument("--evidence", default="", help="默认 evidence/cs-native-6445.txt")
    s.set_defaults(func=cmd_selftest)

    for name, fn in (("rest", cmd_rest), ("diff", cmd_diff)):
        q = sub.add_parser(name, help="构造 REST 请求的 cs" + ("，并与观测值逐字节比对" if name == "diff" else ""))
        q.add_argument("--at", required=True, help="at 头（hex 字符串）")
        q.add_argument("--path", required=True, help="URL path（不含 ?）")
        q.add_argument("--query", default="", help="原始 query 串，如 a=1&b=2")
        q.add_argument("--headers", default="", help="逗号分隔的 k=v，可含 tk/di/sdi/aid/av/at/User-Agent")
        q.add_argument("--counter", type=_int0, required=True, help="注入字节[1]（真机 0xad/0xaf）")
        q.add_argument("--salt", type=_hex_salt, required=True, help="注入字节[10..11]（4 位 hex，UNVERIFIED）")
        q.add_argument("--aa", type=_int0, required=True, help="注入字节[16]（InfoGather.aa）")
        if name == "diff":
            q.add_argument("--observed", required=True, help="抓包得到的 36 位 hex cs")
        q.set_defaults(func=fn)

    args = p.parse_args(argv)
    try:
        return args.func(args) or 0
    except CsInputError as exc:
        print("错误:", exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
