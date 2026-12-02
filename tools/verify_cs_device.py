import hashlib
import itertools

P1 = [3, 1, 6, 5, 4, 0, 7, 2]
P2 = [1, 4, 2, 7, 6, 0, 5, 3]
SEC_A = "SoulPowerful"
SEC_B = "kG@yGB9"

AT = "1a2367c010e"
AID = "10000003"
AV = "6.44.0"
DI = "aw/8V5yE89oDAL8Re0p3b1ST"
SDI = "UExRMTEwNjdAja8EY1-JLg__9a5f9beff2103fa90fca8c0f3c42dc72"
CS = "02afcbfbaefe91f697a011174593257b118c"
SB3 = "/api/v1/preAppUpgrade/bundlePatches"

UA = ("cn.soulapp.android/b25cff Mozilla/5.0 (Linux; Android 17; PLQ110 Build/CP2A.260605.016; wv) "
      "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/144.0.7559.132 Mobile Safari/537.36 "
      "SoulBegin-Android-6.44.0-wifi-SoulEnd")


def gen(ts, sb3, sb2, counter, salt, aa):
    h = "%08x" % ts
    m1 = hashlib.md5((sb2 + SEC_A).encode()).digest()
    t = "".join(h[i] for i in P1)
    out = bytearray([0x02, counter])
    for i in range(4):
        out += m1[i:i + 1] + bytes.fromhex(t[2 * i:2 * i + 2])
    out += bytes(salt)
    m2 = hashlib.md5((sb3 + "".join(h[i] for i in P2) + SEC_B).encode()).digest()
    out += m2[:4]
    out += bytes([aa, counter ^ 0x23])
    return out.hex()


def main():
    ts = int(AT, 16) // 1000
    counter = 0xAF
    salt = bytes.fromhex(CS)[10:12]
    aa = bytes.fromhex(CS)[16]
    sb2 = UA + AID + AT + AV + DI + SDI
    got = gen(ts, SB3, sb2, counter, salt, aa)
    print("want", CS)
    print("got ", got)
    print("match", got == CS)

    if got != CS:
        variants = [UA.replace("Android 17", "Android 16"), UA.replace("-wifi-", "-4g-"),
                    UA.replace("b25cff", "b25cfe"), UA.rstrip("SoulEnd")]
        for ua in variants:
            got = gen(ts, SB3, ua + AID + AT + AV + DI + SDI, counter, salt, aa)
            print("alt", got == CS, got)


if __name__ == "__main__":
    main()
