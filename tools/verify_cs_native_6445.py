"""6.44.5 真机 cs 样本逐字节比对（输入 evidence/cs-native-6445.txt §8/§10、evidence/cs-post-form-6445.txt）。

五条抓包样本：
  phoneRegistered  18/18 全字节闭合
  zzt/get/mobile   仅 [12..15] 不一致（body 未记录，Q 不完整；机制见 cs-post-form-6445.txt §6）
  v7/account/login 仅 [12..15] 不一致（同上）
  v7/login POST    18/18 全字节闭合（2026-12-11 动态样本，Q 含 FormBody，见 cs-post-form-6445.txt）
  bundlePatches    18/18（§10.1，带 pageId，Q 可独立复算）

另验 §10.2 三条堆内样本的 [2..9]（m1/p1；Q 未知，[12..15] 不计）。

断言口径：phoneRegistered / v7/login POST / bundlePatches 必须 18/18；zzt/login 两条历史样本必须
[0]/[1]/[2..9]/[10..11]/[16]/[17] 一致，[12..15] 记为未闭合残差，不计失败但输出明确标注。

默认模式：任一硬断言失败即 exit 1。
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import cs_spec

UA = ("cn.soulapp.android/b25cff Mozilla/5.0 (Linux; Android 17; PLQ110 Build/CP2A.260605.016; wv) "
      "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/144.0.7559.132 Mobile Safari/537.36 "
      "SoulBegin-Android-6.44.5-wifi-SoulEnd")

COMMON = {
    "di": "axqawiRKxb0DAOl+I41eEQbO",
    "sdi": "UExRMTEwNjdAja8EY1-JLg__9a5f9beff2103fa90fca8c0f3c42dc72",
    "aid": "10000003",
    "av": "6.44.5",
}

SAMPLES = [
    dict(
        name="phoneRegistered",
        path="/v2/account/phoneRegistered",
        query=("area=86&bi=%5B%221a260193caf%22%2C46000%2C%22OnePlus%22%2C%22Android%22%2C37%2C17%2C%22PLQ110%22"
               "%2C%22OnePlus%22%2C560%2C%221272*2603%22%2C%22soul%22%2C%22WIFI%22%2C%22zh_CN%22%5D"
               "&bik=32755&pageId=LoginRegeister_AntoNumEnter&phone=U2pRa2EvS3l5VjZ6RmNJU3UrVTVoUT09"),
        at="1a260193c42",
        cs="02af0fabfc362ea6ef417757abb8cd1c778c",
        expect_full=True,
    ),
    dict(
        name="zzt/get/mobile",
        path="/zzt/get/mobile",
        query=("bi=%5B%221a260193afd%22%2C46000%2C%22OnePlus%22%2C%22Android%22%2C37%2C17%2C%22PLQ110%22"
               "%2C%22OnePlus%22%2C560%2C%221272*2603%22%2C%22soul%22%2C%22WIFI%22%2C%22zh_CN%22%5D"
               "&bik=32755&pageId=LoginRegeister_AntoNumEnter"),
        at="1a260193a4f",
        cs="02afb8ab2536c9a606317737fbce0f74778c",
        expect_full=False,
    ),
    dict(
        name="v7/account/login",
        path="/v7/account/login",
        query=("bi=%5B%221a260193d41%22%2C46000%2C%22OnePlus%22%2C%22Android%22%2C37%2C17%2C%22PLQ110%22"
               "%2C%22OnePlus%22%2C560%2C%221272*2603%22%2C%22soul%22%2C%22WIFI%22%2C%22zh_CN%22%5D"
               "&bik=32755&pageId=LoginRegeister_AntoNumEnter"),
        at="1a260193d44",
        cs="02affdab3136d2a63d417777e0503be1778c",
        expect_full=False,
    ),
    dict(
        name="v7/login POST(body 并入 Q)",
        path="/v7/account/login",
        query=("area=86&bi=%5B%221a2651ed493%22%2C46000%2C%22OnePlus%22%2C%22Android%22%2C37%2C17%2C%22PLQ110%22"
               "%2C%22OnePlus%22%2C560%2C%221272*2603%22%2C%22soul%22%2C%22WIFI%22%2C%22zh_CN%22%5D"
               "&bik=32755&pageId=LoginRegeister_PhoneNumEnter"
               "&password=662af1cd1976f09a9f8cecc868ccc0a2"
               "&phone=bTExV2poSExRTEFGblBNNk1QczBGQT09"
               "&sMDeviceId=202611221551453c4d3b37d8bc8abbc624d56e53f739ee01e5d6bbd74c06e1"),
        at="1a2651ed406",
        cs="02afcabbc35f50e66c017787ef9a6937778c",
        expect_full=True,
    ),
    dict(
        name="bundlePatches(§10.1)",
        path="/api/v1/preAppUpgrade/bundlePatches",
        query=("bi=%5B%221a2602a264b%22%2C46000%2C%22OnePlus%22%2C%22Android%22%2C37%2C17%2C%22PLQ110%22"
               "%2C%22OnePlus%22%2C560%2C%221272*2603%22%2C%22soul%22%2C%22WIFI%22%2C%22zh_CN%22%5D"
               "&bik=32755&pageId=LoginRegeister_AntoNumEnter"),
        at="1a2602a267b",
        cs="02af8bab138a72a6bd811157578a425c118c",
        expect_full=True,
    ),
]

PARTIAL = [
    dict(name="heap A(§10.2)", at="1a2602fc4df", cs="02af11ab96fbdfa68a9111574d903ca9118c"),
    dict(name="heap B(§10.2)", at="1a2602fc7d7", cs="02af89ab0ffba5a614911107e3e10dbf118c"),
    dict(name="heap D(§10.2)", at="1a2602fc7de", cs="02af92ab5afb84a685911127e9be6cf3118c"),
]

CORE = list(range(0, 12)) + [16, 17]
M1P1 = list(range(2, 10))


def run(sample):
    ts = int(sample["at"], 16) // 1000
    obs = bytes.fromhex(sample["cs"])
    counter, salt2, aa = obs[1], obs[10:12], obs[16]
    headers = dict(COMMON)
    headers["at"] = sample["at"]
    headers["User-Agent"] = UA
    H = cs_spec.header_blob(headers)
    Q = cs_spec.path_query(sample["path"], cs_spec.parse_query(sample["query"]))
    got = cs_spec.gen_cs(ts, Q, H, counter, salt2, aa)
    diff = [i for i in range(18) if got[i] != obs[i]]
    core_bad = [i for i in diff if i in CORE]
    print("=" * 78)
    print("%s  at=%s ts=%d counter=0x%02x salt2=%s aa=0x%02x" % (
        sample["name"], sample["at"], ts, counter, salt2.hex(), aa))
    print("calc =", got.hex())
    print("obs  =", sample["cs"])
    if diff:
        print("mismatch:", ", ".join("[%d] calc=%02x obs=%02x" % (i, got[i], obs[i]) for i in diff))
    else:
        print("MATCH 18/18")
    if core_bad:
        print("FAIL: 核心字节不一致 %s" % core_bad)
    if sample["expect_full"] and diff:
        print("FAIL: 期望 18/18，残差 %s" % diff)
    return not core_bad and (not sample["expect_full"] or not diff)


def run_partial(sample):
    ts = int(sample["at"], 16) // 1000
    obs = bytes.fromhex(sample["cs"])
    counter, salt2, aa = obs[1], obs[10:12], obs[16]
    headers = dict(COMMON)
    headers["at"] = sample["at"]
    headers["User-Agent"] = UA
    H = cs_spec.header_blob(headers)
    got = cs_spec.gen_cs(ts, "?", H, counter, salt2, aa)
    bad = [i for i in M1P1 if got[i] != obs[i]]
    print("%s  at=%s: [2..9] %s" % (sample["name"], sample["at"], "MATCH" if not bad else "FAIL %s" % bad))
    return not bad


def main():
    ok = 0
    for s in SAMPLES:
        if run(s):
            ok += 1
    for s in PARTIAL:
        if run_partial(s):
            ok += 1
    total = len(SAMPLES) + len(PARTIAL)
    print("=" * 78)
    print("verify_cs_native_6445: %d/%d %s" % (ok, total, "PASS" if ok == total else "FAIL"))
    return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main())
