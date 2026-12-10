"""从内嵌抓包记录生成 evidence/ 下 4 个 6.44.0 真机证据文件。

写入：login-codelogin.txt、ban-response.txt、appeal-20001.txt、cs-samples.txt。
默认输出 evidence/（相对 __file__ 的仓库根），可用 --out 覆盖。
"""

import argparse
import sys
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "evidence"

LOGIN = """POST /v7/account/codeLogin?bi=%5B%221a2369be1ae%22%2C46000%2C%22OnePlus%22%2C%22Android%22%2C37%2C17%2C%22PLQ110%22%2C%22OnePlus%22%2C560%2C%221272*2603%22%2C%22yyb%22%2C%223G%22%2C%22zh_CN%22%5D&bik=32755&pageId=RegeisterLogin_AuthCodeEnter HTTP/1.1
Host: api-account.soulapp.cn
（请求头 body 为 gzip，抓包时 OkHttp EventListener 记录：method=POST duration=393ms）

body = area=86&phone=U2pRa2EvS3l5VjZ6RmNJU3UrVTVoUT09&code=419576&sMDeviceId=202611221551453c4d3b37d8bc8abbc624d56e53f739ee01e5d6bbd74c06e1&validateChannel=CODE

bi 解码后 = ["1a2369be1ae",46000,"OnePlus","Android",37,17,"PLQ110","OnePlus",560,"1272*2603","yyb","3G","zh_CN"]
bik = 32755 (0x7FF3)
"""

BAN = """HTTP/1.1 200 OK
Date: Wed, 02 Dec 2026 11:55:16 GMT
Content-Type: application/json;charset=UTF-8
Content-Length: 843
Connection: keep-alive
sotraceid: a1796212515993ac1071a061701
t-id: 
x-envoy-upstream-service-time: 77

{"code":10001,"message":"success","data":{"userId":-1,"birthday":null,"userCreateTime":null,"role":null,"gender":null,"signature":null,"constellation":null,"userIdEcpt":null,"avatarColor":null,"avatarUrl":null,"token":null,"avatarName":null,"isBirthday":null,"isMatch":null,"bindMail":null,"pushReceiveScope":null,"loginSuccess":false,"loginFailInfo":{"promptWay":"POPUP","popupTitle":null,"popupTxt":"亲爱的Souler，您的账号存在异常行为，为维护Soul星安全，此账号将暂时限制登录。您可以通过申诉，说明具体情况申请解除限制。账户内存在充值余额,可在申诉页面，根据《账户余额处理说明》进行处理","visitUrl":null,"failCode":null,"userIdEcpt":"emJuMFIrbGVFdnEvZ29OU1VteVFpUT09","rejectCode":10003},"register":null,"bindPhone":null,"planetVersion":null},"success":true}
"""

APPEAL = """HTTP/1.1 200 OK
Date: Wed, 02 Dec 2026 12:00:23 GMT
Content-Type: application/json;charset=UTF-8
Content-Length: 67
Connection: keep-alive
sotraceid: 71796212823171ac106b5145671
t-id: 
x-envoy-upstream-service-time: 1

{"code":20001,"message":"用户异常","data":null,"success":false}

紧随其后的下一请求（同一 api-a.soulapp.cn，at=1a236a0928a）头：
Content-Encoding: gzip
Connection: Keep-Alive
di: aw/8V5yE89oDAL8Re0p3b1ST
sdi: UExRMTEwNjdAja8EY1-JLg__9a5f9beff2103fa90fca8c0f3c42dc72
aid: 10000003
av: 6.44.0
avc: 26112404
at: 1a236a0928a
os: android
inituid: 2074509763
slb: NGt3SGNGY2hvWmVyUkFwNzN1MDRacm1LTHY0WjFKckVINFBuMm40OTR2MFY5QncwVlNmTXJUVUlmOG9WMGFZZnJLcWdLdkhPOU1sVWtPUitpeFhRZmRWVmY5NGU3Z0RY
User-Agent: cn.soulapp.android/b25cff Mozilla/5.0 (Linux; Android 17; PLQ110 Build/CP2A.260605.016; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/144.0.7559.132 Mobile Safari/537.36 SoulBegin-Android-6.44.0-4g-SoulEnd
cs: 02af480b0358ce061261772754164e32778c
Host: api-a.soulapp.cn
"""

CS_SAMPLES = """# Soul 6.44.0 真机实测 cs 样本（androidUpload/采集与业务口同构）
# 字段：时间 / at(hex ms) / cs(36 hex) / 尾部拆解
# 01 用抓包头复算：m1=cbae9197、p1=fbfef6a0、[10..11]=11 17、[16]=0x11、[17]=0x8c，前 12 字节与末 2 字节一致；
# [12..15] 无法用 path / 2295 条路径字典 / ts±20s / 双样本联合 复现，定界见 docs/12.4.3。

01  2026-12-02 19:20:26  1a2367c010e  02afcbfbaefe91f697a011174593257b118c
    bytes: 02 af cb fb ae fe 91 f6 97 a0 11 17 45 93 25 7b 11 8c
    idx10=0x11(idx16 同)  last=0x8c=0xaf^0x23  host=prod-gradual-runtime

02  2026-12-02 19:20:27  1a2367c040c  02afa2fbdffe69f654a011878f0b1a5f118c
    bytes: 02 af a2 fb df fe 69 f6 54 a0 11 87 8f 0b 1a 5f 11 8c
    idx10=0x11(idx16 同)

03  2026-12-02 19:42:56  1a2368fd160  02af100b5c04d2061cc11187630146a7118c
    bytes: 02 af 10 0b 5c 04 d2 06 1c c1 11 87 63 01 46 a7 11 8c
    idx10=0x11(idx16 同)

04  2026-12-02 20:00:20  1a236a0928a  02af480b0358ce061261772754164e32778c
    bytes: 02 af 48 0b 03 58 ce 06 12 61 77 27 54 16 4e 32 77 8c
    idx10=0x77(idx16 同)  ← InfoGather.aa 已由 0x11 变为 0x77（采集完成），实锤 idx10/idx16 = aa
"""

FILES = [
    ("login-codelogin.txt", LOGIN),
    ("ban-response.txt", BAN),
    ("appeal-20001.txt", APPEAL),
    ("cs-samples.txt", CS_SAMPLES),
]


def main(argv=None):
    p = argparse.ArgumentParser(description="生成 6.44.0 真机证据文件到 evidence/")
    p.add_argument("--out", default=str(DEFAULT_OUT), help="输出目录（默认仓库 evidence/）")
    p.add_argument("--check", action="store_true", help="不写文件，只校验现存 evidence 与内置内容一致")
    args = p.parse_args(argv)

    out = Path(args.out)
    if args.check:
        ok = True
        missing = []
        for name, text in FILES:
            path = out / name
            if not path.is_file():
                missing.append(name)
                print("FAIL %s: 文件不存在 %s" % (name, path))
                continue
            try:
                cur = path.read_bytes().replace(b"\r\n", b"\n")
            except OSError as exc:
                missing.append(name)
                print("FAIL %s: 读取失败 %s" % (name, exc))
                continue
            want = text.encode("utf-8")
            if cur == want:
                print("PASS %s (%d 字节)" % (name, len(want)))
            else:
                ok = False
                print("FAIL %s: 内容与内置证据不一致（现 %d 字节 / 期望 %d 字节）"
                      % (name, len(cur), len(want)))
        if missing:
            print("错误: 缺失 %d 个证据文件，目录: %s" % (len(missing), out), file=sys.stderr)
            return 2
        print("结果: %s" % ("PASS" if ok else "FAIL"))
        return 0 if ok else 1

    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print("错误: 无法创建输出目录 %s: %s" % (out, exc), file=sys.stderr)
        return 2
    for name, text in FILES:
        path = out / name
        try:
            path.write_text(text, encoding="utf-8")
        except OSError as exc:
            print("错误: 写入 %s 失败: %s" % (path, exc), file=sys.stderr)
            return 2
        print("written %s (%d 字节)" % (path, len(text.encode("utf-8"))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
