#!/usr/bin/env python3
"""直接解析 samples/Soul_6.44.5.apk 里的二进制 AndroidManifest.xml（纯标准库、不依赖 aapt/jadx）。

用途：把 docs/15 §15.3.3 关于 Manifest 的结论变成可复核断言，避免只能依赖 `_work` 下的 aapt2 导出。

用法：
    python tools/apk_manifest.py                 # 人类可读摘要
    python tools/apk_manifest.py --json          # 机器可读
    python tools/apk_manifest.py --markdown      # 生成文档表格
    python tools/apk_manifest.py --selftest      # 断言 docs/15 的 Manifest 结论（缺 APK 时 exit 2）
"""
import argparse
import json
import struct
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APK = ROOT / "samples" / "Soul_6.44.5.apk"

ANDROID_NS = "http://schemas.android.com/apk/res/android"

RES_NAME_FALLBACK = {
    0x01010003: "name",
    0x0101000E: "enabled",
    0x01010010: "exported",
    0x01010018: "authorities",
    0x0101020C: "minSdkVersion",
    0x01010270: "targetSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010271: "maxSdkVersion",
}

HIGH_RISK = [
    "QUERY_ALL_PACKAGES", "READ_LOGS", "GET_TASKS", "READ_PRIVILEGED_PHONE_STATE",
    "GET_SIGNATURES", "LOCAL_MAC_ADDRESS", "ACCESS_BACKGROUND_LOCATION",
    "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES",
]
DEVICE_ID_SERVICES = ["com.mdid.msa", "com.samsung.android.deviceidservice", "com.heytap.openid"]
COMPONENT_TAGS = ("activity", "activity-alias", "service", "receiver", "provider")


class Axml:
    def __init__(self, data):
        self.data = data
        magic, self.header_size, self.total = struct.unpack_from("<HHI", data, 0)
        if magic != 0x0003:
            raise ValueError("不是二进制 AXML（magic=0x%04x）" % magic)
        self.strings = []
        self.res_ids = []
        self.namespaces = {}
        self.events = []
        self._parse()

    def _parse(self):
        off = self.header_size
        while off + 8 <= self.total:
            ctype, chsize, csize = struct.unpack_from("<HHI", self.data, off)
            if csize < 8 or off + csize > len(self.data) + 8:
                break
            if ctype == 0x0001:
                self.strings = self._string_pool(off)
            elif ctype == 0x0180:
                n = (csize - chsize) // 4
                self.res_ids = list(struct.unpack_from("<%dI" % n, self.data, off + chsize))
            elif ctype == 0x0100:
                pfx, uri = struct.unpack_from("<II", self.data, off + chsize)
                self.namespaces[self._str(pfx)] = self._str(uri)
            elif ctype == 0x0102:
                self._start_element(off, chsize, csize)
            elif ctype == 0x0103:
                ns, name = struct.unpack_from("<II", self.data, off + chsize)
                self.events.append(("end", self._str(name)))
            off += csize

    def _str(self, idx, res_ids=None):
        if idx is None or idx < 0 or idx >= len(self.strings):
            return None
        return self.strings[idx]

    def _string_pool(self, off):
        _, chsize, csize = struct.unpack_from("<HHI", self.data, off)
        count, style_count, flags, strings_start, styles_start = struct.unpack_from(
            "<IIIII", self.data, off + 8)
        offsets = struct.unpack_from("<%dI" % count, self.data, off + 28)
        base = off + strings_start
        utf8 = bool(flags & 0x100)
        out = []
        for o in offsets:
            p = base + o
            if utf8:
                n = self.data[p]
                p += 1
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | self.data[p]
                    p += 1
                n2 = self.data[p]
                p += 1
                if n2 & 0x80:
                    n2 = ((n2 & 0x7F) << 8) | self.data[p]
                    p += 1
                out.append(self.data[p:p + n2].decode("utf-8", "replace"))
            else:
                n = struct.unpack_from("<H", self.data, p)[0]
                p += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", self.data, p)[0]
                    p += 2
                out.append(self.data[p:p + n * 2].decode("utf-16-le", "replace"))
        return out

    def _start_element(self, off, chsize, csize):
        ns, name = struct.unpack_from("<II", self.data, off + chsize)
        attr_start, attr_size, attr_count = struct.unpack_from(
            "<HHH", self.data, off + chsize + 8)
        attrs = {}
        p = off + chsize + attr_start
        for _ in range(attr_count):
            ans, aname, raw, vsize, res0, dtype, vdata = struct.unpack_from(
                "<IIIHBBI", self.data, p)
            p += attr_size or 20
            key = self._str(aname)
            if not key:
                rid = self.res_ids[aname] if aname < len(self.res_ids) else 0
                key = RES_NAME_FALLBACK.get(rid, "0x%08x" % rid if rid else "attr%d" % aname)
            if dtype == 0x03:
                val = self._str(vdata)
            elif dtype == 0x10:
                val = vdata if vdata < 0x80000000 else vdata - 0x100000000
            elif dtype == 0x11:
                val = "0x%x" % vdata
            elif dtype == 0x12:
                val = bool(vdata)
            elif dtype == 0x01:
                val = "@0x%08x" % vdata
            else:
                val = "type0x%02x:%s" % (dtype, vdata)
            attrs[key] = val
        self.events.append(("start", self._str(name), attrs))


def parse_manifest(apk_path):
    with zipfile.ZipFile(apk_path) as zf:
        data = zf.read("AndroidManifest.xml")
    doc = Axml(data)
    info = {
        "file": str(apk_path.relative_to(ROOT)).replace("\\", "/"),
        "bytes": len(data),
        "package": None, "versionName": None, "versionCode": None,
        "minSdk": None, "targetSdk": None,
        "permissions": [], "declared_permissions": [], "features": [],
        "queries": {"packages": [], "intents": [], "providers": []},
        "components": {t: 0 for t in COMPONENT_TAGS},
        "exported": {t: 0 for t in COMPONENT_TAGS},
        "exported_names": [],
        "meta_data": {},
        "application": {},
    }
    stack = []
    for ev in doc.events:
        if ev[0] == "end":
            if stack:
                stack.pop()
            continue
        tag, attrs = ev[1], ev[2]
        parent = stack[-1] if stack else None
        if tag == "manifest":
            info["package"] = attrs.get("package")
            info["versionName"] = attrs.get("versionName")
            info["versionCode"] = attrs.get("versionCode")
            info["manifest"] = attrs
        if tag == "uses-sdk":
            info["minSdk"] = attrs.get("minSdkVersion")
            info["targetSdk"] = attrs.get("targetSdkVersion")
        if tag in ("uses-permission", "uses-permission-sdk-23"):
            if attrs.get("name"):
                info["permissions"].append(attrs["name"])
        elif tag == "permission":
            if attrs.get("name"):
                info["declared_permissions"].append(
                    {"name": attrs["name"], "protectionLevel": attrs.get("protectionLevel")})
        elif tag == "uses-feature":
            if attrs.get("name"):
                info["features"].append(attrs["name"])
        elif tag == "application":
            for k in ("name", "allowBackup", "usesCleartextTraffic", "networkSecurityConfig",
                      "extractNativeLibs", "label", "debuggable", "profileable"):
                if k in attrs:
                    info["application"][k] = attrs[k]
        elif tag in COMPONENT_TAGS:
            info["components"][tag] += 1
            if str(attrs.get("exported")).lower() == "true":
                info["exported"][tag] += 1
                info["exported_names"].append(attrs.get("name"))
        elif tag == "meta-data":
            if attrs.get("name"):
                info["meta_data"][attrs["name"]] = attrs.get("value", attrs.get("resource"))
        elif tag == "package" and parent == "queries":
            info["queries"]["packages"].append(attrs.get("name"))
        elif tag == "provider" and parent == "queries":
            info["queries"]["providers"].append(attrs.get("authorities"))
        elif tag == "intent" and parent == "queries":
            info["queries"]["intents"].append(attrs.get("action"))
        stack.append(tag)
    info["queries"]["packages"] = [p for p in info["queries"]["packages"] if p]
    info["exported_total"] = sum(info["exported"].values())
    info["component_total"] = sum(info["components"].values())
    return info


def selftest(info):
    perms = set(info["permissions"])
    checks = [
        ("包名 cn.soulapp.android", info["package"] == "cn.soulapp.android"),
        ("versionName 6.44.5", info["versionName"] == "6.44.5"),
        ("queries 包数 542", len(info["queries"]["packages"]) == 542),
        ("导出组件 71", info["exported_total"] == 71),
        ("usesCleartextTraffic=true", info["application"].get("usesCleartextTraffic") is True),
        ("extractNativeLibs=true", info["application"].get("extractNativeLibs") is True),
        ("allowBackup=false", info["application"].get("allowBackup") is False),
        ("QUERY_ALL_PACKAGES 已声明", "android.permission.QUERY_ALL_PACKAGES" in perms),
        ("高风险权限齐全", all("android.permission." + p in perms for p in HIGH_RISK)),
        ("设备 ID 服务在 queries 中",
         all(p in info["queries"]["packages"] for p in DEVICE_ID_SERVICES)),
        ("meta-data CurrentEnvironment", "CurrentEnvironment" in info["meta_data"]),
    ]
    ok = 0
    for label, cond in checks:
        print("  %s %s" % ("PASS" if cond else "FAIL", label))
        ok += 1 if cond else 0
    print("清单断言 %d/%d PASS" % (ok, len(checks)))
    return 0 if ok == len(checks) else 1


def markdown(info):
    read = set(info["permissions"])
    print("| 项 | 值 |")
    print("|---|---|")
    print("| 包名 / 版本 | `%s` / %s（versionCode %s） |"
          % (info["package"], info["versionName"], info["versionCode"]))
    print("| minSdk / targetSdk | %s / %s |" % (info["minSdk"], info["targetSdk"]))
    print("| 权限 | 申请 %d 条，自定义声明 %d 条 |"
          % (len(info["permissions"]), len(info["declared_permissions"])))
    print("| `<queries>` | %d 个 `<package>`，%d 个 `<intent>`，%d 个 `<provider>` |"
          % (len(info["queries"]["packages"]), len(info["queries"]["intents"]),
             len(info["queries"]["providers"])))
    print("| 组件 | 共 %d 个（%s），显式 `exported=true` %d 个 |"
          % (info["component_total"],
             "、".join("%s %d" % (k, v) for k, v in info["components"].items() if v),
             info["exported_total"]))
    for k in ("usesCleartextTraffic", "extractNativeLibs", "allowBackup",
              "networkSecurityConfig", "debuggable", "profileable"):
        if k in info["application"]:
            print("| `%s` | `%s` |" % (k, info["application"][k]))
    print("| 高风险权限 | %s |" % "、".join(
        "`%s`" % p for p in HIGH_RISK if "android.permission." + p in read) or "无")
    print("| meta-data | 共 %d 条，如 %s |" % (
        len(info["meta_data"]),
        "、".join("`%s`" % k for k in list(info["meta_data"])[:10])))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--apk", default=str(APK), help="APK 路径")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    ap.add_argument("--markdown", action="store_true", help="输出文档表格")
    ap.add_argument("--selftest", action="store_true", help="断言 docs/15 的 Manifest 结论")
    args = ap.parse_args()

    apk = Path(args.apk)
    if not apk.exists():
        print("提示: 缺少样本 %s（LFS 未拉取时按 SKIP 处理）" % apk, file=sys.stderr)
        return 2
    try:
        info = parse_manifest(apk)
    except (zipfile.BadZipFile, KeyError, ValueError, struct.error) as exc:
        print("提示: %s 不是可解析的 APK（LFS 未拉取时为指针文件）: %s" % (apk, exc), file=sys.stderr)
        return 2
    if args.selftest:
        return selftest(info)
    if args.json:
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0
    if args.markdown:
        markdown(info)
        return 0
    print("[apk_manifest] %s（AndroidManifest.xml %d B）" % (info["file"], info["bytes"]))
    print("  包名 %s / 版本 %s（versionCode %s）/ minSdk %s / targetSdk %s"
          % (info["package"], info["versionName"], info["versionCode"],
             info["minSdk"], info["targetSdk"]))
    print("  权限 %d 条、自定义声明 %d 条、uses-feature %d 条"
          % (len(info["permissions"]), len(info["declared_permissions"]), len(info["features"])))
    print("  queries：%d 包 / %d intent / %d provider"
          % (len(info["queries"]["packages"]), len(info["queries"]["intents"]),
             len(info["queries"]["providers"])))
    print("  组件：%s（导出 %d）"
          % ("、".join("%s %d" % (k, v) for k, v in info["components"].items() if v),
             info["exported_total"]))
    print("  application：%s" % info["application"])
    print("  meta-data：%s" % "、".join(info["meta_data"].keys()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
