# Soul 6.44.0 逆向：设备信息采集 / 请求签名 / 封控链路

对 `cn.soulapp.android` **6.44.0（versionCode 26112404）** 的完整逆向记录：五路设备信息采集、四条外发通道的密码学、`cs`/`sign` 签名体系、以及由服务端驱动的封禁—申诉闭环。

分析方式：**静态反编译（jadx）+ native 内存取证（root 直读 `/proc/pid/mem`，零注入）+ 真机抓包（堆内明文）+ 模拟器 Frida 16.7.19 动态验证**。


> 前置项目：[soul-protocol-reverse](https://github.com/SuKERY918/soul-protocol-reverse)（6.37 的 cs 骨架与 native 战法）。本仓库是 6.44.0 的全量版本，并修正了其中 PERM2 的推导。
---

## 样本

| 项目 | 值 |
|---|---|
| 文件 | [`samples/Soul_6.44.5.apk`](samples/Soul_6.44.5.apk)（Git LFS） |
| 包名 | `cn.soulapp.android` |
| versionName / versionCode | 6.44.5 / 26112404 |
| 大小 | 166,753,320 字节 |
| SHA-256 | `13DE38D57446CAFEDCC2FE32B53F7CC62E5AAD540FAAA488863EEF8BD0BE1A62` |
| minSdk / targetSdk / ABI | 21 / 30 / arm64-v8a |
| 签名证书 | `CN=shijiu`，证书 SHA-256 `56223d3c4e068fd8ea7b50b9855d4a1891e106dd2f251178a32e6f52a6d18a85` |

克隆后 `git lfs pull` 拉取实体文件，按上表 SHA-256 校验。仓库其余章节基于 6.44.0 记录，6.44.5 的类名再锚定见 [14 章](docs/14-6.44.5类映射与再锚定.md)。

---

## 结论速览

| 项 | 结论 |
|---|---|
| 采集规模 | `dev` 55 项系统属性、`extra_data` 132 项、`device_info` 88 项、`frigerprint` 91 项、指纹体 15 项 |
| 采集通道 | `POST https://data-collector.soulapp.cn/api/risk_data/report?sdkv=2.2.46.024`，体 = `gzip(Base64(AES-128-CBC-PKCS5(json)))` |
| 指纹通道 | `POST https://fingerprint.soulapp.cn/fingerprint/androidUpload?pv=2.0.26.81.18&model=…`，体 = `Base64(AES-128-CBC(PKCS7, key="!n.2q6q6krWF7_WE", iv="6a54475536776e79", json + 四个 native 字段))`，`h` **不是恒等**（见 [13 章](docs/13-指纹体加密.md)） |
| 主 App 签名 | REST 头 `cs` = `SoulPowerful.h(ctx, ts, sb3, sb2)` 的 18 字节 / 36 hex；算法由 22/22 oracle 闭合，真机 4 条样本仅 `[12..15]` 因 `sb3` 入参不可得未对上（[12 章](docs/12-frida实证与cs结构.md) 12.4.3） |
| 采集签名 | 头 `sign` = `Base64(DES-ECB-PKCS5(appid + "-" + ms, key="soulapp1"))` |
| 密钥 | AES key `L8rFMb79q.-mCZsi` / iv `aTACefKpu2Z-im-i`；DES 明文 `soulapp123!@#`（有效 8 字节 `soulapp1`）；埋点 DES `soulapp123!@#`、CIK `scoiuklapp!@#`、IM `123!@#zaqXSWqwer` / `123zaqwsx` |
| 封控 | 客户端不做判定：仅按 `loginFailInfo.rejectCode`（10003 封禁 / 10005 跳 H5 / 10006 注销挽留）+ `promptWay`（POPUP / OPEN_URL）展示；HTTP 10100 + `NEED_YD_SILDER` 触发网易易盾滑块 |
| native 保护 | `libsoulpower` / `libIncite` / `libGTNetwork` 均 **Virbox Protector**（`.note` 明文 `roteVirbox Protector`），代码运行期解密进匿名 BSS，磁盘 `r-x` 与内存逐字节相同 |
| 反注入 | `cENV` 库启动即扫 `/proc/self/maps`，任何 frida 注入都会在数十秒内杀进程；可行路径只有 root 直读内存或在启动后短暂 attach |

### `cs` 最终公式（18 字节）

```
cs = 02 | counter | [ m1[i], perm1(hex8(ts))[2i:2i+2] ] * 4 | 进程盐(2)
       | md5( sb3 + perm2(hex8(ts)) + "kG@yGB9" )[:4] | InfoGather.aa | counter ^ 0x23

m1     = md5( sb2 + "SoulPowerful" )
perm1  = [3,1,6,5,4,0,7,2]        # "42765183" - 0x31
perm2  = [1,4,2,7,6,0,5,3]        # "25387164" - 0x31（参考项目此处算错，是此前的关键卡点）
sb2    = 排序后的 tk/di/sdi/aid/av/at/User-Agent 值串
sb3    = path + "?" + 按 key 排序的 k=v&…（值已 URL 解码）
```

`tools/cs_spec.py` 实现该算法，`tools/verify_cs_oracle.py` 对 22 组真机预言机样本校验 **22/22**。

---

## 目录

| 文档 | 内容 |
|---|---|
| [01 采集体系](docs/01-采集体系.md) | 三层架构、启动链、状态位 `0x11→0x33→0x77`、`GatherSession` 空实现坑 |
| [02 字段总表](docs/02-字段总表.md) | 五个载体的字段语义（设备身份 / Hook / 模拟器 / 网络位置 / 应用规模 / 系统配置） |
| [03 上报协议](docs/03-上报协议.md) | 四条通道的请求/响应、头顺序、重试、成功码（含 `1100`） |
| [04 签名算法](docs/04-签名算法.md) | 八处签名入口、`cs` 的 Java 构造、`at` 混淆、真机复算 |
| [05 native 分析](docs/05-native分析.md) | Virbox 结构、自研 loader 字符串、熵图、解密段布局、动态取证方案 |
| [06 封控链路](docs/06-封控链路.md) | 账号端点表、`rejectCode`/`promptWay`、易盾接入、信号分级 |
| [07 附录·索引](docs/07-附录-索引.md) | 类/方法/行号索引、脚本清单、复现命令、未决项、证据分级 |
| [08 密钥与常量实证](docs/08-密钥与常量实证.md) | 12 项密钥的来源、扫描结果、未加壳 so 的反例 |
| [09 复现清单与缺口](docs/09-复现清单与缺口.md) | 逐请求可复现性、JNI 缺口、服务端判定链自检、六个坑 |
| [10 动态验证](docs/10-动态验证.md) | 真机内存取证、明文载荷、真实请求、`cs` 逐字节复算 |
| [11 真机登录与封禁实证](docs/11-真机登录与封禁实证.md) | 移动一键登录报文、易盾滑块、`codeLogin`、10003 封禁弹窗原文、申诉 20001 |
| [12 Frida 实证与 cs 结构](docs/12-frida实证与cs结构.md) | AES/DES 逐字节验证、`cs` 预言机差分、18/18 最终解与 PERM2 更正 |
| [13 指纹体加密](docs/13-指纹体加密.md) | `SoulCrypt.h/g` 反编译、四个 native 字段、AES key/iv、真机 harness 端到端复算 |
| [14 6.44.5 类映射与再锚定](docs/14-6.44.5类映射与再锚定.md) | 6.44.0→6.44.5 的类名对照、按行为找类的命令、native 侧一致性 |
| [15 设备环境检测与采集面矩阵](docs/15-设备环境检测与采集面矩阵.md) | 检测入口/结果字段/Manifest/三方 SDK 四张矩阵、`nib` 与 `is_have_hm` 语义更正、缺口优先级 |
| [附录 A 字段明细](docs/appendix-A-fields.md) | 408 条 `put(key, expr)` 原始清单与常量解析 |

## 工具

```
tools/cs_spec.py            cs 生成/校验（6.44 算法，含 --diff）
tools/verify_cs_oracle.py   22 组 oracle 回归（读 evidence/cs-oracle.json）
tools/verify_cs_device.py   真机样本回算（残差定位）
tools/collect_crypto.py     采集通道 sign / AES / 端到端 verify
tools/soulcrypt_fp.py       指纹体 g/h：构造、加密、解密、四字段拆解（selftest 4/4）
tools/native_harness/       root 直读 dump → 镜像拼装 → 设备上直接执行 libsoulpower
tools/verify_collect_body.py 真机密文回解并重加密比对
tools/known_keys.py         已知密钥与围栏 sign 复算
tools/gen_fields.py         从 jadx 源生成字段附录
tools/extract_puts.py       提取 put(k, v)
tools/keys.py               提取所有类的写键
tools/dexstrings.py / entropy.py / relocs.py / check_report.py
```

```bash
python tools/cs_spec.py selftest
python tools/verify_cs_oracle.py   # 22/22
python tools/collect_crypto.py verify
```

## 证据

`evidence/` 下为真机实测原文（已脱敏）：`request-risk-data.txt`、`request-bundlepatches.txt`、`payload-goble-base.json`、`payload-svcs.json`、`login-codelogin.txt`、`ban-response.txt`、`appeal-20001.txt`、`cs-samples.txt`、`cs-oracle.txt`、`cs-oracle.json`、`cs-formula.txt`、`keys-soulpower.txt`、`jni-tables.txt`、`register-response.json`、`collect-crypto-vectors.txt`、`soulcrypt-h-vectors.txt`、`payload-goble-base-from-cipher.json`。

## 未闭合

`Hi.bth()` 开启后的 `at` 变换（宿主 `libGTNetwork.so`，字符串加密）、`cs` 的真机样本 `[12..15]` 对应的 `sb3` 入参（构造已由 12.4.1 给出，4 条样本的穷举排除见 12.4.3）、`smb` 其余选路分支的设备样本、与真实指纹抓包的对拍、申诉 `linkGet` 报文、Virbox/VMP 内部实现。详见 [07](docs/07-附录-索引.md)、[12.4.1](docs/12-frida实证与cs结构.md) 与 [13.6](docs/13-指纹体加密.md)。

## 复现环境

- 静态：jadx 1.5.6、apktool、LLVM 工具链、IDA + capstone
- 真机：OnePlus PLQ110 / Android 17 / KernelSU，`adb exec-out su -c "dd if=/proc/<pid>/mem …"` 零注入取证
- 模拟器：MuMu（x86_64 / Android 15）+ `frida-server 16.7.19`，注意 **server 必须在 App 启动后再起，单会话 <30s**
