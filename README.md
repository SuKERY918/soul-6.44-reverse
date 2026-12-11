# Soul 6.44.5 逆向：设备信息采集 / 请求签名 / 封控链路

对 `cn.soulapp.android` **6.44.5（versionCode 26112404）** 的逆向记录：五路设备信息采集、四条外发通道的密码学、`cs`/`sign` 签名体系、以及由服务端驱动的封禁—申诉闭环。

**版本口径**：样本 APK 与静态反编译源是 **6.44.5**；`evidence/`、docs/10、docs/11 的动态抓包与内存取证来自 **6.44.0** 真机（两版本 `versionCode` 相同、`libsoulpower.so` size/`e_entry`/phdr 相同）。凡与 [23 核验与修订总表](docs/23-核验与修订总表.md) 冲突的旧结论，一律以 23 章为准。

分析方式：**静态反编译（jadx）+ native 内存取证（root 直读 `/proc/pid/mem`，零注入）+ 真机抓包（堆内明文）+ 模拟器 Frida 16.7.19 动态验证**。

> 前置项目：[soul-protocol-reverse](https://github.com/SuKERY918/soul-protocol-reverse)（6.37 的 cs 骨架与 native 战法）。本仓库是 6.44 系的全量版本，并修正了其中 PERM2 的取位表。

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

克隆后 `git lfs pull` 拉取实体文件，按上表 SHA-256 校验（`.gitattributes` 已把 `samples/*.apk` 标为 LFS；仓库不直接提交 APK 实体）。6.44.0 → 6.44.5 的类名再锚定见 [14 章](docs/14-6.44.5类映射与再锚定.md)。

---

## 结论速览

| 项 | 结论 |
|---|---|
| 采集规模（6.44.5 实测） | `extra_data` 62 键、`device_info.dev` 69 键、`frigerprint` 43 键、指纹体 15 字段（6.44.0 基线为 132 / 55 / 91）；字段语义见 [02 章](docs/02-字段总表.md) |
| 采集通道 | `POST https://data-collector.soulapp.cn/api/risk_data/report?sdkv=2.2.46.024`，体 = `gzip(Base64(AES-128-CBC-PKCS5(json)))` |
| 指纹通道 | `POST https://fingerprint.soulapp.cn/fingerprint/androidUpload?pv=2.0.26.81.18&model=…`，体 = `Base64(AES-128-CBC(PKCS7, key="!n.2q6q6krWF7_WE", iv="6a54475536776e79", json + 四个 native 字段))`，`h` **不是恒等**（见 [13 章](docs/13-指纹体加密.md)） |
| 主 App 签名 | REST 头 `cs` = 18 字节 / 36 hex。可离线预测其中 **12 字节**（`[2..9]`+`[12..15]`）：6.44.5 harness 3/3、6.44.0 oracle 22/22；`[1]`/`[10..11]`/`[16]` 是观测注入项（语义见 23 §23.2.1/§23.11）；6.44.0 真机 4 样本 `[12..15]` 残差未闭合（缺 Q），6.44.5 POST 已动态 18/18 闭合（Q 含 FormBody，23 §23.14）。详见 [23 §23.3](docs/23-核验与修订总表.md) |
| 采集签名 | 头 `sign` = `Base64(DES-ECB-PKCS5(appid + "-" + ms, key="soulapp1"))` |
| 密钥 | AES key `L8rFMb79q.-mCZsi` / iv `aTACefKpu2Z-im-i`；DES 明文 `soulapp123!@#`（有效 8 字节 `soulapp1`）；埋点 DES `soulapp123!@#`、CIK `scoiuklapp!@#`、IM `123!@#zaqXSWqwer` / `123zaqwsx` |
| 封控 | 客户端不做判定：仅按 `loginFailInfo.rejectCode`（10003 封禁 / 10005 跳 H5 / 10006 注销挽留）+ `promptWay`（POPUP / OPEN_URL）展示；HTTP 10100 + `NEED_YD_SILDER` 触发网易易盾滑块 |
| native 保护 | `libsoulpower` / `libIncite` / `libGTNetwork` 均 **Virbox Protector**（`.note` 明文 `roteVirbox Protector`），代码运行期解密进匿名 BSS；地址级结论依赖未入库镜像，标 UNVERIFIED（[05](docs/05-native分析.md)、[16](docs/16-native-runtime-reverse.md)） |
| 反注入 | `cENV` 库启动即扫 `/proc/self/maps`，任何 frida 注入都会在数十秒内杀进程；可行路径只有 root 直读内存或在启动后短暂 attach |

### `cs` 最终公式（18 字节，12 字节可离线预测）

```
cs = 02 | counter | m1p1[8] | salt2[2] | m2[4] | aa | counter ^ 0x23
       [0]   [1]      [2..9]    [10..11]  [12..15] [16]     [17]

m1     = md5(H + "SoulPowerful")[:4]
w      = "%08x" % ts_sec                 # ts_sec = int(at, 16) // 1000，at 为毫秒 hex
xs     = "".join(w[i] for i in PERM1)    # PERM1 = "42765183" → 取位 [3,1,6,5,4,0,7,2]
p1     = bytes.fromhex(xs)               # 8 个 hex 字符直接按 4 字节写，无 bswap32
m2     = md5(Q + xs2 + "kG@yGB9")[:4]    # PERM2 = "25387164" → 取位 [1,4,2,7,6,0,5,3]
                                         #   xs2 = PERM2 取位后的 8 个 hex 字符
Q      = path + ("?" + 按参数名升序的 k=v&…，值已 URL 解码；旧称 sb3)
H      = 排序后 tk/di/sdi/aid/av/at/User-Agent 的非空值直接拼接（旧称 sb2）
```

- **可预测**：`[2..9]`（m1/p1 交错）、`[12..15]`（m2），共 12 字节。
- **注入/观测**：`[1]` counter（语义=环境/状态检测位图 `libsoulpower+0x518BD8`，真机 0xAD/0xAF 的差异由 bit1 分支解释，见 [23](docs/23-核验与修订总表.md) §23.11.2）、`[10..11]` salt2（`[10]` = `libIncite+0x804500` 的 byte0 状态位图，byte1 是标志位；`[11]` = `(D<<4)|(v50&0xF)`（v50 为参数校验 XOR 位掩码，真机低 nibble=7，见 23 §23.13）；写者链见 23 §23.11.1）、`[16]` `InfoGather.aa`（0x11/0x33/0x77）。
- **推导**：`[17] = counter ^ 0x23`。

`tools/cs_spec.py` 实现该算法（`salt2`/`aa` 为显式必填参数，缺省直接报错）；
`tools/verify_cs_oracle.py` 只断言 12 个可预测字节（22/22）；
`tools/verify_cs_device.py` 对 6.44.0 四样本默认非零退出并打印 `[12..15]` 残差。

---

## 目录

| 文档 | 内容 |
|---|---|
| [01 采集体系](docs/01-采集体系.md) | 三层架构、启动链、状态位 `0x11→0x33→0x77`、`GatherSession` 空实现坑 |
| [02 字段总表](docs/02-字段总表.md) | 五载体字段语义与 6.44.5 重锚定（62/69/43/15） |
| [03 上报协议](docs/03-上报协议.md) | 四条通道的请求/响应、信封三族、成功码 `1100` |
| [04 签名算法](docs/04-签名算法.md) | 八处签名入口、`cs` 的 Java 构造、`at` 混淆、真机复算 |
| [05 native 分析](docs/05-native分析.md) | Virbox 结构、自研 loader 字符串、熵图、解密段布局、动态取证方案（含 UNVERIFIED 标注） |
| [06 封控链路](docs/06-封控链路.md) | 账号端点表、`rejectCode`/`promptWay`、易盾接入、信号分级 |
| [07 附录·索引](docs/07-附录-索引.md) | 文档/类/工具/证据索引、复现命令、证据分级 |
| [08 密钥与常量实证](docs/08-密钥与常量实证.md) | 12 项密钥的来源、扫描结果、`getDESV2Key` 静态解 |
| [09 复现清单与缺口](docs/09-复现清单与缺口.md) | 逐请求可复现性、缺口与前置条件、判定链自检、六个坑 |
| [10 动态验证](docs/10-动态验证.md) | 真机内存取证、明文载荷、真实请求、`cs` 逐字节复算 |
| [11 真机登录与封禁实证](docs/11-真机登录与封禁实证.md) | 移动一键登录报文、易盾滑块、`codeLogin`、10003 封禁弹窗原文、申诉 20001 |
| [12 frida 实证与 cs 结构](docs/12-frida实证与cs结构.md) | AES/DES 逐字节验证、`cs` 预言机差分、12 字节可预测口径与 PERM2 更正 |
| [13 指纹体加密](docs/13-指纹体加密.md) | `SoulCrypt.h/g` 反编译、四个 native 字段、AES key/iv、真机 harness 端到端复算 |
| [14 6.44.5 类映射与再锚定](docs/14-6.44.5类映射与再锚定.md) | 6.44.0→6.44.5 的类名对照、按行为找类的命令、native 侧一致性 |
| [15 设备环境检测与采集面矩阵](docs/15-设备环境检测与采集面矩阵.md) | 检测入口/结果字段/Manifest/三方 SDK 四张矩阵、`nib` 与 `is_have_hm` 语义更正、缺口优先级 |
| [16 native runtime reverse](docs/16-native-runtime-reverse.md) | 6.44.5 原生层运行时逆向（地址级结论 UNVERIFIED） |
| [17 native Hi 注册链与 btk 密钥](docs/17-native-Hi注册链与btk密钥.md) | `Hi.bth`/`Hi.btk` 的 JNI 注册与密钥链 |
| [18 libIncite native 层](docs/18-libIncite-native层.md) | libIncite 真实 JNI 表、函数分组、反注入清单 |
| [19 soulpower JNI 与指纹域](docs/19-soulpower-JNI与指纹域.md) | JNI 表 7 组 67 条、`EnvDetection`/`ImEncryptUtils`/`SoulCrypt`/`Authentication` 逐函数 |
| [20 IM 加密层](docs/20-IM加密层.md) | `ImEncryptUtils` 与 `genImSign` |
| [21 GT 层语义](docs/21-GT层语义.md) | `libGTNetwork`：`start`/`initNative` 的真实语义 |
| [22 auth / GT / nativeIp](docs/22-auth-gt-nativeip.md) | `Authentication` 设备号、GT SDK 分支采集、`nativeIp` 解密页 |
| [23 核验与修订总表](docs/23-核验与修订总表.md) | 2026-12-10 全量交叉核验结论；与旧章冲突处以此为准 |
| [附录 A 字段明细](docs/appendix-A-fields.md) | 6.44.0 基线 408 条 `put(key, expr)` 机器提取（6.44.5 重生成需未入库 jadx 源） |

## 工具

一键自检（推荐首先执行）：

```bash
python -m pip install -r requirements.txt
python tools/run_selftests.py          # 全量离线自检，有 FAIL 时非零退出
```

```text
tools/run_selftests.py          统一离线自检入口（PASS/SKIP/FAIL 汇总）
tools/cs_spec.py                cs 生成/校验（gen_cs；selftest、rest、diff）
tools/verify_cs_oracle.py       22 组 oracle 回归（只断言 12 个可预测字节）
tools/verify_cs_device.py       6.44.0 四样本结构回归（[12..15] 残差已知，默认非零）
tools/verify_cs_native_6445.py  6.44.5 真机样本逐字节比对（8/8 PASS，含 2026-12-11 POST 动态样本）
tools/scan_cs_writers.py        cs 各字节写入点扫描（对运行期镜像复跑 §23.11）
tools/native_scan/              root 读进程内存定位签名 Q / cs（nativescan + memdump，不注入）
tools/collect_crypto.py         采集通道 sign / AES / 端到端 verify
tools/soulcrypt_fp.py           指纹体 g/h：构造、加密、解密（selftest 4/4）
tools/known_keys.py             4 组 DES 密钥往返与围栏 sign 断言
tools/gen_evidence_login.py     生成/校验 evidence/ 4 份 6.44.0 证据（--check）
tools/check_report.py           README/docs 表格列数、相对链接、路径引用检查
tools/check_anchors.py          docs 源码锚点 file:line 与 jadx 树逐行对账（需 _work/jadx/sources）
tools/test_check_anchors.py     锚点解析规则夹具回归（20 项断言，纯离线）
tools/apk_manifest.py           解析 APK 内二进制 AndroidManifest（--selftest 断言 docs/15 §15.3.3）
tools/jadx_build.py             一键反编译 samples/Soul_6.44.5.apk → _work/jadx/sources + build.json
tools/cs_oracle_from_evidence.py 由 evidence/cs-oracle.txt 重建 cs-oracle.json
tools/keys.py                   jadx 源逐类 put 键提取（--src/--out）
tools/extract_puts.py           抽取 put(k, v)（--src/--out）
tools/gen_fields.py             生成字段附录（--src/--out，默认 stdout）
tools/dexstrings.py             解析 dex string_ids 导出字符串表
tools/entropy.py                4KB 块熵图
tools/arm64_xref.py             ARM64 adrp+add/ldr 引用扫描
tools/relocs.py                 .rela.dyn 扫描（--so 指磁盘 .so）
tools/sym_at.py                 ELF 指定偏移解析符号
tools/jni_scan.py               扫 `ldr #0x6b8` 定位 RegisterNatives
tools/jnitab.py / jnitab2.py    解析 JNINativeMethod 表
tools/mkelf_gen.py              把 dump 镜像包成 ET_DYN
tools/mem_dump.py               adb root 直读 /proc/pid/mem（需设备）
tools/fr_probe.py               Frida spawn 探测（需设备）
tools/native_harness/           dump → 镜像拼装 → 设备内直接执行 libsoulpower
```

另有 42 个 `_*.py` 一次性逆向分析脚本（需未入库 dump/设备，默认不在自检中运行），
性质与运行前置见 [tools/README.md](tools/README.md)。

## 复现状态

| 类别 | 内容 |
|---|---|
| ✅ 离线可复算 | `cs` 12 字节公式（harness 3/3 + oracle 22/22 回归）、SoulCrypt 指纹体 AES、DES 密钥表与围栏 `sign`、采集通道 sign/AES 向量、证据文件与内置内容对拍、JNI 表 7 组 67 条计数、README/docs 引用一致性、docs 源码锚点逐行对账（299 条 0 异常） |
| 📱 需设备 | frida 动态验证（`fr_probe.py`）、真机内存 dump（`mem_dump.py`）、6.44.5 真机补齐 `cs` 全字节/`[10..11]`、登录/封禁/申诉的新抓包（docs/11 §11.9） |
| 💾 需未入库镜像/源 | `libsoulpower` 6.44.5 解密镜像（native_harness 全链路、`relocs.py`/`jni_scan`/`sym_at` 地址级复核、`[10..11]` 语义）、磁盘 `libsoulpower.so`、`dyn/` 抓包（`verify_collect_body.py`）、6.44.0 jadx 全量源（`keys`/`extract_puts`/`gen_fields` 6.44.0 口径重生成） |
| ❓ UNVERIFIED | `cs` 的 `[1]`/`[10..11]`/`[16]` 语义与取值来源；`[10]` 与 `aa` 同值机制；6.44.0 四样本 `[12..15]` 残差（缺 Q/pageId）；harness 三向量 `[10..11]` 与真机/oracle 的矛盾；native 地址级结论（05、16–22）；`aa` 与 `nib` 状态字（`0x7FB518`）关系 |

## 快速开始

```bash
git lfs pull                            # 拉取 samples/Soul_6.44.5.apk 实体
python -m pip install -r requirements.txt
python tools/run_selftests.py          # 期望：PASS/SKIP 汇总且退出码 0
```

单项：

```bash
python tools/cs_spec.py selftest
python tools/verify_cs_oracle.py                  # 22/22
python tools/verify_cs_device.py --allow-known-residual
python tools/soulcrypt_fp.py selftest             # 4/4
python tools/collect_crypto.py verify
python tools/known_keys.py                        # 7/7
python tools/check_report.py
python tools/test_check_anchors.py               # 锚点解析规则夹具 20 项，不依赖 jadx 树
python tools/apk_manifest.py --selftest          # Manifest 11 项断言，需 samples/*.apk
python tools/check_anchors.py                    # 需 _work/jadx/sources，缺则按 SKIP 退出
```

缺未入库输入（dump/抓包/设备）时脚本打印明确错误并 `exit 2`，自检按 SKIP 计入，不视为失败。
CI 见 `.github/workflows/selftest.yml`：push/PR 跑上面的离线部分；手动触发会拉 LFS 样本、装 jadx 重编 6.44.5 树并全量对账锚点。

## 证据

`evidence/` 下为真机实测原文（已脱敏），共 20 个文件：

- 请求/响应原文：`request-risk-data.txt`、`request-bundlepatches.txt`、`login-codelogin.txt`、`ban-response.txt`、`appeal-20001.txt`、`register-response.json`
- 解密载荷：`payload-goble-base.json`、`payload-goble-base-from-cipher.json`、`payload-svcs.json`
- `cs`：`cs-samples.txt`、`cs-oracle.txt`、`cs-oracle.json`、`cs-formula.txt`、`cs-native-6445.txt`、`cs-post-form-6445.txt`
- 密钥/加密向量：`keys-soulpower.txt`、`collect-crypto-vectors.txt`、`soulcrypt-h-vectors.txt`
- JNI：`jni-tables.txt`

## 未闭合

以 [23 §23.3.4](docs/23-核验与修订总表.md) 为准：

1. 6.44.0 真机 4 样本 `[12..15]` 复现：缺运行时 Q（`pageId` 未进抓包）与 `bi` 确切内容；6.44.5 两条 2026-12-10 历史 POST 样本的 body 未留档，不可逐字节复现（机制见 23 §23.14）。
2. 6.44.5 harness 三向量 `[10..11]` 与真机/oracle 矛盾：harness 把 `0x51A418` 相关函数固定返回 `0x42`，与真机取值路径不同，需重做打桩。
3. native 地址级结论（05、16–22）待入库镜像全量复核；6.44.0 native 侧无镜像。

后续补证路径与优先级见 [23 §23.6](docs/23-核验与修订总表.md)；docs/11 §11.9 另有三项人工验证未闭合（易盾滑块自动定位、一键登录取号、申诉接口 GC 过快）。

## 复现环境

- Python ≥ 3.10（本机 3.14），依赖见 `requirements.txt`：pycryptodome、capstone、pyelftools、requests、frida
- 静态：jadx 1.5.6、apktool、LLVM 工具链、IDA + capstone（可选，用于 native 地址级复核）
- 真机（6.44.0 动态证据来源）：OnePlus PLQ110 / Android 17 / KernelSU，`adb exec-out su -c "dd if=/proc/<pid>/mem …"` 零注入取证
- 模拟器：MuMu（x86_64 / Android 15）+ `frida-server 16.7.19`，注意 **server 必须在 App 启动后再起，单会话 <30s**
