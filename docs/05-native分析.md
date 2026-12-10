# 05 native 层分析

## 5.1 结论先行

`libsoulpower.so` 是 **Virbox Protector（深盾/深信服商业加固）** 的产物，不是"被反编译重建"，也不是 Soul 自研壳：

1. `.note` 段的名字在 `0x1e72e0` 明文写着 `roteVirbox Protector`（前 4 字节是 note 头长度），`libIncite.so` 在 `0x6538` 有一份**字节完全相同**的 note → 同一家加固、同一套策略。
2. `.dynsym` 里的 `sub_202BCD` 一类名字是 Virbox 的"符号虚拟化"命名：4729 条符号 = `STT_FUNC` 4416 + `STT_OBJECT` 311 + `NOTYPE` 2；有地址的 4416 条 = FUNC 4119 + OBJECT 297，另有 297 条 FUNC 是 `st_shndx=0` 的未定义导入；磁盘上 `st_size==0x20` 的 FUNC 只有 **78** 条，且多为真实 OpenSSL 符号名（`OPENSSL_cpuid_setup 0x1e21b8/448`、`BF_set_key 0x1c9c78/416`、`X509_VERIFY_PARAM_free 0x1c2658/136` 等）。旧记「4416 有地址 = 4118 条 0x20 定长 thunk + 298 条数据符号」的**条数**与磁盘定义符号（4119 FUNC + 297 OBJECT）基本吻合，但「长度恒 0x20、`bl` 全部指向 `0x37370`」是运行期 IDA 视图口径（`thunks.csv`/`thunk_slots.md` 未入库），磁盘 `st_size` 分布不支持该描述，该细节标 **UNVERIFIED**。
3. `PLTRELSZ=0`、导出函数一律 `br x16` 跳 `.data/.bss` 的 GOT 槽，是 Virbox 的 IAT 重定向；早期版本把 `fixup_get_addr_map`、`self dl_iterate_phdr`、`/proc/self/maps` 这些字符串记成"自研链接器"，实为 Virbox loader。
4. `DT_INIT`/`init_array` 指向 0x70000（高熵区），构造函数加密，代码在运行期解密后回填 GOT；`.dynsym` 里 `Java_*` 数量为 **0**，只有 `JNI_OnLoad`，且它的 `st_value` 落在文件之外（BSS），说明连入口都是运行期生成的。
5. 明文搜不到任何业务常量（`42765183`、`kG@yGB9`、`SoulPowerful`、IM 三把 DES key 全部 0 命中）。

因此 **native 签名无法纯静态还原**，静态只能给出"结构 + 原语 + 入口"，常量与置换表必须动态取。真正属于 Soul 自研的是 `libscs.so`（SVMP 编译器产物，见 5.7）。

更细的取证（符号表、thunk→GOT 槽、两库逐段对照）见 `analysis/native_libsoulpower.md`；原配套的 `thunks.csv`（4416 行）与 `thunk_slots.md`（4118 行）位于 analysis/ 下但未入库，相关口径见 §5.1 第 2 条并标 UNVERIFIED。

> 复现状态：UNVERIFIED（缺 `_work/dump/soulpower_image.bin`、`thunks.csv`、`thunk_slots.md`；`tools/native_harness/` 下的脚本亦未入库）。§5.2–§5.5 的 ELF 元数据可由磁盘 `_work/apk_libs/libsoulpower.so` 复核；§5.8 的镜像取证与 §5.1 第 2 条的运行期 thunk 视图无法复核。

## 5.2 ELF 结构

文件 2,309,736 字节，10 个 program header：

| 段 | offset | vaddr | filesz | memsz | 权限 |
|---|---|---|---|---|---|
| LOAD #1 | 0x0 | 0x0 | 0x204270 | **0x4e4680** | R E |
| LOAD #2 | 0x204680 | 0x4e8680 | 0x2c4d8 | 同 | RW |
| LOAD #3 | 0x230b58 | 0x518b58 | 0x18c0 | 0x9a20 | RW |
| LOAD #4 | 0x232418 | 0x526418 | 0xa68 | 同 | RW |
| LOAD #5 | 0x232e80 | 0x52ae80 | 0x830 | 同 | RW |
| DYNAMIC | 0x2334a0 | 0x52b4a0 | — | — | RW |
| NOTE | 0x1e72d8 | — | — | — | — |

- **可执行 BSS 比文件大 2.9MB**（0x204270 → 0x4e4680）：这块是运行时解密代码的落脚点，也是 6.37 时代"匿名 RX 段"的 64 位版本。
- 入口 `e_entry = 0x18aa90`。
- 动态段：`SYMTAB=0x1e7af8`、`STRTAB=0x1a740`（大小 0x172e4）、`RELA=0xee8`（0x5fa0，仅 0x136 条 `RELACOUNT` 有效）、`PLTGOT=0x510150`、`GNU_HASH=0x17e6f0`、`VERSYM=0x1ce3b0`、`INIT=0x34240`、`FINI=0x2a46e0`、`INIT_ARRAY=0x50f468`（3 项）、`FINI_ARRAY=0x50f458`（2 项）、`FLAGS=BIND_NOW`。
- section header 与 program header **互相矛盾**（`.dynstr` 会落进 `.text`），这是加固器改写节表的典型副作用，分析一律以 phdr 为准。

## 5.3 控制流保护

### 导出函数 = thunk

```asm
stp x29, x30, [sp, #-0x10]!
stp x0, x1, [sp, #-0x10]!
bl  0x37370
ldp x0, x1, [sp], #0x10
ldp x29, x30, [sp], #0x10
adrp x16, 0x440000
add  x16, x16, #0xf10
br   x16
```

目标槽分布在 `0x4055bc`、`0x40e964`、`0x440f10`、0x477300、`0x4b5de8`、`0x4b8b14` 等，全在 `.data/.bss`。槽位初值为 0，运行时由"链接器"填真地址。

### 调度器也是花指令

- `0x37370` 只有一条 `b 0x191fe8`。
- `DT_INIT 0x34240` 只有一条 `b 0x1e5748`。
- `0x1e5748` / `0x191fe8` 起是 `and x7,x7,x7`、`stp x7,x30`、`sub x0,#0x3b` 紧跟 `add x0,#0x3b`、`ldr w0,#imm`、`adr` 交错的花指令流。IDA 的线性反汇编会得到大段 `DCW`，这是"反编译失败"的根因。

### Virbox loader 证据

0x1c4ff5–0x1c5235 的字符串是最直接的证据：

```text
f_gstrcmp
error: symbol not found: %s
error: special e_phoff found at %s
%s(%x)->%s: %p-%p
%s was remove because of no symtab
getauxval not found!!!
Found "%s" at %s(%s) with version matched
Found symbol "%s" at %p with version not matched
Found "%s" by dlsym
self dl_iterate_phdr
/proc/self/maps
/dev/
/linker
fixup_get_addr_map: %p
speical function: %s at %p
[%s] check version: %s(%x), expected version: %s(%x)
```

`dl_iterate_phdr` + `/proc/self/maps` 定位自身基址，按 `VERSYM` 校验版本，找不到就走 `dlsym`。这解释了为什么 `PLTRELSZ=0` 也能调用 libc。

## 5.4 加密区与入口

逐 4KB 块熵（>7.5 判密文）：

| 区间 | 熵 | 判定 |
|---|---|---|
| 0x0–0x31000 | 5.15 | 明文（ELF 头、公共代码） |
| 0x37000–0x106000 | 7.95 | 密文 |
| 0x108000–0x172000 | 7.93 | 密文 |
| 0x173000–0x17a000 | 7.51 | 密文 |
| 0x182000–0x186000 | 7.83 | 密文 |
| 0x1e2000–0x233e68 | 1.89 | 明文（含 .dynsym/.dynstr 零填充） |

`init_array` 三个槽（0x50f468/0x50f470/0x50f478）原始值都是 `0x70000`，其中第二槽被 `RELA` 重定位成 `0x1e21b8`（符号表声称是 `OPENSSL_cpuid_setup`，实际是一串 thunk）——**重定位表本身也被伪造**，用来诱导分析者。

## 5.5 能力面：导入符号

0x1be00–0x1c600 是一张导入名表，覆盖：

- 摘要/对称：`MD5_Init/Update/Final`、`DES_ecb_encrypt`、`DES_set_key_unchecked`、`AES_set_encrypt_key`、`AES_cbc_encrypt`、`AES_ecb_encrypt`、`AES_encrypt`、`AES_decrypt`、`aes_v8_*`
- 非对称：`RSA_public_encrypt`、`EC_KEY_*`、`ECDH_compute_key`、`RAND_bytes`
- 系统/反调试：`ptrace`、`dl_iterate_phdr`、`getauxval`、`__system_property_find`、`system`、`fopen`、`fgets`、`strtok`、`getenv`、`getuid`、`statfs`、`socket`、`sendmsg`、`recvmsg`

`ptrace` + `socket` 的组合说明 native 侧自带反调试与网络探测，跑动态脚本时要注意先处理反调试（`frida` 默认会被 `ptrace(PTRACE_TRACEME)` 干扰）。

## 5.6 `libIncite.so`：采集域的域名提供者

`cn.soulapp.android.Incite.EnvDetection` 的所有 native 方法由 `libIncite.so` 提供，加载路径：

```java
// a00.n.b()
if (s.f() && !p.a().equals(Constant.SOUL_PACKAGE_NAME)) return false;  // 进程/包名校验
System.loadLibrary("Incite");
```

`EnvDetection` 的 JNI 面：`nativeAb()`、`nativeAc(ctx,int)`、`nativeAd(ctx,str,str2)`、`nativeAe(ctx,int)`、`nativeAg(str)`（开关：`java_applist`/`java_tee_data`/`java_proc_version`）、`nativeAt(str)`、`nativeBb()`、`nativeGetGbHost()`、`nativeInit(int)`、`nativeIp(ctx,str,int)`、`bssNative()`。其中 `nativeGetGbHost()` 返回采集域（`data-collector.soulapp.cn` 一类），`gfh(int)` 返回指纹域（`fingerprint.soulapp.cn`）——**域名不在 dex 里，改域名必须动 native**。

> 注：`docs/15` §15.7 的旧勘误「`docs/05:119` 把 EnvDetection 的 JNI 面归到 libsoulpower」已失效——当前该行明确写"由 `libIncite.so` 提供"，旧行号对应 6.44.0 旧版本文。本条结论与 `evidence/jni-tables.txt`、`docs/16` §2 一致。

## 5.7 `libscs.so`（65,480 B）

独立密码库，导出 `AES128_CBC_encrypt_buffer`/`AES128_CBC_decrypt_buffer`、`KeyExpansion`、`Cipher`、`InvCipher`、`AddRoundKey`、`external_aes_sbox`/`rsbox`/`Rcon`、`genmd5`、`thv3sign`，符号名形如 `O0O0O0O01`，还有 `.scscscscscsc…` 混淆段。`thv3sign` 说明它是第三方（火山/字节）签名库的裁剪版，Soul 侧只当工具用。

## 5.8 动态取证方案（2026-12-02 真机已执行，结果见 10 章）

设备：OnePlus PLQ110 / Android 17 / arm64 / KernelSU root。实际路线与预期不同：

1. **frida 注入在 6.44 上不可用**：`spawn` 与 `attach` 都被 `cENV`（启动时读 `/proc/self/maps`，日志 `remote_process: bootstart constructor called` → `P-01 merged read`）在 1 分钟内杀进程；连"空脚本 attach"也会触发。重打包塞 gadget 同样会被 maps 扫描发现。
2. **进程外读内存才是正解**：root 下对 `[anon:.bss]` 可执行段与 `[anon:dalvik*]` 直接 `dd if=/proc/<pid>/mem`，全程不注入。本机拿到两段解密代码（`0x262000`+`0x7d000`），拼成 `soulpower_image.bin` 后 IDA 反编译出 `h`/`getDESV2Key`/`getUserIdKey`。
3. **堆里就是明文**：`[anon:dalvik-main space]` 里直接躺着未加密的采集 JSON（8,232 B）、完整请求头与响应，省掉了 MITM 与 TLS pinning 问题。
4. **拼 ELF 的两个硬坑**：① 镜像必须从 **vaddr 0** 开始铺满 `0..0x4e5000`，只填 BSS 段会让 IDA 在全零处报 `UDF #0`；② 6.37 的 `p_offset` 照抄 0x1000 会整体错位 0xFAC（6.37 教训），必须按 dump 实际起点改。

> 复现状态：UNVERIFIED（缺 `_work/dump/soulpower_image.bin`；上述两段解密代码与拼接镜像无法在仓库内复核，见文首复现状态）。

## 5.9 第三方 SDK 清单（与采集/封控相关）

| 库/包 | 归属 | 作用 |
|---|---|---|
| `libsoulpower.so` | Soul 自研 | cs/sign、AES/DES 密钥、EnvDetection 之外的 native 检测 |
| `libIncite.so` + `cn.soulapp.android.Incite.EnvDetection` | Soul 自研（包名借壳阿里 Incite） | 采集域名、`java_applist`/`java_tee_data` 开关、IP 探测 |
| `libGTNetwork.so` + `cn.soulapp.android.ghost.Hi` | Soul 自研 | `at` 头时间混淆（`bth(long,String)`） |
| `libscs.so` | 第三方裁剪 | AES/MD5/`thv3sign` |
| `libsmsdk.so` + `com.ishumei.smantifraud` | 数美 | 设备指纹 `smid`、`notCollect` 开关、`sMDeviceId` |
| `libysdsdk.so` + `com.netease.nis.captcha` | 网易易盾 | 行为验证码（滑块/无感） |
| `libmsaoaidsec.so` / `libmsaoaidauth.so` | MSA | OAID 获取与鉴权 |
| `libAPSE_7.0.1.so` | 支付宝安全 | 环境检测（`APSE`） |
| `libtoyger.so` + `assets/toyger.face.dat` | 支付宝 zoloz | 人脸/活体 |
| `libdexvmp.so`（`com.fort.andJni.JniLib*`） | 梆梆 | dex VMP，jadx 437 个类反编译失败的根因 |
| `libzxprotect.so` | 加固 | 应用保护 |
| `libumeng-spy.so`、`liblocSDK8b.so` | 友盟/百度定位 | 统计与定位（`loc` 字段来源） |
| `libsoul-analytics.so` | Soul 自研 | 埋点 DES/CIK key（**未加壳，明文可读**） |
| `libim-lib.so` | Soul 自研 | IM 帧 DES（**未加壳，明文 key 可读**） |

### 5.9.1 未加壳的反例：`libsoul-analytics.so` 与 `libim-lib.so`

同一套产品里，`libsoulpower.so` 被 Virbox 加固 + 页级加密，而这两条旁路 so 完全没加壳，可以直接读到密钥：

- `libsoul-analytics.so`（33,784 B）只有 3 个 JNI 导出，每个都是"构造 13 字节 libc++ 短字符串 → `JNIEnv+0x538` 即 `NewStringUTF`"，字符串分别是 `soulapp123!@#`（`0x1972`）与 `scoiuklapp!@#`（`0x1aa2`）；
- `libim-lib.so`（50,752 B）导出 `EncryptUtils` 的 4 个方法，明文常量 `123!@#zaqXSWqwer`（`0x27b2`）、`123zaqwsx`（`0x2a35`）、`DES/ECB/PKCS5Padding`（`0x3352`）、`im.soulapp.cn`（`0x33e6`）；
- 两者的 `.dynsym` 都是真实符号，没有 thunk、没有 `PLTRELSZ=0`。

对 `libsoulpower.so` 的补充：`.dynsym` 里 `Java_*` 符号数为 **0**，只有 `JNI_OnLoad`（`0x2b5408`，1512 字节），而这个地址落在可执行 BSS（`0x204270–0x4e4680`）而不是文件数据区——**连 `JNI_OnLoad` 都是运行期填进去的**，在 IDA 里跟这个符号只会看到空内存。`libIncite.so`（`filesz 0x29b270 / memsz 0x7c76e0`，`JNI_OnLoad` 在 `0x372bc8`，note 在 `0x6538`）与 `libGTNetwork.so`（`filesz 0x6f270 / memsz 0xf47f0`，`JNI_OnLoad` 在 `0xbf080`，note 在 `0x52708`）是同一家 Virbox 加固，三者的 `Java_*` 导出数都是 0。所以"找 `Java_..._SoulPowerful_l` 下断点"这条路在 6.44 无效，必须按 thunk → GOT 槽 → 解密后代码的顺序追。

逐字节证据与可复算脚本见 `08-密钥与常量实证.md`。

`libsoulpower.so` 的解密段已在真机 dump 出来并反编译（`SoulCrypt.g` @0x395c58、`SoulPowerful.h` @0x38515c、`getDESV2Key` @0x397380 等），指纹体算法完全闭合：AES-128-CBC/PKCS7 + 四个 native 字段，见 [13 章](13-指纹体加密.md)；复现 harness 原在 `tools/native_harness/`（未入库，标 UNVERIFIED，见文首复现状态）。

`AndroidManifest` 里还申请了 `READ_PHONE_STATE`、`READ_LOGS`、`GET_TASKS`、`QUERY_ALL_PACKAGES`、`LOCAL_MAC_ADDRESS`、`GET_SIGNATURES`、`READ_CONTACTS` 等——采集能力与权限声明是匹配的，但 `a00.k` 已经把 IMEI/MEID/IMSI 系列**阉割成空串**（只打日志），说明 6.44 在合规压力下做了减法，真正的设备号靠 `android_id + smid + oaid + 指纹上报返回的 sdi`。

## 修订记录（2026-12-10）

1. §5.1 第 2 条：按磁盘 `.dynsym` 实测重写——4729 条符号（FUNC 4416 / OBJECT 311 / NOTYPE 2），有地址 4416 条（FUNC 4119 + OBJECT 297），`st_size==0x20` 的 FUNC 仅 78 条且多为真实 OpenSSL 符号名；旧「4118 条 0x20 定长 thunk / 298 条数据符号」条数与磁盘定义符号基本吻合，但「长度恒 0x20、bl 全指 0x37370」属运行期 IDA 视图口径，标 UNVERIFIED（`thunks.csv`、`thunk_slots.md` 未入库）。
2. §5.1 末段：删除对未入库的 `thunks.csv`、`thunk_slots.md` 的引用，改为注明未入库；新增文首复现状态（缺 `_work/dump/soulpower_image.bin`、`tools/native_harness/` 脚本）。
3. §5.6：新增注，说明 `docs/15` §15.7 针对 `docs/05:119` 的旧勘误（把 EnvDetection JNI 面归到 libsoulpower）已失效，当前行明确写 `libIncite.so`。
4. §5.8：补复现状态 UNVERIFIED（真机 dump 的两段解密代码与拼接镜像无法复核）；§5.9 末尾 harness 引用标注未入库。

