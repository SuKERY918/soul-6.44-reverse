# 22 · Authentication 设备号 / GT SDK 分支采集 / nativeIp 解密页

本文闭合 docs/16 剩余三项:凡出现「文件偏移」均为模块内偏移(镜像首字节 = 段基址),运行时地址 = 模块基址 + 偏移。

| 库 | 镜像 | base |
|---|---|---|
| libsoulpower.so | `_work/dump/soulpower_image.bin` 5423104 B | 0x75A0CC3000 |
| libIncite.so | `_work/inc2.bin` 8445952 B(2026-12-09 运行时重 dump) | 0x74107CE000 |
| libGTNetwork.so | `_work/gt2.bin` 1032192 B(同次) | 0x740E2C4000 |

> 复现状态：UNVERIFIED（缺 `_work/dump/soulpower_image.bin`、`_work/inc2.bin`、`_work/gt2.bin`）。本章地址级/反汇编结论均来自这三份运行时镜像，仓库内已不存在；例外：§1.1 的 Java 调用方与签名（jadx/evidence）、§3.1 的 `0x7410CCEE14 − 0x74107CE000 = 0x500E14` 算术可复核。

---

## 一、Authentication 六方法(A)

`RegisterNatives` 表在 libsoulpower 偏移 `0x3A111C`(`w3=6`):

| Java | 偏移 | 语义 |
|---|---|---|
| `cGetDeviceId()` | 0x3A0858 | 镜像反编译显示取 `Environment.getExternalStorageDirectory().getPath()` 后返回（`/storage/emulated/0`）；但 Java 侧 `Utility.java:331-336` 把返回值直接当设备号使用，与「只返回根目录」矛盾，语义 **UNVERIFIED**（原「不是设备号」断言同此） |
| `cGenerateDeviceId(String,boolean)` | 0x3A09E8 | 生成设备号并写入 7 条伪装路径(或按 flag=-1 从其中读回) |
| `cGetSMKEY()` | 0x3A0C24 | 常量 `NvAb7tUJYol6UNoBa5Jt`(0x315436) |
| `cCheckDeviceId(String,boolean)` | 0x3A0C78 | base64url 规范化 + 结构校验,返回 0 为通过 |
| `cCheckSimulator()` | 0x3A0DF8 | **恒 0**(0x3A0300 直接 `mov w0,wzr; ret`),对所有调用方报告「非模拟器」 |
| `cGetSmId()` | 0x3A0E3C | `strftime("%Y%m%d%H%M%S")` → 16 字节变换(`0x4DBCC0`→soulpower `0x486CD8`,OpenSSL EVP 风格 thunk)→ 32 字符 hex |

### 1.1 cGenerateDeviceId

`0x3A09E8` 先 `clock_gettime` + `snprintf("%lu")`,再调 `0x39E96C(env, out, x2, flag)`;`0x39E96C` 是主体:

```
memset(buf, 0, 0x700);
root = "/storage/emulated/0";                    // GOT[0x50F758]
items[7] = { "Android/log.txt",   // GOT[0x518D90]
             "DCIM/log.txt",      // 0x518D88
             "log.txt",           // 0x518D80
             "tencent/log.txt",   // 0x518D78
             "wechat",            // 0x518D70
             ".qzone",            // 0x518D68
             ".sauth" };          // 0x518D60
for (i = 0; i < 7; i++)
    snprintf(path[i], 0x100, "%s/%s", root, items[i]);   // 格式串 0x315430

// —— 两条互斥分支 ——
// flag == -1 ⇒ 0x39ED18:取第一个合法值
for (i = 0; i < 7; i++) {
    fp = fopen(path[i], "rb");             // "rb" = 0x30C99E
    if (!fp) continue;
    n = fread(tmp, 1, 0x64, fp);           // 0x4DB7E0
    fclose(fp);
    if (n > 0x37 && 0x39DF60(dst, tmp, 0) == 0)   // ≥56B 且格式合法
        memcpy(out, tmp, n);               // 原样返回文件内容
}

// flag != -1 ⇒ 0x39EB04(Java 侧实际走这条,w3 恒 0)
0x39E570(env, pathBuf, x19, acc);          // Build.MODEL 派生串写入 acc
len = strlen(acc);                          // 0x39EB54
for (i = 0; i < 7; i++) {                  // 0x39EB58–0x39ECC4
    fp = fopen(path[i], "wb");              // 0x31A474 = "wb"
    if (!fp) continue;
    fwrite(acc, 1, len, fp);                // 0x4DB7B0
    fclose(fp);                             // 0x4DB760
}
memcpy(*out, acc, strlen(acc));            // 0x39ECCC–0x39ECDC
```

因此 `cGenerateDeviceId` 有**两种模式**:

- **flag = -1(读回校验)**:`fopen(path,"rb")` → `fread(tmp,1,0x64)` → `0x39DF60` 校验,取第一段 ≥56 字节的合法 base64url 文本原样返回。
- **flag ≠ -1(生成并落地)**:`0x39E570` 用 `Build.MODEL` 派生串写入 `acc`,再把 `acc` **以 `"wb"` 覆盖写入全部 7 条伪装路径**,最后把 `acc` 拷给调用方。Java 侧 `cGenerateDeviceId` 把 `w3` 固定为 0(`0x3A0BB4 mov w3,wzr`),所以**线上走的是「生成 + 写入」分支**;`flag=-1` 的读回逻辑供其它调用点恢复设备号。

`cGetDeviceId()`（无参，签名以 `evidence/jni-tables.txt:64` 与 jadx `Authentication.java:59` 为准）按图像反编译只返回外部存储根路径；但 Java 侧 `Utility.java:331-336` 把它当设备号（`soulDeviceID`/`W(...)`，仅在空或 48 个 0 时回退），因此「只返回 `/storage/emulated/0`」的断言 **UNVERIFIED**，需运行时验证。真正的「设备号」由 `Build.MODEL` 派生,并被写到 `.sauth`/`.qzone`/`tencent/log.txt`/`wechat`/三处 `log.txt` 共 7 个伪装位置,卸载重装后仍可从残留目录读回。

`0x39E570` 内部同样按 `Build.MODEL` → 派生串 → `fwrite` 落地的路径执行;常量区 `0x3041FF` 起依次为 `01234567`、`00:00:00:00:00:00`、`public`,供拼接与占位判定。

### 1.2 cCheckDeviceId / 0x39DF60

```
if (str == NULL) return -1;
len = strlen(str);
if (len < 0x38) return -1;                       // 少于 56 字符直接拒
buf = malloc(len + 1);
for (i = 0; i < len; i++) {                      // URL-safe → 标准 base64
    c = str[i];
    buf[i] = (c == '-') ? '+' : (c == '_') ? '/' : c;
}
n = (len == 0x38) ? 0x18 : 0x20;                 // 24 或 32 字节
tmp = malloc(2*n + 1);
0x4DBC90(tmp, buf, n);                           // base64 解码
0x39B2F0(rec, tmp, n);                           // 记录解析
0x39B760(rec);
if (len(rec) < 0x10) return -2;
if (len(rec) != 0x18) { ... }                    // 第二分支取 [8]/[0x10] 两字段
else { f0 = rec[8]; f1 = rec[0x10]; 0x39D130(...); }
```

返回值语义:`0` 通过,`-1` 长度/解码失败,`-2` 记录过短,`-3` 字段不匹配。`docs/19` §1.4 也列出 `0/-1/-2` 但未给语义；`-3` 在本节伪代码中没有触发路径（`0x39D130` 的失败分支未展开），故 `-3` 与返回值语义对齐为 **UNVERIFIED**。因此 `cGenerateDeviceId` 只在**能通过同库 `cCheckDeviceId` 的 56 字节以上 base64url 文本**上取数。

### 1.3 cGetSmId

```
time(&t); localtime_r(&t, &tm);
strftime(buf, 0xF, "%04d%02d%02d%02d%02d%02d", tm_year+1900, tm_mon+1, ...);
if (0x4DBCC0(digest, 16, buf) == 1)              // 16 字节输出
    for (i = 0; i < 16; i++) snprintf(out + 2*i, 3, "%02x", digest[i]);
```

`0x4DBCC0` 的 GOT 项 `0x510678` 在运行时解析为 libsoulpower `0x486CD8`,该 thunk 经 `0x4E2590` 取函数表后 `br [tbl+8]`,属 OpenSSL provider 风格的摘要转发;输出固定 16 字节、hex 32 字符,可作 128 位摘要处理。

---

## 二、GT libGTNetwork 0xE782C 的 SDK 分支(B)

### 2.1 入口判定

```
0xF43E0("ro.build.version.sdk", buf);            // 0xE33E1,__system_property_get
v = atoi(buf);                                    // 0xF4650
if (v <= 0)  goto 0xEFA38;                        // 取不到 → 直接退出
if (v < 28)  goto 0xEFA38;                        // **SDK < 28 (Android 9) 全程不采集**
```

`0xE3601` 处为字面量 `"28"`,比较对象即该常量;设备 PLQ110 为 SDK 37,走采集分支。

### 2.2 四组懒解密常量表

首次进入时 `[0xF6870]==0`,依次就地解密,完成后置 1:

| GOT | 目标 | 密钥 | 位置 |
|---|---|---|---|
| `0xF6878` | `0xF7BD8` | 逐字节 `^0xFB`(向量化 16B/8B 步进) | 长度扫描上限 0x200,遇 `0xFB` 提前结束 |
| `0xF6880` | `0xF7BE4` | 逐字节 `^0xEF` | 同上 |
| `0xF6870` → `0xF7F48` | 标志字节 | — | 置 1 防重复 |
| `0xF6858` → `0xF7F94` | `initNative(int)` 写入的入参 | — | 线程参数 |

第二层(`0xE83DC`)对 `0xF7C60` 起 0xA0 字节做 16 字节向量 XOR,密钥来自 `0xE3000` 区(`0xCF0/0xD40/0xC20/0xD00/0xD50/0xD20/0xC50/0xC10/0xCD0/0xCB0/0xC90/0xCC0`),该层解密的是 **JNI 方法名字符串表**。

### 2.3 采集项(0xE84xx–0xEFxxx 引用点)

| 类别 | 取值 | 字符串偏移 |
|---|---|---|
| 系统 | `Build.FINGERPRINT` | 0xE3180 |
| 系统 | `Build.MODEL`(经 `0x39E570` 同型探针) | 0x307A1A |
| 系统 | `ro.build.version.sdk` | 0xE33E1 |
| Secure | `Settings$Secure.getString(cr, "android_id")` | 0xE39A1, 链路 `0xE9320`→`0xE9364`→`0xE93F4` |
| Secure | `boot_id` | 0xE3D18 |
| Secure | `_id` | 0xE3D1C |
| 应用 | `PackageManager.getPackageInfo(pkg,0).versionName` | 0xE389F, 0xEA49C |
| 应用 | `Context.getPackageCodePath()` | 0xEA2A4 |
| 应用 | `getPackageName()` / `getPackageManager()` | 0xE2F35 / 0xE31DD |
| 文件 | `/system/fonts` 目录项 | 0xE3AD3 |
| 文件 | `/data`、`/storage/emulated/0`、`/sdcard/`、`/sdcard/Android/data/com.google.android.gms`、`/sdcard/Android/data/.nomedia` | 0xE2F13、0xE3367、0xE34C0、0xE379C、0xE2D20 |
| 属性 | `arm64-v8a`、`flash.locked` | 0xE3A1A、0xE3780 |
| 编码 | `%016llx%016llx`(128 位哈希)、`%02x`、`0x%02x`、hex 表 `bcdef`/`cdef` | 0xE370E、0xE306E、0xE3595、0xE358F |
| 凭据 | `UExRMTEwNjdAja8EY1-JLg__9a5f9beff2103fa90fca8c0f3c42dc72` | 0xF8100 |
| 拼接 | `%s %s %s %s`、`\|%s`、`\|%ld`、`\|null`、`null` | 0xE3790、0xE365C、0xE39AC、0xE2F2F、0xE2E59 |

`0xF8100` 为 base64url 形态:`UExRMTEwNjdA…` 解出前缀 `PLQ11067`,与真机型号 PLQ110 同源,是库内预置的设备凭据样本;其后 `0xF8110`/`0xF8120`/`0xF8130` 是该串的分片副本(`Y1-JLg__9a5f…`、`f2103fa9…`、`3c42dc72`),供分段校验。

输出形状为竖线分隔的 `k=v|k=v|null`,对 `android_id` 缺失走 `|null`。

### 2.4 附带的 libunwind 痕迹

`0xE85xx–0xEF2xx` 混排大量 `DW_CFA_*`、`DW_EH_PE_*`、`OP_piece not implemented`、`binary search on variable length encoded data.`、`unwind: malformed …` 文案 —— 说明 libGTNetwork 静态链接了 libunwind 的 DWARF 解析器,与 cENV 反注入里基于栈回溯的检测同源。

---

## 三、nativeIp 的「VM 页」(C)

### 3.1 结论:不是 VM,是壳加密的函数体

旧记「nativeIp thunk → `0x264E14`,`[anon:.bss]` 可执行段,内容 `a2 85 cd 7f …` 非 AArch64」——旧记本身未入库快照，无法复核；「`0x264E14` 只是 IAT 静态初值、运行期由壳改写」这一解释亦 **UNVERIFIED**（缺改写前快照）。本次运行时镜像给出真实值:

```
偏移 0x7FC9F0 处 IAT 目标 = 0x7410CCEE14
模块 base                  = 0x74107CE000
⇒ 真实入口偏移            = 0x500E14
```

`inc2.bin[0x500E14]` 起为**合法 AArch64**:

```
500e14  sub  sp, sp, #0xb0
500e18  stp  x29, x30, [sp, #0x70]
500e2c  mrs  x23, tpidr_el0
500e38  cbz  x0, 0x500ec0          ; env == NULL
500e40  cbz  x1, 0x500ed4          ; strBody == NULL
500e54  bl   0x500248              ; 取 package/uid 等前置
500e88  bl   0x7a1240              ; 条件判定
500ea8  bl   0x500398              ; 主逻辑(std::string 返回)
500fc4  bl   0x7c6670              ; std::thread 创建,入口 0x501208
```

`sig (Landroid/content/Context;Ljava/lang/String;I)I`,三个入参分别落 `x2`(Context)、`x1`(strBody)、`w3`(int flag);`flag` 存入 `w19` 传给 `0x500398`。

### 3.2 语义:StartICMP

`0x500E70` 段与各错误分支的文案(偏移 → 文本):

| 偏移 | 文本 |
|---|---|
| 0x3C9D1D | `cIncite`(TAG) |
| 0x3C5956 | `StartICMP, env is null` |
| 0x3CA0D2 | `StartICMP, ctx is null` |
| 0x3D5269 | `StartICMP strBody is empty` |
| 0x3C482C | `StartICMP strBody length exceeds limit: %zu` |

判定顺序:`len(strBody) == 0` → 报 empty;`len >= 0x511`(1297)→ 报超限;均 `w0=6` 上进 `0x7C64E0`(日志/统计)后返回 -1。合法则 `new(8)` 存一个对象、`new(0x20)` 存 std::string + flag,`std::thread(&0x501208, ptr)` 起后台线程 —— 与 `nativeAb`(反注入)、`nativeAc`(payload)一样是**异步探测**,`nativeIp` 的返回值只是「已排队」。

线程体 `0x501208` 与 `0x500398` 是本函数的实际采集/外联部分,已随 `inc2.bin` 落盘,后续可直接反汇编。

### 3.3 采集字段(0x500398 的 JSON 构建链)

`0x500398` 用 `0x499FEC`(Value 下标写入)逐个填字段,键名全部为短码:

| 键 | 取值来源 | 偏移 |
|---|---|---|
| `sv` | `__system_property_get("init.svc.adbd")` —— **adb 服务是否在跑** | 0x3D51E7 |
| `c1` | 一个整型(紧邻 `sv` 写入) | 0x3D20AB |
| `c2` | `0x4D366C` 单调返回值 → double | 0x3CAA52 |
| `c3` | 另一个整型(`0x4DCD5C`) | 0x3C1A9A |
| `c4` | `0x4F345C` 产生的字符串 | 0x3C65EB |
| `c5` | `0x7C6440(str) > 1 ? 1.0 : 0.0` —— 布尔量化 | 0x3CFE4E |
| `c6` | `0x4DF690()` 的 u32 → double(近似 uptime/时钟) | 0x3D20AE |

即 `nativeIp` 名义上是「上报 IP」,实际先做一轮 **adb/运行环境探测** 并序列化成 `{"sv":..,"c1":..,…,"c6":..}`,再由 `0x501208` 线程外发。`init.svc.adbd` 与 cENV 的 `nativeAb` 同属反调试点,只是这里走的是属性读取而非注入扫描。

> **2026-12-11 修订提示（UNVERIFIED）**：本表待按 `_work/u8rf.md` §5 重写——`sv` 疑为 `0x7FB3C0` 的 float
> 而 `init.svc.adbd` 疑进 `c1`；实际字段不止 `c1..c6`，还有 `c7..c16`、`extra_data`、`ts`、`sign`。
> 载荷加密/外发链路（AES-128-CBC key `U8rFMc79Y*-mXZQi` → ICMP Echo → `health-check.soulapp.cn`）见
> `docs/16` §9.3 与 `evidence/libincite-icmp-payload-6445.txt`。

### 3.4 复核方法(可重现)

```
python tools/mem_dump.py dump <pid> libIncite.so _work/inc2.bin
python - <<'PY'
import struct; b=open(r'_work/inc2.bin','rb').read(); base=0x74107CE000
print(hex(struct.unpack_from('<Q', b, 0x7FC9F0)[0] - base))   # → 0x500e14
PY
python tools/_sp_reg.py _work/inc2.bin 0x500e14 0x501000
```

关键前提:**App 必须真实运行过**(库被壳解密并改写 IAT);本次以 `monkey -p cn.soulapp.android` 冷启到登录页后取 `pid`,用 `dd if=/proc/<pid>/mem` 整段镜像,未注入任何 agent。

---

## 四、nativeAd / nativeAe：libIncite 的两条上报类 native

`EnvDetection` 的 10 个 native 里，`nativeAd`/`nativeAe` 不做同步检测，只**编排 + 组包 + 起线程上报**，
返回值仅表示「任务是否启动」；结论在服务端。完整取证见 `evidence/libincite-native-ae-6445.txt`。

| 项 | nativeAd | nativeAe |
|---|---|---|
| Java 声明 | `EnvDetection.java:120`（无包装、全树无调用者） | `c(ctx,int)` → `InfoGather.x()`：3 次 × 20 s，`-1` 重试 |
| 签名 | `(Context;String;String)I` | `(Context;I)I` |
| JNI 入口 → 实现 | `0x4DB43C` → `0x504BF4` | `0x4DB624` → `0x7C6E60`（槽 `0x7FC9E8`）→ `0x504310` |
| 报文 | `N_TDO_CHECK`：`uid`+`utk`+`extra_data{cgroup(/proc/self/cgroup)、oldid(DeviceUtils.getDeviceId)、sbt(%lu:%lu:%lu)、ts、sign}` | `N_ENV_CHECK`：base JSON + `ndg/ndg_1/appv` |
| 上报 | 线程 `0x505D30`，`gateway2-tcp-spam(.soulapp-inc.cn):8090`，**5 次 / 60 s** | 线程 `0x505774`，同网关，**3 次 / 10 s** |
| 返回 | `1` 已启动；`-1` env/ctx 空、base 空、组包失败；线程创建失败抛 C++ 异常 | 同左；入参 0 时空操作返回 `1` |

**与 nib 状态机（`0x804500`，docs/23 §23.2）对齐**：nativeAe 是 `0x11 → 0x22 → 0x44/0x88` 的唯一写者链——
`0x504358`（采集开始）→ `0x5043F8`（报文就绪）→ 线程 `0x505970`（成功 `0x44`）/ `0x505948`（失败 `0x88`），
线程创建失败另在 `0x5047C0` 置 `0x88`。两条线程都用 `*(u8*)0x804502 == 2` 在 `test-gateway2-tcp-spam.soulapp-inc.cn`
与 `gateway2-tcp-spam.soulapp.cn` 间选路（rodata 为 ASCII-hex 文本，XOR `0x34` 解出）。

同一注册点的其余 8 个方法：`nativeInit/nativeGetGbHost/nativeAb/nativeAc/nativeAt/nativeIp/nativeBb/nativeAg`
（表 `0x7CA318`，见证据文件 §1.2）。未定：`0x492BA8` 网络栈协议与报文是否二次加密、`0x4FDE38` 后续字段全集、
`0x7C6F10` 语义。

---

## 五、环境与产物

- frida-server 17.30.0(arm64)已推至设备 `/data/local/tmp/frida-server`,`su -c … -D` 可列进程;但 `attach`/`spawn` 注入后进程即被 cENV 反调试终结(`frida.TransportError: agent connection closed unexpectedly`),因此本轮全部改为 **dd 读 `/proc/<pid>/mem`** 的零注入路线。
- 新增工具:`tools/fr_probe.py`(frida 能力探测,结论如上)、`tools/_gt_str2.py`(adrp+add 字符串引用扫描,已在 libGTNetwork 上用)。
- 复核用的运行时镜像:`_work/gt2.bin`、`_work/inc2.bin`;初始镜像 kept 在 `_work/dump/`。当前仓库内这些镜像均已缺失（见文首复现状态）。

## 修订记录

**2026-12-11**

1. 新增 §四：`nativeAd`/`nativeAe` 语义（注册表 `0x7CA318`、实现地址、报文类型、网关 8090、重试参数、
   nib 写入点 `0x504358/0x5043F8/0x505970/0x505948/0x5047C0`）；原 §四 顺延为 §五。
2. 证据：`evidence/libincite-native-ae-6445.txt`、`_work/nativeadae.md`、复核脚本 `_work/inc_ver.py`。

**2026-12-10**

1. §1 表：`cGetDeviceId(Context)` 更正为 `cGetDeviceId()`（无参），与 `evidence/jni-tables.txt:64`、jadx `Authentication.java:59`、`docs/19` 一致。
2. §1 表与 §1.1：删除「不是设备号 / 只返回 `/storage/emulated/0`」的断言，改标 UNVERIFIED 并给出 Java 调用方反证（`Utility.java:331-336` 把返回值当设备号）。
3. §1.2：`0/-1/-2/-3` 语义与 `docs/19` §1.4 对齐（19 未给语义），`-3` 无触发路径标 UNVERIFIED。
4. §3.1：旧记「`0x264E14` 只是 IAT 静态初值、运行期由壳改写」标 UNVERIFIED（缺改写前快照）。
5. 文首新增复现状态：`soulpower_image.bin`、`inc2.bin`、`gt2.bin` 均缺失，地址级结论无法在仓库内复核；§四同步该说明。

