# 16 原生层运行时逆向（6.44.5）

## 0 结论速览

| 结论 | 证据 |
|---|---|
| libIncite 的 JNI 注册表在镜像 `0x7CA318`，10 条 `[name,sig,fn]` | 方法名被绝对指针引用，命中 `0x7CA318`–`0x7CA400`，`0x7CA408=0x80` 结束 |
| `nativeGetGbHost()` 返回**完整上报 URL**（含 `/api/risk_data/report`，无 query） | fn `0x4DB4F4` → `0x4CAA40`，`CMP W0,#2` + `CSEL` |
| 环境标志 `RunEnv`：`PROD(0)`/`GRAY(1)`/`TEST(2)`；**只有 TEST 走灰度域名** | `Utility.B()` = `RunEnv.getType()`；`nativeInit(i11)` 把该值写进 `0x7FB510` 指向的字节 |
| `nativeAc()` = `Java_EmulatorCheck`，载荷 76 字节在 `0x7FE079`，运行时 `(b-2)^0x83` 解密 | `sub_4D348C` 以 `mmap(NULL,76,3,33,-1,0)` 取出、`mprotect(...,7)`、执行、`ret<3` 判异常 |
| `nib` = 上报流程状态字节（`0x11` 开始采集 / `0x22` 报文组装 / `0x44` 成功 / `0x88` 失败，按位 OR；与 `docs/02` 字段表、`docs/15` §15.4.4 同口径），最多重试 3 次、间隔 10 s | `sub_505774`：`__stxr(v21\|0x88,...)` / `__stxr(v22\|0x44,...)`；`nativeBb` 只读取该字节 |
| 模拟器/云手机检测覆盖 12 家（红手指、蓝叠、VBox、Droid4x、MicroVirt、Nox、QEMU、ttVM、Windroy、Yiwan、Anbox、OpenVMI） | `sub_4CBEFC` 内 40+ 路径常量 |
| libIncite 自带 XOR 0x34 字符串加密，内嵌与 Java 层**同一套** AES/DES 密钥 | 解密出 `L8rFMb79q.-mCZsi`、`aTACefKpu2Z-im-i`、`soulapp123!@#` |
| libGTNetwork 仍 VM 化，JNI 注册在 VM 里；`Hi.bth()` 的注册在 libsoulpower（镜像 `0x3867C8`），磁盘静态不可直读 | `JNI_OnLoad` `0xBF080` → `b 0xC6C68` → Virbox dispatcher；Hi 见 `docs/17` §2.2 |

样本：`samples/Soul_6.44.5.apk`；设备：PLQ110 / Android 17 / arm64。

> 复现状态：UNVERIFIED（缺 `_work/dump/incite_image.bin`、`_work/dump/gt_image.bin`、`_work/dump/soulpower_image.bin`、`_work/dump/nativeAc_76.bin`）。§1–§9 的地址级结论均来自这些运行时镜像/落盘产物，仓库内已缺失；例外：§10 的 GT 导出符号可由磁盘 `_work/apk_libs/libGTNetwork.so` 的 `.dynsym` 复核（`GetBlLock 0x4F720`、`JNI_OnLoad 0xBF080`、`StartGhost 0x2F20`、`initEnv 0x3B20`、`vbox 0x6BF68`），§3 的 Java 调用链可用 jadx 复核。

## 1 取镜像的方法

Virbox 把真实代码搬到匿名 BSS（磁盘文件里是壳），必须**真机运行时**取。

```
adb shell "cat /proc/<pid>/maps | grep -E 'libIncite|libGTNetwork|libsoulpower'"
python tools/mem_dump.py <pid> libIncite.so _work/dump/incite_image.bin
python tools/mkelf_gen.py _work/dump/incite_image.bin _work/dump/incite_image.bin.json _work/dump/incite_image.elf 0
```

`tools/mem_dump.py` 的边界规则：取「path 匹配段的末地址作 elf_end，只收 perms 含 `r` 且 path 为 `` 或 `[anon:.bss]` 的段」。用 `base+0x4000000` 当上界会把 dalvik 堆 `---p` 预留区算进来。

拿到镜像后用 `tools/arm64_xref.py <img> <start> <end> --str` 建字符串交叉引用。该脚本对非法指令已开 `skipdata` 并跳过 `udf`。

| 镜像 | 基址 | 大小 |
|---|---|---|
| libIncite.so | `0x73E3B66000` | 8,445,952 |
| libGTNetwork.so | `0x7441EC3000` | 1,032,192 |
| libsoulpower.so | `0x75A0CC3000` | 5,423,104 |

镜像只有一个 PT_LOAD，**文件偏移即 vaddr**，下文地址都按 vaddr 写。

## 2 JNI 注册表

`libIncite.so` 的 `.dynsym` 全是混淆名（`ass`、`bb`、`acc`、`sub_202BCD`…），但方法名串被**运行时绝对指针**引用（`base+off` 的 8 字节 LE），扫描即得整张表：

| 方法名 | 签名 vaddr | 实现 fn |
|---|---|---|
| nativeInit | `0x3C7198` | `0x4DB48C` |
| nativeGetGbHost | `0x3C5565` = `()Ljava/lang/String;` | `0x4DB4F4` |
| nativeAb | `0x3D4371` | `0x4DB7FC` |
| nativeAc | `0x3C71xx` = `(Landroid/content/Context;I)I` | `0x4DB388` |
| nativeAd | `0x3D45xx` = `(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)I` | `0x4DB43C` |
| nativeAe | `0x3C72xx` = `(Landroid/content/Context;I)I` | `0x4DB624` |
| nativeAt | `0x3C56xx` = `(Ljava/lang/String;)I` | `0x4DB6AC` |
| nativeIp | `0x3C73xx` = `(Landroid/content/Context;Ljava/lang/String;I)I` | `0x4DB7AC` |
| nativeBb | `0x3D4371` | `0x4DB8EC` |
| nativeAg | `0x3C74xx` = `(Ljava/lang/String;)Z` | `0x4DB840` |

> 签名 vaddr 只记了首尾几位的以 `0x3Cxx` 为准；`nativeBb` 与 `nativeAb` 共用同一签名字符串（都是 `()I`）。

IDA 会把这些小 wrapper 误并成 `sub_4DB428` / `sub_4DB698`，必须**按上表 fn 地址自行反汇编**，不能用 IDA 的函数边界。

## 3 Java 侧链路

加载器 `pz.n`

```java
System.loadLibrary("Incite");
```

`cn.soulapp.android.Incite.EnvDetection` 是 6.44.5 的活跃类（`cn.soulapp.android.incite.EnvDetection` 是旧版本残留，仅 14 个 native 名相同而实现未用）。

```
InfoGather.u(...)
  int iB = Utility.v().B();          // RunEnv.getType()
  EnvDetection.h(iB);                // nativeInit(iB) → 写 0x7FB510 指向的字节
  f120501g = RunEnv.getRunEnv(iB);

InfoGather.C(RunEnv) → EnvDetection.h(runEnv.getType())
InfoGather:116 → EnvDetection.h(runEnv.getType())   // nativeInit
InfoGather:363 → EnvDetection.h(iB)                // RunEnv.getType()
InfoGather:416 → EnvDetection.b(ctx, 0)            // nativeAc → is_have_hm
InfoGather:435 → EnvDetection.c(ctx, 1)            // nativeAe
InfoGather:175 → EnvDetection.d("java_applist")
soulpower/c.java:64  → EnvDetection.j() == a() == nativeAb()  → 字段 is_have_hm
soulpower/c.java:144 → EnvDetection.f() == nativeBb()         → 字段 nib
soulpower/c.java:162 → EnvDetection.d("java_tee_data")        → nativeAg
soulpower/e.java:53  → EnvDetection.i(ctx, s.c(), i11)        → nativeIp
soulpower/f.java:27  → EnvDetection.g()                       → UploadManager URL（`:14` 另有一处）
```

`RunEnv` 定义：

```java
public enum RunEnv { PROD(0), GRAY(1), TEST(2); }
```

`Utility` 默认 `this.f134198t = RunEnv.PROD;`，`B()` 返回 `getType()`。

## 4 nativeGetGbHost：URL 与环境选择

`0x4DB4F4`：

```asm
adrp x8, #0x7fb000
ldr  x8, [x8, #0x510]   ; GOT → 指向 env_type 字节的指针
ldrb w8, [x8]
mov  w0, w8
bl   #0x4caa40          ; 选 URL
```

`0x4CAA40`（20 条指令）：

```asm
adrp x10, #aHttpsDataColle        ; "https://data-collector.soulapp.cn/api/risk_data/report"
adrp x11, #aHttpsDataColle_0      ; "https://data-collector-web-ct.soulapp-inc.cn/api/risk_data/report"
cmp  w0, #2
csel x0, x11, x10, eq             ; ==2 → web-ct，否则 → 正式
```

字符串地址：正式 `0x3D4531`，灰度 `0x3D312A`。

**结论**：`PROD(0)` 与 `GRAY(1)` 都走 `data-collector.soulapp.cn`；只有 `TEST(2)` 走 `data-collector-web-ct.soulapp-inc.cn`。灰度区分不在 URL。

`UploadManager` 两处拼法：

```java
// f.a
return EnvDetection.g();
// f.b
return EnvDetection.g() + "?sdkv=2.2.46.024";
```

## 5 nativeAc：Java_EmulatorCheck 的 76 字节载荷

`0x4DB388` 体内只做异常包装（字符串 `__cxa_bad_cast: Exception occurred in Java_EmulatorCheck - caught unknown exception` @`0x3CDB85`，tag `cENV` @`0x3CA85F`），真实实现是 `sub_4D348C`。

```c
v1 = mmap(NULL, 76, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
memcpy(v1, &xmmword_7FE079, 76);           // 0x7FE079..0x7FE0C5
for (i = 0; i < 76; i++) v1[i] = (v1[i] - 2) ^ 0x83;
mprotect(v1, 76, PROT_READ|PROT_WRITE|PROT_EXEC);
ret = ((int (*)(void*))v1)(v1);
munmap(v1, 76);
return ret < 3;
```

失败日志 `__isEmulator: raw_mmap failed` @`0x3D1EE6`，成功日志 `RunCheckEmuCode ret = %d` @`0x3D510D`，另有常量串 `RunCheckEmuCode 64` @`0x3D0BF4`。

原始 76 字节（`0x7FE079`）：

```
80fa3e2c 8c850553 8b850553 8ad58514 91850553 cb888514 f084c53c 11888514
8af58514 f084853c ac888514 1eac8574 0b8585d9 deac8574 cb8585d9 7d7e7e96
6582912b 80fa442d 4582de57
```

`(b-2)^0x83` 解密后（已落盘 `_work/dump/nativeAc_76.bin`）：

```
fd7bbfa9 090080d2 0a0080d2 0b500091 0c0080d2 4a050091 6d0140b9 8c050091
0b700091 6d0100b9 29050091 9f2900f1 8a000054 5f2900f1 4a000054 f8ffff17
e0030caa fd7bc1a8 c0035fd6
```

```asm
stp  x29, x30, [sp, #-0x10]!
mov  x9, #0
mov  x10, #0
add  x11, x0, #0x14
mov  x12, #0
loop:
add  x10, x10, #1
ldr  w13, [x11]
add  x12, x12, #1
add  x11, x0, #0x1c
str  w13, [x11]
add  x9, x9, #1
cmp  x12, #0xa
b.ge end
cmp  x10, #0xa
b.ge end
b    loop
end:
mov  x0, x12
ldp  x29, x30, [sp], #0x10
ret
```

语义：**自读 + 自改代码**（把 `[x0+0x14]` 的 4 字节写进 `[x0+0x1c]`），返回循环计数。`<3` 判为异常环境。这是对「代码段可写 / 执行流被 hook」的检测，不是 CPUID 查询。

> 修正 docs/15 记录：载荷位置是 `0x7FE079`，不是 `base+0x7FC000`。

## 6 nib：上报状态位域

`nativeBb()` `0x4DB8EC` 只做读取：

```asm
adrp x10, #0x7fb000
ldr  x10, [x10, #0x518]
ldrb w8, [x10]
and  w0, w8, #0xff
ret
```

写者是 `sub_505774`：

```c
url = loc_4CA9F0(*(u8*)off_7FB510);      // 同一套 env_type 选 URL
loc_4C8690(url, buf, 255);
loc_4937AC(&stage, &jstr, 8090);
while (1) {
    loc_5040F4(&resp, &jstr, &jstr2, &stage);   // 发请求
    ok = sub_505C54(resp);                      // 解析响应
    if (ok) break;
    do { v = __ldxr(nib); } while (__stxr(v | 0x88, nib));   // 失败: |= 0x88
    sleep(10);
    if (++tries == 3) goto done;
}
do { v = __ldxr(nib); } while (__stxr(v | 0x44, nib));       // 成功: |= 0x44
done: ...
```

即 `nib` 是**原生上报结果的状态字**：`0x44` = 成功（bit2+bit6），`0x88` = 失败（bit3+bit7），两者可叠加。Java 侧只做 `Integer.toHexString()` 上报，不解释语义。

`0x7FB510` 与 `0x7FB518` 是 GOT 相邻项，分别指向两个 bss 字节。`0x7FB510`（保存 `nativeInit` 写入的 `RunEnv` 字节）已确认写者只有 `nativeInit`（`strb w19,[x8]`）；`sub_501208`/`sub_505774`/`sub_505C54` 是否也写该槽尚未复核，**UNVERIFIED**。`0x7FB518`（`nib` 状态字节）的写者：`sub_504310`/`sub_505774`。

## 7 模拟器 / 云手机检测面

`sub_4CBEFC`（`0x4CBEFC`，size `0xF74`）逐项 `access()` 下列路径：

| 家族 | 路径 |
|---|---|
| 红手指 RedFinger | `/data/data/com.redfinger.filemanager`、`/sys/devices/platform/ionfb_redfinger.0`、`/system/priv-app/RedFingerLauncher`、`/sys/class/redfinger_camera`、`/data/client.conf`、`/yunrpc-android.app`、`/init.hikay960q4.rc` |
| 蓝叠 BlueStacks | `/data/.bluestacks.prop`、`/data/data/com.bluestacks.setup`、`/dev/com.bluestacks.superuser.daemon` |
| VirtualBox | `/sys/class/misc/vboxguest`、`/init.vbox86.rc`、`/dev/vboxuser`、`/system/etc/permissions/monbox.xml` |
| Droid4x | `/system/bin/droid4x-prop`、`/init.svc.droid4x` |
| MicroVirt | `/system/bin/microvirt-prop`、`/system/bin/microvirtd` |
| Nox | `/system/bin/nox-prop`、`/init.nox.rc` |
| QEMU | `/system/bin/qemu_props`、`/dev/socket/qemud`、`/system/lib/libc_malloc_debug_qemu.so`、`/dev/qemu_pipe` |
| ttVM | `/system/bin/ttVM-prop`、`/system/bin/ttVM-vbox-sf` |
| Windroy | `/system/bin/windroyed` |
| Yiwan | `/system/bin/yiwan-prop`、`/system/bin/yiwan-sf` |
| Anbox | `anbox-init.sh` |
| OpenVMI | `openvmi-init.sh` |

附加：`/proc/self/cgroup`、dropbear（`init.svc.dropbear_key`、`%s/ssh`、`%s/scp`）、`PATH`。

## 8 其它检测与子函数

| 地址 | 职责 |
|---|---|
| `sub_4D348C` | `__isEmulator`，76 字节自检（见 §5） |
| `sub_4CBEFC` | 模拟器路径清单（见 §7） |
| `sub_4DBA1C` | magisk：`./Android/media/com.topjohnwu.magisk`、`./Android/data/com.topjohnwu.magisk`、`/proc/self/net/unix` |
| `sub_475040` | 引用 `CheckEmulator true` @`0x3D4EF3` |
| `sub_496834` | 引用 `frida` @`0x3D0ABF` |
| `sub_4D146C` | 引用 `pool-frida` @`0x3CA864` |
| `sub_4CA9F0` / `0x4CAA40` | 按 env_type 选 URL（两个入口） |
| `sub_505774` | 原生上报循环，写 nib |
| `sub_504310` | 写 nib 的另一路 |

其它常量：`DetectNativeHook_libart` `0x3C70F5`、`check_arm64_hook detect hook in insn` `0x3CB297`、`check_arm64_hook2` `0x3CF237`、`atk_insn_hook` `0x3CF783`、`scan_self_task_status` `0x3CDB06`、`%s inline hooked` `0x3C9F7B`、`xposedCallbackClass: %p` `0x3D148E`、`_ZN3art9ArtMethod21xposed_callback_classE` `0x3D1DC2`、`de/robv/android/xposed/XposedBridge` `0x3C7B5E`、`/data/local/tmp/shizuku` `0x3CA000`、`/system/etc/permissions/monbox.xml` `0x3C7000`。

`JNI_OnLoad` `0x372BC8` 只有一条 `b 0x361208`，但其中体引用 `/proc/self/maps`（`0x372E8F`）与 `read maps failed`（`0x372EA1`），**启动即读 maps 做反注入**。

## 9 XOR 0x34 字符串加密

`tools/_xorstr.py`：镜像里存在「ASCII hex 文本」，先 `bytes.fromhex` 再逐字节 XOR `0x34`。

```python
d = bytes(x ^ 0x34 for x in bytes.fromhex(hexstr))
```

解出 10 条：

| 偏移 | 明文 |
|---|---|
| `0x3C1894` | `gateway2-tcp-spam.soulapp.cn` |
| `0x3C4EFF` | `health-check.soulapp.cn` |
| `0x3C7D25` | `U8rFMc79Y*-mXZQi` |
| `0x3C8B7C` | `aTACefKpu2Z-im-i` |
| `0x3C8DDB` | `jTGU6wnygEH*h83u` |
| `0x3CC5AF` | `health-check-qa.soulapp.cn` |
| `0x3CC5E4` | `test-gateway2-tcp-spam.soulapp-inc.cn` |
| `0x3CEB02` | `soulapp123!@#` |
| `0x3D3C2A` | `L8rFMb79q.-mCZsi` |
| `0x3D9D21` | `aaaaaaaaaaaaaaaaaaaaaaa` |

libIncite 内嵌的 AES key `L8rFMb79q.-mCZsi`、IV `aTACefKpu2Z-im-i`、DES key `soulapp123!@#` 与 Java 层完全一致 —— 原生侧做的是同一套 AES 封装，不是额外一层加密。`U8rFMc79Y*-mXZQi` **用途已闭合（2026-12-11）**：ICMP 隐蔽上报载荷专用 AES-128-CBC 密钥，配 IV `jTGU6wnygEH*h83u`（§9.3）。

### 9.3 `U8rFMc79Y*-mXZQi` = ICMP 载荷 AES key（2026-12-11 新增）

- key 定义 `0x3C7D25`（hex 文本 `^0x34` 解出），IV `0x3C8DDB`；全镜像唯一引用点 `0x500B04`
  （`sub_4C8690` 解 key → `0x4C8C88` AES-128-CBC-PKCS7 → `0x474A2C` base64）。
- 所在函数真入口 `0x500398`，唯一调用者 `0x500EA8`（`StartICMP` `0x500E14` 内）；JNI 链：
  `EnvDetection.i(ctx,prop,type)` → 表 `0x7CA3D0` → `0x4DB7AC` → PLT `0x7C6E70` → `GOT[0x7FC9F0]=0x500E14`。
- 载荷：`getICMPBase()` JSON + `extra_data{sv,c1..c16,sign}` + `ts` → gzip → AES-128-CBC-PKCS7 → base64
  → ICMP Echo（type 8，反码和校验，body ≤ 966B）→ `health-check.soulapp.cn`（env==2 时 `health-check-qa`）。
- 回写 `0x7FB628`（= `0x804501`）：失败 `|=4`（`"%s SendIcmp failed"`），成功 `|=8`——`0x501208` 的 `|4`/`|8` 触发条件即此。
- 细节与置信度：`evidence/libincite-icmp-payload-6445.txt`、`_work/u8rf.md`。

## 10 libGTNetwork 现状

`.dynsym` 导出：`GetBlLock 0x4F720`、`JNI_OnLoad 0xBF080`、`StartGhost 0x2F20`、`initEnv 0x3B20`、`vbox 0x6BF68`。

`JNI_OnLoad` `0xBF080` 是 `b 0xC6C68`，`sub_C6C68` 为 Virbox dispatcher：

```c
a12 = (char *)&off_C6CF4 + (int)off_C6CF4;
return ((...)(a10 - 22))(a9, a10);
```

→ **JNI 注册在 VM 里，静态不可直读**。

明文串（382 条）里可见：`cn/soulapp/android/ghost/Ghost` `0xE3348`、`cn/soulapp/baseutility/Utility` `0xE342F`、`()Lcn/soulapp/baseutility/Utility;`、`combat illegal activities` `0xE3885`、`only executed in main process` `0xE3162`、`Task is already running`、`RO_PRODUCT_CPU_ABI` `0xE356A`、`x86_64`。

`sub_E5CD4` 读 `RO_PRODUCT_CPU_ABI` / `ABILIST` 比对 `x86_64`，并读 `/proc/self/cmdline` 校验主进程。

Java 侧 `cn.soulapp.android.ghost.Hi`：

```java
public static String a() { if (TextUtils.isEmpty(f112214a)) f112214a = btk(); return f112214a; }
public static native String bth(long j11, String str);
public static native String btk();
```

唯一调用点 `_work/jadx/sources/jy/f.java:238`（`e(long)` 内）：

```java
String strA = Hi.a();
if (TextUtils.isEmpty(strA) ? true : SConfiger.getBoolean(strA, true)) {
    return Hi.bth(j11, iy.t.f235944h);
}
```

失败回退 `Long.toHexString(j11)`。

`bth`/`btk` 在 gt 镜像里对 256 种单字节 XOR 均不可见 → 方法名不是单字节 XOR；后经镜像确认二者注册在 **libsoulpower**（注册函数 `0x3867C8`，见 `docs/17` §2.2），不在 libGTNetwork。

## 11 复现脚本

| 脚本 | 用途 |
|---|---|
| `tools/mem_dump.py` | 按库 dump 进程内存 + 段表 |
| `tools/mkelf_gen.py` | 把「镜像 + 段表」拼成 IDA 可加载的 ET_DYN |
| `tools/arm64_xref.py` | adrp+add / adrp+ldr 字符串交叉引用 |
| `tools/_xorstr.py` | hex + XOR 0x34 解串 |
| `tools/_dec_emu.py` | 解 nativeAc 的 76 字节载荷并反汇编 |

```powershell
python tools/mem_dump.py <pid> libIncite.so _work/dump/incite_image.bin
python tools/mkelf_gen.py _work/dump/incite_image.bin _work/dump/incite_image.bin.json _work/dump/incite_image.elf 0
python tools/arm64_xref.py _work/dump/incite_image.bin 0x0 0x3c3000 --str > _work/strings/incite_xrefs.txt
python tools/_xorstr.py > _work/strings/incite_xor34.txt
python tools/_dec_emu.py
```

## 12 未决

1. ~~`Hi.bth()` 的 native 实现与变换算法~~ —— 已闭，见 `docs/17-native-Hi注册链与btk密钥.md`（实现位于 libsoulpower `0x3863A0`，`%llx` + 校验位）。
2. ~~`nativeIp` 的 `upLoadIp` 判定与 `s.c()` 的 IP 上报 URL~~ —— 已闭：旧记的模块偏移 `0x264E14` 有误（隐含错误基址 `0x73E3E02000`），按同一 `GOT[0x7FC9F0]=0x73E4066E14` 与正确镜像基址 `0x73E3B66000` 复算为 **`0x500E14`**；该处是合法 AArch64 的 `StartICMP`（字段 `sv` = `init.svc.adbd`、`c1..c6`），见 `docs/22` 第三节。旧记「`0x264E14` 只是 IAT 静态初值、运行时被壳改写」**UNVERIFIED**（缺改写前快照）。
3. `nativeAt` = `openat` 包装、`nativeAg` = 查 `SConfiger.NEW_ITEMS`、`nativeAb` = 反注入总检，均已闭，见 `docs/18`。
4. ~~`off_7FB510` 是否会被 `sub_501208` / `sub_505774` / `sub_505C54` 改写~~ —— **已闭（2026-12-11）**：全镜像唯一写者是 `nativeInit` `0x4DB4C4 strb w19,[x8]`，三函数均不写，`evidence/libincite-7fb510-writer-6445.txt`。
5. ~~`U8rFMc79Y*-mXZQi` 的用途~~ —— **已闭（2026-12-11）**：ICMP 隐蔽上报载荷 AES-128-CBC key，见 §9.3、`evidence/libincite-icmp-payload-6445.txt`。
6. cs 真机样本 `[12..15]` 残差的 sb3 实参取证（docs/12 遗留）。
7. ~~Authentication 设备号算法~~ —— 已闭，见 `docs/22` 第一节（`cGetDeviceId` 返回外部存储路径、语义 UNVERIFIED；`cGenerateDeviceId` 从 7 条伪装 `log.txt` 取回 base64url、`cCheckSimulator` 恒 0、`cGetSmId` = 时间戳 16 字节摘要 hex、`cGetSMKEY` = `NvAb7tUJYol6UNoBa5Jt`）。
8. ~~libGTNetwork `0xE782C` 的 SDK 分支采集~~ —— 已闭，见 `docs/22` 第二节（SDK<28 直接退出；`Build.FINGERPRINT`/`android_id`/`boot_id`/`_id`/`versionName`/`getPackageCodePath`/`/system/fonts`/ABI/`flash.locked`/`%016llx%016llx`，另含预置凭据 `UExRMTEwNjdA…`）。
9. `0x500398` 的 `c1`–`c6` 与 `0x501208` 线程外发目标（已定位实现，URL/协议未拆）。

## 修订记录（2026-12-10）

1. §0：`nib` 结论由「上报状态位域」统一为「上报流程状态字节」，与 `docs/02` 字段表、`docs/15` §15.4.4 对齐（`0x11/0x22/0x44/0x88`，按位 OR）。
2. §0：`Hi.bth()` 归属更正为 libsoulpower 注册（镜像 `0x3867C8`），libGTNetwork 的 VM 化结论保留。
3. 文首新增复现状态：`incite_image.bin`、`gt_image.bin`、`soulpower_image.bin`、`nativeAc_76.bin` 均缺失，§1–§9 地址级结论无法在仓库内复核。
4. §6：`0x7FB510` 写者口径与 §12 未决项统一——已确认只有 `nativeInit`，`sub_501208`/`sub_505774`/`sub_505C54` 待复核，标 UNVERIFIED；`0x7FB518` 写者为 `sub_504310`/`sub_505774`。
5. §10：`jy/f.java:272` 更正为 `_work/jadx/sources/jy/f.java:238`；`bth`/`btk` 查找结论更新为「已确认注册在 libsoulpower」。
6. §12：`nativeIp` 条目更正旧偏移 `0x264E14 → 0x500E14`（旧值隐含错误基址 `0x73E3E02000`），并给「只是 IAT 静态初值」加 UNVERIFIED；`cGetDeviceId` 语义同步 `docs/22`。

