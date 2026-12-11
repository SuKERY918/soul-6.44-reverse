# 18 - libIncite native 层：真实 JNI 表、函数分组与反注入清单

> 复现状态：UNVERIFIED（缺 `_work/dump/incite_image.bin`、`_work/inc2.bin`）。本章 JNI 表偏移、函数反汇编与 IAT/GOT 结论均来自缺失的运行时镜像；JNI 表内容与 `docs/15` §15.4.1、`docs/16` §2 的 10 条注册项一致，但无法在仓库内独立复核。

## 1 真实 JNINativeMethod 表（修正 docs/16）

注册点：`0x4DB934` 起，`FindClass("cn/soulapp/android/Incite/EnvDetection")` @`0x3CB467`，`w3=0xA`（10 条），表从 **`0x7CA318`** 拷到栈。

| # | name | sig | fn |
|---|---|---|---|
| 0 | `nativeInit` | `(I)I` | `0x4DB48C` |
| 1 | `nativeGetGbHost` | `()Ljava/lang/String;` | `0x4DB4F4` |
| 2 | `nativeAb` | `()I` | `0x4DB7FC` |
| 3 | `nativeAc` | `(Landroid/content/Context;I)I` | `0x4DB388` |
| 4 | `nativeAd` | `(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)I` | `0x4DB43C` |
| 5 | `nativeAe` | `(Landroid/content/Context;I)I` | `0x4DB624` |
| 6 | `nativeAt` | `(Ljava/lang/String;)I` | `0x4DB6AC` |
| 7 | `nativeIp` | `(Landroid/content/Context;Ljava/lang/String;I)I` | `0x4DB7AC` |
| 8 | `nativeBb` | `()I` | `0x4DB8EC` |
| 9 | `nativeAg` | `(Ljava/lang/String;)Z` | `0x4DB840` |

注意 `nativeInit` 的签名是 **`(I)I`**，不是 `()I`；`nativeAc` / `nativeAe` 都是 `(Context;I)I`。

## 2 函数分组

### 2.1 nativeAt（`0x4DB6AC`，独立函数）

```asm
4db6ac  sub sp,sp,#0x50 ; 栈保护
4db6d0  cbz x2, 0x4db74c          ; path == NULL → 走 "path is NULL" 分支，返回 -1
4db6e4  ldr x8,[x8,#0x548]        ; GetStringUTFChars
4db6f8  mov x0,#-0x64             ; AT_FDCWD
4db704  bl 0x47481C               ; openat(-100, path, 0)
4db70c  tbz w21,#0x1f,0x4db730    ; 失败 → "openAt failed with errno: %d"
4db740  ldr x8,[x8,#0x550]        ; ReleaseStringUTFChars
4db78c  mov w0,w21                ; 返回 fd（成功）或 -1
```

`nativeAt(path)` 就是 **`openat(AT_FDCWD, path, O_RDONLY)`**，返回文件描述符供上层读取；失败打 `cENV` 日志。

### 2.2 nativeIp（`0x4DB7AC`）→ IAT thunk → `0x500E14`（StartICMP）

```asm
4db7ac  sub sp,sp,#0x30
4db7c4  mov x1,x2 ; mov x2,x3 ; mov w3,w4
4db7d4  bl  0x7C6E70
4db7f4  ret
```

`0x7C6E70` 是 IAT thunk：`return qword_7FC9F0()`。dump 时 `GOT[0x7FC9F0] = 0x73E4066E14`，镜像基址 `0x73E3B66000`，相减得模块偏移 **`0x500E14`**（旧文本写作 `0x264E14`，是按错误基址 `0x73E3E02000` 复算的结果）。

`0x500E14` 起是合法 AArch64（`sub sp,sp,#0xb0` …），即 `StartICMP`：先判 `strBody` 空/超长，再 `std::thread` 起 `0x501208` 做 adb/运行环境探测并外发 `{"sv","c1".."c6"}`，完整语义见 `docs/22` §3。结论更正：`nativeIp` **不是 VM 化点**，而是 IAT 转发 + 异步探测线程；旧「`[anon:.bss]` 不可执行字节码」的判断作废。

### 2.3 nativeAb（`0x4DB7FC` → `0x4DE790`）反注入综合检测

`0x4DE790` 约 2000 行反编译体，读 `/proc/self/maps` 与若干全局，返回 `int` 汇总。

其引用的字符串（`_work/strings/incite_nativeAb.txt`）：

| vaddr | 字符串 |
|---|---|
| `0x3D0ABF` | `frida` |
| `0x3D515D` | `xposed` |
| `0x3D0C3E` | `XposedBridge.jar` |
| `0x3CF693` | `com.saurik.substrate` |
| `0x3D29EE` | `edxposed` |
| `0x3CBA48` | `libwhale.edxp.so` |
| `0x3CF683` | `libriru_edxp.so` |
| `0x3C2492` | `edconfig.jar` |
| `0x3C582E` | `eddexmaker.jar` |
| `0x3CA95C` | `eddalvikdx.jar` |
| `0x3C3687` / `0x3C3688` | `edxp.jar` / `dxp.jar` |
| `0x3CF4CB` | `/proc/self/maps` |
| `0x3C8C32` | `hook` |
| `0x3D3223` | `qcrilhook` |
| `0x3D29FE` | `socket_hook_prop` |
| `0x3D29F7` | `vendor_socket_hook_prop` |
| `0x3C250A`/`0x3C250B` | `oid/net/LinkProperties`（`LinkProperties` 类名片段） |
| `0x3D1D5E` | `file_location_oat_checksum_` |
| `0x3D1D66` | `ation_oat_checksum_` |
| `0x3C6520` | `getApplistDirInfo` |
| `0x3C5565` | `()Ljava/lang/String;` |
| `0x3C9D1D` | `cIncite` |
| `0x3C95EA` | `Failed to CallStaticObjectMethod mid_getProcMapData` |
| `0x3CA896` | `Failed to FindClass InfoGather` |
| `0x3C3F95` | `Failed to GetStaticMethodID mid_getApplistDirInfo` |
| `0x3C2523` | `iled to GetStaticMethodID mid_getPrimaryCpuAbiInfo` |

可见 `nativeAb` 同时做：注入框架名扫描（Xposed/LSPosed/Riru/Substrate/Frida）、`/proc/self/maps` 解析、socket hook 属性检查、OAT checksum 校验，并通过 JNI 反射调 `InfoGather.getProcMapData()` / `getApplistDirInfo()` / `getPrimaryCpuAbiInfo()` 取 Java 侧数据。

### 2.4 nativeAg（`0x4DB840` → `0x4E0DB0`）

```asm
4db864  cbz x2, 0x4db8b8          ; 入参为 NULL → 直接返回 1
4db878  ldr x8,[x8,#0x548]        ; GetStringUTFChars
4db894  bl  0x4E0DB0              ; 核心
4db89c  and w21,w0,#1
4db8b0  ReleaseStringUTFChars
4db8b8  mov w21,#1                ; 缺省 true
```

`0x4E0DB0`：

```c
char *s = new(32);
strcpy(s + 9, "curity_risk_self");
*(OWORD*)s = xmmword_3D6900;          // 前半 "common_security_risk_self"
v7 = sub_4E0B90(env, s);              // 用该 key 查 SConfiger
return v7 == 0
    || sub_499440(v7, "NEW_ITEMS") == 0
    || (v8 = sub_499184(v7, "NEW_ITEMS"), sub_499440(v8, key) == 0)
    || *(_DWORD*)(sub_499184(v8, key) + 40) != 0;
```

即：`nativeAg(任意 key)` 实际固定用 **`common_security_risk_self`** 去 `SConfiger` 取 `NEW_ITEMS` 表，再按 key 取值判断字段偏移 `+40` 的 int 是否为 0。返回 `Z`（true=检测命中/开关开启）。

### 2.5 nativeBb（`0x4DB8EC`）

```asm
4db900  adrp x10,#0x7fb000 ; ldr x10,[x10,#0x518]
4db90c  ldrb w8,[x10]
4db924  and  w0,w8,#0xff
```

直接返回 `*GOT[0x7FB518]` 指向的字节。该字节是 **`nib` 流程状态字节**（`docs/02` 字段表、`docs/15` §15.4.4、`docs/16` §6 同口径）：`0x11` 开始采集、`0x22` 报文组装完成、`0x44` 上传成功、`0x88` 失败，按位 OR 后实测出现 `0x33`/`0x77`。写者是 `sub_504310` / `sub_505774`，**不是** `nativeInit` 写的环境标志——`nativeInit` 写的是相邻的 `0x7FB510`（`RunEnv` 字节，见 §2.6）。

dump 时 `GOT[0x7FB518] = 0x73F26C1500`（模块偏移 `0x804500`，与 `docs/23` §23.11 的槽表一致）；
旧记 `0x73E436A502` 系跨镜像/笔误，不影响本节结论。

### 2.6 nativeAb / nativeAc / nativeAd / nativeAe / nativeInit / nativeGetGbHost

`nativeInit` `0x4DB48C`、`nativeGetGbHost` `0x4DB4F4` 与 docs/16 的结论一致（`CMP W0,#2` + `CSEL` 选域名；`strb w19,[x8]` 写 `0x7FB510` 的 `RunEnv` 字节，该槽已确认写者只有 `nativeInit`）。`nativeAc` 为 76 字节 `mmap` 载荷自检，见 docs/16 第 5 节。`nativeAd` / `nativeAe` 语义**已闭合（2026-12-11）**：`nativeAd` 组 `N_TDO_CHECK`（uid/utk/cgroup/oldid/sbt/ts/sign）起线程 5×60s 上报 `gateway2-tcp-spam:8090`，Java 侧无调用者；`nativeAe` 是采集启动器（nib `0x11→0x22→0x44/0x88` 的状态机、`N_ENV_CHECK`、3×10s），由 `InfoGather.x()` 驱动——见 `docs/22` §四 与 `evidence/libincite-native-ae-6445.txt`。`0x7FB510` 的**写者已闭合（2026-12-11）**：全镜像只有 `nativeInit` 的 `0x4DB4C4 strb w19,[x8]` 一处
（写入 `w2` 低 8 位 `RunEnv`），另有 5 处读取（`0x4DB4BC/0x4DB520/0x50124C/0x5057C8/0x505D7C`）；其中
`0x5057C8`/`0x505D7C` 即 nativeAd/nativeAe 线程按 `0x804502 == 2` 选测试网关。旧 UNVERIFIED（`sub_501208`/
`sub_505774`/`sub_505C54` 是否写该槽）随之关闭：都不写。证据：`evidence/libincite-7fb510-writer-6445.txt`。

### 2.7 `0x804500`：`cs[10]` 的采集状态字（2026-12-10 新增，同日修订）

`sub_501F70`（`0x501F70`）返回 `*(uint8_t*)0x804500`：

```asm
501f84  adrp x10,#0x804000
501f8c  ldrb w0,[x10,#0x500]
501fa8  ret
```

`libsoulpower` 的 `SoulPowerful.h` 用 GOT `0x51A418` 间接调用它：真机 GOT = `libIncite base+0x39C0`，`0x39C0` 是 thunk（`bl 0x2386E0`（`b 0x259BC0` 的 Virbox 块）→ `br 0x501F70`）。因此 `cs[10]` = `*(uint8_t*)0x804500` = 该 dword 的低字节。

- **该 dword 是 `0x400 | 采集状态`，不是进程盐**（重启实测，`evidence/cs-native-6445.txt` §9）：pid 20167 启动后 0.2–6.4 s = `0x11`、8.5 s 起 = `0x33`、21:45 = `0x00000433`；pid 18291 在上传完成后 = `0x00000477`。状态机与 `InfoGather.aa` 同构（`0x00 → 0x11 → 0x33 → 0x77`），两者通常同刻相等、偶有瞬时不同步。
- `0x804500` 位于第 3 个 `PT_LOAD`（`va 0x7fde30, filesz 0x1dc0, memsz 0xc6c8`）的 `.bss`，磁盘 `.so` 不含初值；静态扫描无直接 `str/strb` xref（写入经指针间接完成，`JNI_OnLoad` 的 `memcpy` 只覆盖 `0x8044E0` 的变长串，pid 18291 为 10 字节 `"pz.n|hv.c|"`、pid 20167 为 5 字节 `"pz.n|"`）。
- `cs[11]` 与 Incite 无关，来自 `libsoulpower`：`(十进制个位 << 4) | (v50 & 0xF)`，其中十进制串由 `0x385584-0x385608` 从栈地址 `x29-0xa8` 生成，`v50` 来自 `0x381848`（`"/fingerprint/"` URL 解析）。完整证据见 `evidence/cs-native-6445.txt` §11。

## 3 结论

- libIncite 的 JNI 注册表以 `0x7CA318` 为准，**函数边界要按 `sub` 指令切**；IDA 自动分析会把 `0x4DB698` 误扩成包含 `nativeAt`/`nativeIp`/`nativeAb`/`nativeAg`/`nativeBb` 的大函数。
- `nativeAt` = `openat` 包装（可静态看穿）。
- `nativeIp` = IAT thunk 到 `0x500E14`（`StartICMP` 异步探测线程），不是 VM 化点（见 §2.2、`docs/22` §3）。
- `nativeAb` = 反注入/反调试总检，字符串清单已完整落盘。
- `nativeAg` = 用固定 key `common_security_risk_self` 查 `SConfiger.NEW_ITEMS` 的开关判定。
- `nativeBb` = 读 `0x7FB518` 指向字节。

## 4 复现

```powershell
python tools\jni_scan.py _work\dump\incite_image.bin
python tools\_inc_jnitab.py          # 解析 0x7CA318
python tools\_inc_reg.py             # 反汇编注册函数 0x4DB934
python tools\_inc_at.py              # nativeAt/nativeIp/nativeAb/nativeAg/nativeBb 汇编
python tools\_inc_got.py             # 解析 IAT thunk 与 0x7FB510/0x7FB518
python tools\_inc_abstr.py           # 提取 nativeAb 字符串清单
```

## 修订记录（2026-12-10）

1. §2.2：`nativeIp` 的 IAT 目标偏移由 `0x264E14` 更正为 `0x500E14`（`0x73E4066E14 − 0x73E3B66000`；旧值隐含错误基址 `0x73E3E02000`），并删除「`[anon:.bss]` 非 AArch64 字节码 / VM 化」结论，改为 `StartICMP` 线程调度（与 `docs/22` §3 一致）。
2. §2.5：`0x7FB518` 语义由「nativeInit 环境标志的镜像字节」更正为 `nib` 流程状态字节（`0x11/0x22/0x44/0x88`），写者 `sub_504310`/`sub_505774`，`nativeInit` 写的是 `0x7FB510`；GOT 值 `0x73E436A502` 标 UNVERIFIED。
3. §2.6：与 §2.5、`docs/16` §6/§12 统一 `0x7FB510` 写者口径（仅确认 `nativeInit`，其余写者 UNVERIFIED），补充 `nativeAd` 已注册无调用点。
4. §3：`nativeIp` 结论行同步更正（非 VM 化点）。
5. 文首新增复现状态：`incite_image.bin`、`inc2.bin` 缺失，地址级结论无法复核。

