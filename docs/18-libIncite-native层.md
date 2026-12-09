# 18 - libIncite native 层：真实 JNI 表、函数分组与反注入清单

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

### 2.2 nativeIp（`0x4DB7AC`）→ thunk → VM

```asm
4db7ac  sub sp,sp,#0x30
4db7c4  mov x1,x2 ; mov x2,x3 ; mov w3,w4
4db7d4  bl  0x7C6E70
4db7f4  ret
```

`0x7C6E70` 是 IAT thunk：`return qword_7FC9F0()`。dump 时 `GOT[0x7FC9F0] = 0x73E4066E14`，即模块偏移 **`0x264E14`**，位于 `[anon:.bss]` 可执行段。

该处字节：

```
a2 85 cd 7f c3 b0 1a 80 13 94 c1 7f a3 85 cd 7f
a2 85 cd 7f bb b0 1a 80 6b 93 c1 7f a3 85 cd 7f ...
```

不是合法 AArch64 指令流（`a285cd7f` 反复出现 4 次），是**运行时解密的字节码/数据块**。结论：`nativeIp` 的实现被 VM 化，静态路径到此为止；要拿语义需在 `0x264E14` 设硬件断点或在解密后 dump 该页。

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

直接返回 `*GOT[0x7FB518]` 指向的字节。dump 时 `GOT[0x7FB518] = 0x73E436A502`（模块偏移 `0x804502`）。这是 `nativeInit` 写入的环境标志的镜像字节。

### 2.6 nativeAb / nativeAc / nativeAd / nativeAe / nativeInit / nativeGetGbHost

`nativeInit` `0x4DB48C`、`nativeGetGbHost` `0x4DB4F4` 与 docs/16 的结论一致（`CMP W0,#2` + `CSEL` 选域名；`strb w19,[x8]` 写 `0x7FB510`）。`nativeAc` 为 76 字节 `mmap` 载荷自检，见 docs/16 第 5 节。`nativeAd` / `nativeAe` 待补。

## 3 结论

- libIncite 的 JNI 注册表以 `0x7CA318` 为准，**函数边界要按 `sub` 指令切**；IDA 自动分析会把 `0x4DB698` 误扩成包含 `nativeAt`/`nativeIp`/`nativeAb`/`nativeAg`/`nativeBb` 的大函数。
- `nativeAt` = `openat` 包装（可静态看穿）。
- `nativeIp` = thunk 进 VM 页（`0x264E14`），是 6.44.5 新增的 VM 化点。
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
