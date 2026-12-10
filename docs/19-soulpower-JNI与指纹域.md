# 19 - libsoulpower 的 JNI 表与指纹上报域

> 复现状态：UNVERIFIED（缺 `_work/dump/soulpower_image.bin`）。本章地址级结论来自该运行时镜像，仓库内无法复核；JNI 明细可与 `evidence/jni-tables.txt` 交叉核对。

## 1 JNINativeMethod 表（镜像 `soulpower_image.bin`，base `0x75A0CC3000`）

`evidence/jni-tables.txt` 明细共 **7 组、67 条**：其中真正的 `JNINativeMethod` 表 **4 张、26 条**（§1.1 EnvDetection 4 + §1.2 ImEncryptUtils 7 + §1.3 SoulCrypt 9 + §1.4 Authentication 6），另 3 组是 `SoulPowerful`（16）、反射代理（23）、`0x4E9178` 密钥映射（2），见 §1.6。模板表位于 `.data` 段 `0x4E8688`–`0x4E9220`，注册函数把模板 `ldp/stp` 拷到栈后调 `RegisterNatives`，所以**直接读模板**即可（表项已重定位为绝对地址）。

### 1.1 `cn/soulapp/android/soulpower/EnvDetection`（0x39412C，w3=4，模板 `0x4E8F50`）

| name | sig | fn |
|---|---|---|
| `isHaveHookMoudle` | `()I` | `0x39334C` |
| `upIp` | `()I` | `0x393390` |
| `ga` | `(Landroid/content/Context;)Ljava/lang/String;` | `0x393DDC` |
| `gfh` | `(I)Ljava/lang/String;` | `0x393D2C` |

### 1.2 `cn/soulapp/android/soulpower/imlib/ImEncryptUtils`（0x390CEC，w3=7，模板 `0x4E8EA8`）

| name | sig | fn |
|---|---|---|
| `getUserIdKey` | `(Landroid/content/Context;)Ljava/lang/String;` | `0x39023C` |
| `decryptByDes` | `(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;` | `0x38FCC0` |
| `encryptByDes` | `(Landroid/content/Context;Ljava/lang/String;)[B` | `0x38F720` |
| `genImSign` | `(Landroid/content/Context;[BJ)Ljava/lang/String;` | `0x38F534` |
| `getImKey` | `()Ljava/lang/String;` | `0x38F4A4` |
| `encryptByDefDes` | `(Ljava/lang/String;)[B` | `0x39078C` |
| `decryptByDefDes` | `(Ljava/lang/String;)Ljava/lang/String;` | `0x3902FC` |

### 1.3 `cn/soulapp/android/soulpower/SoulCrypt`（0x396904，w3=9，模板 `0x4E90A0`）

| name | sig | fn |
|---|---|---|
| `c` | `([B[B[B)[B` | `0x395610` |
| `d` | `([B[B[B)[B` | `0x3957DC` |
| `b` | `([B[BB)I` | `0x39485C` |
| `a` | `([B[B[B)I` | `0x3949D8` |
| `e` | `([B)[B` | `0x3959BC` |
| `f` | `([B)[B` | `0x395B04` |
| `g` | `(Ljava/lang/String;)[B` | `0x395C58` |
| `h` | `([B[B)[B` | `0x396490` |
| `i` | `([B[B)[B` | `0x396680` |

### 1.4 `cn/soulapp/baseutility/Authentication`（0x3A111C，w3=6，模板 `0x4E91A8`）

| name | sig | fn |
|---|---|---|
| `cGetDeviceId` | `()Ljava/lang/String;` | `0x3A0858` |
| `cGenerateDeviceId` | `(Ljava/lang/String;Z)Ljava/lang/String;` | `0x3A09E8` |
| `cGetSMKEY` | `()Ljava/lang/String;` | `0x3A0C24` |
| `cCheckDeviceId` | `(Ljava/lang/String;Z)I` | `0x3A0C78` |
| `cCheckSimulator` | `()I` | `0x3A0DF8` |
| `cGetSmId` | `()Ljava/lang/String;` | `0x3A0E3C` |

`cGetDeviceId` 为无参签名（与 `evidence/jni-tables.txt:64`、jadx `Authentication.java:59` 一致）；`cCheckDeviceId` 返回值 0/-1/-2/-3 的语义与 `-3` 无触发路径的标注见 `docs/22` §1.2。

### 1.5 其余

- `cn/soulapp/android/ghost/Hi`：`bth (JLjava/lang/String;)Ljava/lang/String;`、`btk ()Ljava/lang/String;`（详见 `docs/17`）
- `cn/soulapp/baseutility/fingerprint/ParamsInterceptor`：2 个（`cGetMeituanId` / `cGetAt` 字符串可见）
- `cn/soulapp/android/soulpower/Identify`：`ime (Landroid/content/Context;)Ljava/lang/String;`、`mc (Landroid/content/Context;)Ljava/lang/String;`（jadx `Identify.java` 的 `private native String mc(Context)` 声明；返回值在 `Identify.b()` 里被 `toUpperCase` 后使用。签名按 Java 声明推得，镜像缺失，标 UNVERIFIED）
- `cn/soulapp/android/soulpower/utils/AESUtil`：`getKey` / `getIv`
- `cn/soulapp/android/soulpower/utils/DESUtil`：1 个
- `cn/soulapp/android/soulpower/utils/RSAUtil`：1 个

### 1.6 其余 3 组表（`evidence/jni-tables.txt` 明细）

| 表地址 | 条数 | 说明 |
|---|---|---|
| `0x4E8688` | 16 | `SoulPowerful` 表；索引 8 槽位 `0x4E8748` 空缺（缺 `SoulPowerful.g`） |
| `0x4E89A8` | 23 | 反射代理表（`getDeviceId`/`getImei`/`getProperty`/`getInstalledPackages` 等，29 槽中 6 槽空缺）；Java 注册类未定位，勿与 `Authentication` 混淆 |
| `0x4E9178` | 2 | `getDESV2Key` / `encrypt` |

## 2 `EnvDetection` 逐函数

### 2.1 `gfh(int)` —— 指纹上报域三选一

```asm
393d58  ldr x8,[x0] ; ldr x8,[x8,#0x538]      ; NewStringUTF
393d64  blr x8                                 ; 先建一个默认串（丢弃）
393d68  cmp w20,#2  ; b.eq 0x393d9c
393d70  cmp w20,#1  ; b.eq 0x393d8c
393d78  cbnz w20, ret                          ; 其它值直接返回
393d7c  x1 = 0x3153EC                          ; https://fingerprint.soulapp.cn
393d8c  x1 = 0x305DC2                          ; https://pre-fingerprint.soulapp.cn
393d9c  x1 = 0x31D70E                          ; https://fingerprint.soulapp-inc.cn
393da8  NewStringUTF(env, x1)
```

| 入参 | 返回 |
|---|---|
| 0 | `https://fingerprint.soulapp.cn` |
| 1 | `https://pre-fingerprint.soulapp.cn` |
| 2 | `https://fingerprint.soulapp-inc.cn` |
| 其它 | 空/默认 |

### 2.2 `ga(Context)` —— 取 Android ID

```asm
393e04  cbz x2, 0x393fc4                ; context==NULL → 返回
393e08  FindClass("android/provider/Settings$Secure")
393e28  FindClass("android/content/ContentResolver")
393e48  GetMethodID(..., #0xf8)         ; getContentResolver
...                                     ; 再 GetStaticStringField(Settings.Secure."android_id")
393e80  NewStringUTF 前 ReleaseStringUTFChars
```

即 `Settings.Secure.getString(ctx.getContentResolver(), Settings.Secure.ANDROID_ID)`。

### 2.3 `upIp()` —— 调 Java 侧 `InfoGather.upIp()`

```asm
38ca3c  x1 = 0x30F546                   ; cn/soulapp/android/soulpower/InfoGather
38ca4c  FindClass
38ca64  x2 = 0x31BCA0 = "upIp"
38ca68  x3 = 0x30E720 = "()V"
38ca6c  ldr x8,[x8,#0x388]              ; GetStaticMethodID
38ca80  blr x8
38ca94  bl 0x38CAD8                     ; CallStaticVoidMethodV
38caa4  ReleaseStringUTFChars
38caac  mov w0,#1
```

返回值恒 1（成功）。

### 2.4 `isHaveHookMoudle()` —— `/proc/self/maps` 特征扫描

`0x39334C` 尾调用 `0x39254C`：

```asm
392578  x0 = 0x31614B = "/proc/self/maps"
392580  x1 = 0x313FDE = "r"
39258c  bl 0x4DB740                     ; fopen
3925a0  w0 = 0x400
3925a4  bl 0x4DBA10                     ; operator new(0x400)
3925b8  bl 0x4DB9B0                     ; fgets
...                                     ; 逐行 strstr 比对
```

比对的特征串（11 条，全部提取自 `0x392A14`–`0x392C3C`）：

| 偏移 | 特征 |
|---|---|
| `0x392A14` | `eddalvikdx.jar` |
| `0x392A2C` | `eddexmaker.jar` |
| `0x392A5C` | `edconfig.jar` |
| `0x392A78` | `libriru_edxp.so` |
| `0x392A90` | `libwhale.edxp.so` |
| `0x392AD4` | `com.saurik.substrate` |
| `0x392B38` | `XposedBridge.jar` |
| `0x392B78` | `frida-agent` |
| `0x392BE4` | `libriru.so` |
| `0x392C04` | `libsubstrate.so` |
| `0x392C3C` | `magiskhide` |

注意此版**没有** `xposed` / `edxposed` 裸串，与 libIncite 版（`docs/18` §2.3 的 `nativeAb` 特征表，26 行/27 串）不同；两套检测是独立维护的。

## 3 结论

- 指纹上报域由 `gfh(envType)` 运行期选定，0/1/2 分别对应 `fingerprint.soulapp.cn` / `pre-fingerprint.soulapp.cn` / `fingerprint.soulapp-inc.cn`。
- `ga()` 是 Android ID 读取器；`upIp()` 只是转发到 Java `InfoGather.upIp()`。
- `isHaveHookMoudle()` 是 maps 特征扫描，特征仅 11 条（不含 frida 服务端名与 `gum-js-loop` 等），比 incite 的 `nativeAb` 宽松。
- IM 加密与设备指纹的实现分别在 `SoulCrypt`（9 个）、`ImEncryptUtils`（7 个）、`Authentication`（6 个）三张表内，函数地址已定位；`Authentication` 六方法与返回值语义已由 `docs/22` §1 闭合，SoulCrypt/ImEncryptUtils 的算法（DES key、MD5 K/S 表、`getUserIdKey` 白名单）已由 `docs/20` 还原，地址级反汇编仍为 UNVERIFIED（缺镜像）。

## 4 复现

```powershell
python tools\jni_scan.py _work\dump\soulpower_image.bin 0x75A0CC3000
python tools\jnitab2.py _work\dump\soulpower_image.bin 0x75A0CC3000 0x390cec 0x39412c 0x396904 0x3a111c
python tools\_sp_reg.py _work\dump\soulpower_image.bin 0x39334c 0x3933d0
```

> 原 `/proc/self/maps` 特征串提取脚本 `_hookstr.py` 未入库；`tools/_strscan.py`、`tools/_strdump.py` 只做串表扫描，不覆盖 §2.4 的 maps 扫描逻辑，§2.4 特征表按地址静态给出。
> 复现状态：UNVERIFIED（缺 `_work/dump/soulpower_image.bin`；上述命令无法执行，§1–§3 地址级结论同此）。

## 修订记录（2026-12-10）

1. §1 标题：「六张 JNINativeMethod 表」→「JNINativeMethod 表」；按 `evidence/jni-tables.txt` 明细统一为 **7 组 67 条**——真正的 `JNINativeMethod` 表 4 张 26 条（正文详列），另 3 组辅助表 41 条（§1.6）。
2. 新增 §1.6：补列 `0x4E8688`（16 条，缺 `SoulPowerful.g`）、`0x4E89A8`（23 条/29 槽，注册类未定位）、`0x4E9178`（2 条）三组表。
3. §1.4：补 `cGetDeviceId` 无参一致性说明与 `cCheckDeviceId` 语义交叉引用（`docs/22` §1.2）。
4. §1.5：`Identify` 补 `mc(Context)String`（jadx `Identify.java` 的 native 声明，签名推得标 UNVERIFIED）。
5. §2.4：特征串计数 16 → 11（与同节表格及 §3 结论一致）；§2.4 末尾 libIncite 口径 31 条 → `docs/18` §2.3 的 26 行/27 串。
6. §3：删除「待逐个还原」，改为 `Authentication` 已由 `docs/22` 闭合、算法结论由 `docs/20` 还原、地址级仍 UNVERIFIED。
7. §4：删除不存在的 `_hookstr.py` 命令行并说明替代脚本缺失；文首与文末补复现状态。

