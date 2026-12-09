# 19 - libsoulpower 的 JNI 表与指纹上报域

## 1 六张 JNINativeMethod 表（镜像 `soulpower_image.bin`，base `0x75A0CC3000`）

模板表位于 `.data` 段 `0x4E8EA8`–`0x4E91A8`，注册函数把模板 `ldp/stp` 拷到栈后调 `RegisterNatives`，所以**直接读模板**即可（表项已重定位为绝对地址）。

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

### 1.5 其余

- `cn/soulapp/android/ghost/Hi`：`bth (JLjava/lang/String;)Ljava/lang/String;`、`btk ()Ljava/lang/String;`（详见 `docs/17`）
- `cn/soulapp/baseutility/fingerprint/ParamsInterceptor`：2 个（`cGetMeituanId` / `cGetAt` 字符串可见）
- `cn/soulapp/android/soulpower/Identify`：`ime (Landroid/content/Context;)Ljava/lang/String;`
- `cn/soulapp/android/soulpower/utils/AESUtil`：`getKey` / `getIv`
- `cn/soulapp/android/soulpower/utils/DESUtil`：1 个
- `cn/soulapp/android/soulpower/utils/RSAUtil`：1 个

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

比对的特征串（16 条，全部提取自 `0x392A14`–`0x392C3C`）：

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

注意此版**没有** `xposed` / `edxposed` 裸串，与 libIncite 版（31 条，见 `docs/18`）不同；两套检测是独立维护的。

## 3 结论

- 指纹上报域由 `gfh(envType)` 运行期选定，0/1/2 分别对应 `fingerprint.soulapp.cn` / `pre-fingerprint.soulapp.cn` / `fingerprint.soulapp-inc.cn`。
- `ga()` 是 Android ID 读取器；`upIp()` 只是转发到 Java `InfoGather.upIp()`。
- `isHaveHookMoudle()` 是 maps 特征扫描，特征仅 11 条（不含 frida 服务端名与 `gum-js-loop` 等），比 incite 的 `nativeAb` 宽松。
- IM 加密与设备指纹的实现分别在 `SoulCrypt`（9 个）、`ImEncryptUtils`（7 个）、`Authentication`（6 个）三张表内，函数地址已定位，待逐个还原。

## 4 复现

```powershell
python tools\jni_scan.py _work\dump\soulpower_image.bin 0x75A0CC3000
python tools\jnitab2.py _work\dump\soulpower_image.bin 0x75A0CC3000 0x390cec 0x39412c 0x396904 0x3a111c
python tools\_sp_reg.py _work\dump\soulpower_image.bin 0x39334c 0x3933d0
python tools\_hookstr.py
```
