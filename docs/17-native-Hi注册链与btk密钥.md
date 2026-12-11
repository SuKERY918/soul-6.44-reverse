# 17 - Native 注册链：Hi.bth/btk、ParamsInterceptor 与指纹 key

> 6.44.5 复核（2026-12-11）：本章 §1–§6 已可由公开样本 dump 静态复核，证据见
> `evidence/native-hi-fingerprint-6445.txt`，复算脚本 `tools/hi_calc.py`、`_work/hi17.py`。

## 1 结论

`cn.soulapp.android.ghost.Hi`、`cn.soulapp.baseutility.fingerprint.ParamsInterceptor`、
`cn.soulapp.android.soulpower.SoulPowerful` 三类 native 方法都由 **libsoulpower.so** 注册
（不是 libGTNetwork），且落在**同一个注册函数**里：

| Java 方法 | jni 签名 | native fn（镜像 vaddr） |
|---|---|---|
| `Hi.bth` | `(JLjava/lang/String;)Ljava/lang/String;` | `0x3863A0` |
| `Hi.btk` | `()Ljava/lang/String;` | `0x386458` |
| `ParamsInterceptor.cGetAt` | `()Ljava/lang/String;` | `0x38649C` |
| `ParamsInterceptor.cGetMeituanId` | `()Ljava/lang/String;` | `0x3866A8` |

- **`Hi.btk()` 返回常量 `common_security_risk_time_hex`**（29 字节）：函数内 static 缓冲 `0x51A548`
  里存的是密文（`0x320CA0` 起），读取时逐字节 `^ 0x1F`。
- 该串是 `SConfiger` 开关名：`jy/f.java:236-238`，开关为真（或开关名为空）时调 `Hi.bth`，否则回退 `Long.toHexString`。
- **`Hi.bth(t, str)`** 返回 `"%llx"` 串，倒数第二位替换成校验字符：
  `chk = *(u32*)0x51A570 ^ (((t/60000) ^ atoi(str)) & 0xF)`，字符 `chk<10 ? '0'+chk : 'W'+chk`。
  基值 `0x51A570` = **厂商码**（`0x398034` 取小写 `Build.BRAND` 加 `"|"` 后匹配 19 个品牌关键字，
  1..15；另有 `lower(BRAND)==lower(ro.product.brand)` 前置校验；见 §4.1），**不是随机数**；本机 `OnePlus` → 8。
- **指纹 key**：`cGetMeituanId()` = `"soulapp123!@#"`（13B，hex 常量 `^0x34` 得到）；
  `cGetAt()` = `hex(epoch_ms)`（`gettimeofday` → `usec/1000` → `"%lu"` → `stoul` → 十六进制）；
  指纹 `sign` = `Base64(DES/ECB/PKCS5(deviceId + "-" + at_ms, "soulapp123!@#"))`。

## 2 定位方法

`JNIEnv->RegisterNatives` 在 `JNINativeInterface` 里偏移 **0x6B8**。全过程只用镜像 + capstone，不依赖 frida：

```python
# 1) 扫所有 ldr xN,[xM,#0x6b8]
for off in range(0, len(img)-4, 4):
    for i in Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(img[off:off+4], off):
        if i.mnemonic == 'ldr' and '#0x6b8]' in i.op_str: hit(off)
# 2) 对每个 hit 回扫 0x80 字节，跟踪 adrp xN,#page + add xN,xN,#imm，得出 FindClass 用的类名地址
```

> 复现状态：**已闭**。镜像为 6.44.5 公开样本（`samples/Soul_6.44.5.apk`）运行期 dump：
> `_work/dump/sp_full.bin`，base `0x7410e7a000`，md5 `d3a2b48ae87e61d2089372106c962a1c`，`vaddr == 文件偏移`。
> 磁盘 `.so` 的 `.rodata` 被 Virbox 加密、`.rela.plt` 被清空（size=0），所以字符串搜索与 PLT→dynsym
> 映射不可用；本章地址一律用镜像 vaddr，§7 中标注「判定」的符号名为行为推断。

### 2.1 libGTNetwork（base 0x7441EC3000）

- `JNI_OnLoad` 从 `0x3B20`（导出 `initEnv`）跳 `0xE63D0`，后者 `str w2,[x10+0xF6858]`。
- 全镜像只有两处 `ldr #0x6b8`：`0xCB9B0`、`0xE6650`。
- `0xE6600` 处注册 **`cn/soulapp/android/ghost/Ghost`**（字符串 `0xE3348`），表在 **`0xF57F8`**，`w3=4`：

| name | sig | fn |
|---|---|---|
| `initNative` | `(I)V` | `0xE63D0` |
| `start` | `()Ljava/lang/String;` | `0xE614C` |
| `vboxNative` | `()I` | `0xE6004` |
| `blNative` | `()I` | `0xE645C` |

libGTNetwork 的字符串池里**没有** `bth`/`btk`/`cGetAt`/`cGetMeituanId`。

### 2.2 libsoulpower 的注册点（6.44.5）

| 类 | 类名串 | 注册点 | 说明 |
|---|---|---|---|
| `ParamsInterceptor` | `0x317A79` | `0x386724` | 2 条表（`cGetMeituanId`/`cGetAt`） |
| `Hi` | `0x3187E0` | `0x3867C8` | 2 条表（`bth`/`btk`），`w3=2` |
| `SoulPowerful` | `0x315310` | `0x386884` | 17 条表 @`0x4E8688`（0x198 字节），`w3=0x11` |

二次路径 `0x386924`：先用 `0x38CB74`（`Build.BRAND`）取串，再把上述三类**重新注册一遍**，
`0x386A00` 依次调用 8 个 init：`0x38EF48 / 0x396870 / 0x3940C0 / 0x390C68 / 0x397710 / 0x3977C4 / 0x3A10A0 / 0x397A38`。

`0x3867C8`（Hi）关键汇编：

```asm
3867e0  adrp x1,#0x318000 ; add x1,x1,#0x7e0   ; "cn/soulapp/android/ghost/Hi"
3867f0  ldr x8,[x0] ; ldr x8,[x8,#0x30] ; blr x8   ; FindClass
386800  adrp x8,#0x307000  ; add x8,x8,#0x9f3       ; "bth"
386804  adrp x9,#0x31e000  ; add x9,x9,#0x3d3       ; "(JLjava/lang/String;)Ljava/lang/String;"
386808  adrp x10,#0x386000 ; add x10,x10,#0x3a0     ; fn 0x3863A0
38680c  adrp x11,#0x309000 ; add x11,x11,#0x360     ; "btk"
386810  adrp x12,#0x309000 ; add x12,x12,#0x32a     ; "()Ljava/lang/String;"
386814  adrp x13,#0x386000 ; add x13,x13,#0x458     ; fn 0x386458
386830  stp x8,x9,[sp,#8] ; stp x10,x11,[sp,#0x18] ; stp x12,x13,[sp,#0x28]
386848  mov w3,#2
38684c  ldr x8,[x8,#0x6b8] ; blr x8                  ; RegisterNatives
```

## 3 Hi.btk

```asm
386458  sub sp,sp,#0x30 ; …栈保护…
386474  bl 0x397B68
386478  …canary 检查… RET
```

`0x397B68` 是函数内 static 的 C++ 惯用形态：

- 缓冲 `0x51A548`：`{begin, end, cap|1}` 24 字节；`end = begin+0x1D`
- guard 字节 `0x51A560`：`ldarb` 检查 → `__cxa_guard_acquire`（`0x4DBA20`）→ 初始化 →
  `__cxa_guard_release`（`0x4DBA30`）；异常路径 `__cxa_guard_abort`（`0x4DBA40`）
- 初始化：`operator new(0x1D)`（`0x4DB310`），从 `0x320CA0` 拷 29 字节，填 `0x51A548`；
  再 `__cxa_atexit(fn=0x397CFC, arg=&0x51A548, dso=0x4E8680)`（`0x4DB2B0`）
- 析构 `0x397CFC`：`begin=[arg]`；非空则 `operator delete`
- 读取：`ldp begin,end,[0x51A548]` → 逐字节 `^0x1F` → `std::string` → `NewStringUTF`

密文（`0x320CA0`，29B）：

```
7c7072727071406c7a7c6a6d766b66406d766c74406b76727a40777a67
```

`^0x1F` → `common_security_risk_time_hex`。

## 4 Hi.bth

`0x3863A0`：`GetStringUTFChars`（`+0x548`）→ `atoi`（`0x4DB630`）→ `ReleaseStringUTFChars`（`+0x550`）
→ `0x397D50(env, t, arg2)`。

`0x397D50`：

```asm
397d78  adrp x2,#0x30A000 ; add x2,x2,#0xE98   ; "%llx" @0x30AE98
397d8c  sub x0,x29,#0x30                        ; char buf[32]
397d90  mov w1,#0x20 ; mov x3,x20
397d9c  bl  0x4DB640                            ; snprintf(buf,32,"%llx",t)
397da4  bl  0x4DB300                            ; strlen
397e34  cmp x21,#1 ; b.hi continue              ; len<=1 → 原样返回
397e60  adrp x8,#0x51A000 ; add x8,x8,#0x568
397e68  ldar x8,[x8] ; cmn x8,#1 ; b.eq skip    ; std::once_flag @0x51A568
397e74  stp x9,x8,[sp,#0x30]                    ; 闭包（env 指针所在栈槽）
397e80  mov x0,&flag ; mov x1,&closure ; mov x2,0x397FD4
397e94  bl  0x4DB5C0                            ; __call_once(flag, arg, fn)
397e98  ldr w22,[0x51A570]                      ; chk 基值
397ea0  bl  0x4DBC70                            ; 无参副作用调用，结果未用（疑 rand）
397ea4  M = 0x45E7B272F608770F
397eb4  smulh x8,x20,x8 ; lsr x9,x8,#0x3f ; add w8,w9,w8,lsr#14   ; t/60000
397ec0  eor w8,w8,w19                           ; ^= atoi(str)
397ec4  and w8,w8,#0xf
397ec8  eor w8,w22,w8                           ; chk
397ed0  '0'/'W'(0x57) 选择，add chk
397efc  sturb w8,[x9,#-2]                       ; buf[len-2]
397f1c  NewStringUTF
```

即 `chk = (u32@0x51A570) ^ (((t / 60000) ^ atoi(str)) & 0xF)`，
字符 `chk<10 ? '0'+chk : 'W'+chk`（`'W'=0x57`，`+10..15` 正好是 `'a'..'f'`）。
`0x45E7B272F608770F = ceil(2^78 / 60000)`，`(t*M)>>78 = floor(t/60000)`。
`t=1796210426000` 时 `t/60000 = 29936840`。

### 4.1 `0x51A570` = Build.BRAND 厂商码（已逐位还原）

写入：`__call_once` 回调 `0x397FD4` 取 `env` 调 `0x398034`，`str w0,[0x51A570]`。

`0x398034(env)`（`0x398034`–`0x399F9C`）：

1. `bl 0x38CB74` = `Build.BRAND` 串（`0x305039`/`0x31AF8E`）；`strlen >= 0x17` → 返回 0（`0x399F9C`）。
2. `0x39A5D4` = 小写拷贝（仅 `'A'..'Z'` → `c|0x20`）。
3. 两个系统属性小写值：`0x302F60` 16B `^0x1F` = `ro.product.brand`，`0x3982F0` 23B = `ro.product.manufacturer`；
   `sub_4DB590` = `__system_property_get`。
4. 搜索串 = `lower(Build.BRAND) + "|"`（`0x3985F0`–`0x398670`）；前置 `strcmp(lower(BRAND), lower(ro.product.brand))`
   （`0x398724 bl 0x4DB350`）不等 → 返回 0；`lower(ro.product.manufacturer)` 只读入并释放，**不参与搜索（诱饵）**。
5. 19 个关键字（首字符 `push_back`，其余 `^0x1F`）按代码顺序 `strstr`，**首个命中**返回厂商码：

   | 码 | 关键字 | 码 | 关键字 |
   |---|---|---|---|
   | 1 | huawei | 8 | oneplus |
   | 2 | xiaomi / redmi | 9 | zte / nubia |
   | 3 | oppo / realme | 10 | google / pixel |
   | 4 | vivo | 11 | wiko / hinova |
   | 5 | samsung | 12 | sony |
   | 6 | honor | 13 | tianyi |
   | 7 | meizu | 14 | lenovo |

   全不命中 → 15（`0x399654`）。命中存根 `mov w19,#k`：`0x399750`=1、`0x399820`=2、`0x3998F4`=3、
   `0x39995C`=4、`0x3999C4`=5、`0x399A2C`=6、`0x399A94`=7、`0x399AF8`=8、`0x399BC0`=9、
   `0x399C90`=10、`0x399D5C`=11、`0x399DC4`=12、`0x399DE0`=13、`0x399DFC`=14、`0x399654`=15；
   共享 `strstr` 循环 `0x39965C`；关键字块 `0x3987C4`(huawei) … `0x399580`(lenovo)。

本机 `Build.BRAND=OnePlus` → `0x51A570 = 8`（低 4 位参与 chk）。复算：`python tools\hi_calc.py vendor --brand OnePlus`。

## 5 指纹 native key

### 5.1 cGetMeituanId ≠ 美团，是 DES 密钥

`0x3866A8`：`0x38E088("475b4158554444050607157417" @0x31535B, out, 0x64)`

`0x38E088`：`strlen` → 每两个 hex 字符解一字节 → `movi v0.16b,#0x34` 向量化 `eor`（标量尾路径同 `#0x34`）→ NUL。

```
0x47 0x5b 0x41 0x58 0x55 0x44 0x44 0x05 0x06 0x07 0x15 0x74 0x17
 ^0x34 →
 's'  'o'  'u'  'l'  'a'  'p'  'p'  '1'  '2'  '3'  '!'  '@'  '#'
```

13 字节 `soulapp123!@#`。`DESKeySpec(str.getBytes())` 只取前 8 字节 → 实际 DES key `soulapp1`。

### 5.2 cGetAt = hex(epoch_ms)

`0x38649C`：

```asm
3864c4  bl   0x38CB74                       ; Build.BRAND 串（交给可选回调）
3864cc  add  x0,sp,#0x20 ; mov x1,#0          ; gettimeofday(&tv, NULL)
3864d8  bl   0x4DB5F0
3864dc  ldp  x9,x10,[sp,#0x20]               ; tv_sec, tv_usec
3864e0  M2 = 0x20C49BA5E353F7CF
3864f0  smulh/asr/add → x10 = usec/1000
3864fc  madd x3,x9,#1000,x10                 ; 毫秒
38651c  bl   0x4DB640                        ; snprintf("%lu"@0x31AF8A, 20, ms)
38652c  ldr  x8,[0x51A438] ; cbz ; blr        ; 可选回调 (brand, buf)，值 0x73f2157488（anon rw 段）
386538  strlen ; 386598 memcpy 到 std::string
3865ac  bl   0x4DB650                        ; std::stoul(str,0,10)
3865b8  bl   0x3829E8                        ; ulong → 十六进制串
```

即 `cGetAt() = hex(当前毫秒时间戳)`；先落十进制串再 `stoul`，是为了让 `0x51A438` 的回调能替换时间。

### 5.3 sign 与请求头

`fingerprint/a.java:80` 等价于 `DES/ECB/PKCS5Padding`（`Cipher.getInstance("DES")`），
key 来自 `DESKeySpec(key.getBytes())`，输出走自定义 Base64（字母表标准）。

`ParamsInterceptor.java:50-70`：

```
at   = Long.toHexString(f134252d)                       ; 毫秒
sign = Base64(DES-ECB-PKCS5(f134249a + "-" + f134252d, cGetMeituanId())).trim()
apv  = f134251c   tk = f134250b   sthor = f134253e（非空才加）
sdkv = 2.0.26     pv = 2.0.26.81.18   gh = e895d5e   os = android
User-Agent = "Dalvik/2.1.0 (Linux; U; Android <ver>; <BRAND>/<DEVICE> Build/<ID>)"
```

构造链：`Utility.java:139` → `FingerService.g(ctx, f134187i, f134188j, f134189k, cb)`
（`Utility.java:445-448`：`f134187i=str`、`f134188j=str2`、`f134189k=str4`）→
`FingerService.java:208` `new ParamsInterceptor(str, str3, str2, j11, SoulPowerful.i(ctx, j11/1000, gfh+"/fingerprint/androidUpload", ""))`。
因此 `f134249a = f134187i`（deviceId，`soulDeviceID` 渠道）、`f134250b = f134189k`、`f134251c = f134188j`。

## 6 导入符号解析

`libsoulpower` 的 PLT 桩形如 `adrp x16,#0x510000; ldr x17,[x16,#imm]; br x17`。
6.44.5 的 `.rela.plt` 已被清空（`size=0`），PLT→dynsym 无法静态映射；下表「来源」列：
「运行期」= 6.44.0 时代用 GOT→maps→符号解析得到，「判定」= 本次按调用形态/参数量推断。

| PLT | 符号 | 来源 |
|---|---|---|
| `0x4DB2B0` | `__cxa_atexit(fn,arg,dso)`（三参） | 判定（旧表误记 `pthread_once`） |
| `0x4DB2F0` | `__stack_chk_fail` | 运行期 |
| `0x4DB300` | `strlen` | 运行期 |
| `0x4DB310` | `operator new` | 运行期 |
| `0x4DB320` | `memcpy` | 运行期 |
| `0x4DB330` | `operator delete` | 运行期 |
| `0x4DB340` | `std::__ndk1::__throw_length_error` | 运行期 |
| `0x4DB430` | `std::__ndk1::basic_string::push_back` | 运行期 |
| `0x4DB4A0` | `std::__ndk1::basic_string::basic_string(const&)` | 运行期 |
| `0x4DB5C0` | `std::__ndk1::__call_once(flag,arg,fn)` | 运行期 |
| `0x4DB5F0` | `gettimeofday(tv, 0)` | 判定 |
| `0x4DB630` | `atoi` | 运行期 |
| `0x4DB640` | `snprintf` | 运行期 |
| `0x4DB650` | `std::__ndk1::stoul(str, idx, base)` | 判定（对象指针入参） |
| `0x4DBA20` | `__cxa_guard_acquire` | 判定 |
| `0x4DBA30` | `__cxa_guard_release` | 判定 |
| `0x4DBA40` | `__cxa_guard_abort` | 判定 |
| `0x4DBC70` | 疑 `rand`（`bl` 后结果未用） | 判定 |

## 7 复现脚本

```powershell
python tools\hi_calc.py btk                          # 密文 ^0x1F
python tools\hi_calc.py vendor --brand OnePlus       # 厂商码（8）
python tools\hi_calc.py bth --t 1796210426000 --arg2 0 --brand OnePlus
python tools\hi_calc.py key                          # hex 常量 ^0x34
python tools\hi_calc.py sign --device-id <id> --ms 1796210426000
python _work\hi17.py tab                             # 读 0x4E8688 表
python _work\hi17.py dis 0x397D50 0x397F30           # bth 核心
python _work\hi_vendor_parse2.py                     # 19 个品牌关键字解码
```

## 8 仍未闭

1. `0x51A570` 厂商码的**真机取值已采样（2026-12-11）**：运行期 dump `sp_full.bin`（pid 18291，OnePlus PLQ110）
   中 `0x51A570 = 0x00000008`、`0x51A560`（once 标志）已置位、`0x51A548` 为 29 字节 key 串的堆指针，
   即 bth/btk 已初始化且厂商码 = **8**，与 §4.1 静态推算一致；剩余仅为「换品牌机复采」。
2. `off_7FB510` 的其它写者**已闭合（2026-12-11）**：全镜像扫描（LL/SC、指针消费污点、`adrp+add` 直取址、
   `memcpy` 目的段）确认唯一写点是 `nativeInit` 内 `0x4DB4C4 strb w19,[x8]`（`w2` 低 8 位，`RunEnv`），
   其余 5 处均为读取（`0x4DB4BC/0x4DB520/0x50124C/0x5057C8/0x505D7C`）；`0x8044E0` 的 memcpy 最远到
   `0x8044FF`，不触及 `0x804502`。证据：`evidence/libincite-7fb510-writer-6445.txt`、`_work/inc7fb510.md`。
3. `U8rFMc79Y*-mXZQi` 用途**已闭合（2026-12-11）**：ICMP 隐蔽上报载荷的 AES-128-CBC 密钥
   （IV `jTGU6wnygEH*h83u`），定义 `0x3C7D25`、唯一引用点 `0x500B04`（`0x500398`，经 `StartICMP` 调用），
   见 `docs/16` §9.3 与 `evidence/libincite-icmp-payload-6445.txt`。
4. libIncite `nativeAd` / `nativeAe` 语义**已闭合（2026-12-11，`docs/22` §四 + `evidence/libincite-native-ae-6445.txt`）**：`nativeAd` = `N_TDO_CHECK` 上报（5×60s），`nativeAe` = 采集启动器（`N_ENV_CHECK`，3×10s，nib `0x11→0x22→0x44/0x88`）；`nativeIp` 归 `docs/22`，`nativeAt`/`nativeAg` 归 `docs/18`。

本章与 `docs/22` 无重叠：`docs/22` 只讲 auth / GT / nativeIp，不含 `bth`/`btk`/`chk`/指纹 key。

## 修订记录

**2026-12-10**

1. §1：`jy/f.java:272` 更正为 `:236-238`，并按源码写明开关分支。
2. §2 增补复现状态（当时缺镜像）。
3. §3：`qword_51A548[0]` 明文观测改为「内存镜像里」。
4. §4：校验位魔数由「除以 1000」更正为 `ceil(2^78/60000)`。
5. §4：`(chk>=10)?87:48` 注释由 `'W'` 更正为 `'a'`，写回区间更正为 `'0'..'9' / 'a'..'f'`。
6. §7：`nativeIp` 归 `docs/22`，`nativeAt`/`nativeAg` 归 `docs/18`。

**2026-12-11（6.44.5 静态复核）**

1. §2 复现状态由 UNVERIFIED 改为已闭：公开 dump `sp_full.bin`（md5、base 见 §2），
   `_work/hi17.py` 可复跑；新增 §2.2 注册点总表（`ParamsInterceptor` `0x386724`、
   `SoulPowerful` `0x386884` 17 条 @`0x4E8688`、二次注册路径 `0x386924` + 8 个 init）。
2. §3 修正 btk 初始化形态：**函数内 static + `__cxa_guard_*` + `__cxa_atexit(0x397CFC)`**；
   `0x51A548` 是 `{begin,end,cap}` 三元组，不是 `qword` 数组；补 `0x4DB2B0` 三参 atexit 判定。
3. §4 修正 chk 公式与掩码顺序：`chk = w22 ^ (((t/60000)^arg2)&0xF)`；`w22 = *(u32*)0x51A570`；
   补 `__call_once(0x4DB5C0)` 调用形态、`0x4DBC70` 无参调用、`len<=1` 早退。
4. §4 闭合 `0x51A570` 来源：`0x397FD4` → `0x398034(env)`，输入 `Build.BRAND`（`0x38CB74`），
   **非 `rand()`/`getrandom`**；给出 `0x398034` 内 `bl` 统计。
5. 新增 §5「指纹 native key」：`cGetMeituanId`=`soulapp123!@#`（hex `^0x34`）、
   `cGetAt`=`hex(epoch_ms)`（`gettimeofday`+`stoul`+`0x3829E8`）、`sign`=DES/ECB/PKCS5+Base64、
   请求头与 `FingerService`/`Utility` 构造链。
6. §6 导入符号表补 `0x4DB5F0/0x4DB650/0x4DBA20/0x4DBA30/0x4DBA40/0x4DBC70`，并修正
   `0x4DB2B0` 的旧标注；新增「来源」列区分运行期解析与判定。
7. §7 复现脚本改指 `tools/hi_calc.py` + `_work/hi17.py`；§8 未闭项 1 改为「算法未逐位还原」。

**2026-12-11（第二轮：`0x51A570` 逐位闭合）**

1. 新增 §4.1：`0x398034` = 品牌厂商码分类器。搜索串 = `lower(Build.BRAND) + "|"`，前置
   `lower(BRAND)==lower(ro.product.brand)` 校验（不等→0），`ro.product.manufacturer` 只读不参与；
   19 个关键字（首字符独立 `push_back`、其余 `^0x1F`）按代码顺序 `strstr`，首个命中返回 1..15（表见 §4.1）。
2. §1 摘要同步：`0x51A570` = 厂商码，本机 `OnePlus` → 8。
3. §7 增 `vendor` 子命令与 `_work/hi_vendor_parse2.py`；`tools/hi_calc.py` selftest 36/36 PASS。
4. §8 未闭项 1 降级为「真机取值未采样」。
5. `evidence/native-hi-fingerprint-6445.txt` §4 重写为逐位算法 + 码表。
