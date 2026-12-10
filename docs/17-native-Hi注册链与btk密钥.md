# 17 - Hi 类 native 注册链与 btk 密钥

## 1 结论

`cn.soulapp.android.ghost.Hi` 的两个 native 方法由 **libsoulpower.so** 注册，不是 libGTNetwork：

| Java 方法 | jni 签名 | native fn（libsoulpower 镜像 vaddr） |
|---|---|---|
| `Hi.bth` | `(JLjava/lang/String;)Ljava/lang/String;` | `0x3863A0` |
| `Hi.btk` | `()Ljava/lang/String;` | `0x386458` |

`Hi.btk()` 返回常量字符串 **`common_security_risk_time_hex`**（29 字节）。该串是 `SConfiger` 的开关名：`jy/f.java:236-238`（`e(long)`）里 `Hi.a()` 取开关名、`SConfiger.getBoolean(strA, true)` 为真（或开关名为空）时调 `Hi.bth(...)`，否则回退 `Long.toHexString(j11)`。

## 2 定位方法

`JNIEnv->RegisterNatives` 在 `JNINativeInterface` 里偏移 **0x6B8**。全过程只用镜像 + capstone，不依赖 frida。

```python
# 1) 扫所有 ldr xN,[xM,#0x6b8]
for off in range(0, len(img)-4, 4):
    for i in Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(img[off:off+4], off):
        if i.mnemonic == 'ldr' and '#0x6b8]' in i.op_str: hit(off)
# 2) 对每个 hit 回扫 0x80 字节，跟踪 adrp xN,#page + add xN,xN,#imm，得出 FindClass 用的类名地址
```

> 复现状态：UNVERIFIED（缺 `_work/dump/gt_image.bin`、`_work/dump/soulpower_image.bin`）。本章 §1–§6 的注册函数地址、表地址、基址与反汇编均来自未入库的运行期内存镜像；磁盘 `.so` 的 `.rodata` 已被 Virbox 加密，`cn/soulapp/android/ghost/Hi`、`bth`、`btk`、`common_security_risk_time_hex` 等字符串在其上均搜不到，故除 `docs/16 §10` 的 GT 导出符号（可由磁盘 `.dynsym` 复核）外，本章无法由仓库静态复核。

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

libGTNetwork 的字符串池里**没有** `bth`/`btk`。

### 2.2 libsoulpower（base 0x75A0CC3000）

- 字符串：`cn/soulapp/android/ghost/Hi` @`0x3187E0`、`bth` @`0x3079F3`、`btk` @`0x309360`。
- 三者的 32/64 位绝对指针引用均为 0 —— 表用 `adrp+add` 运行时算址，指针搜索无效。
- 全镜像 23 处 `ldr #0x6b8`，回扫后 `0x38684C` 与 `0x386AE0` 命中 `0x3187E0 / 0x3079F3 / 0x309360`。
- **`0x3867C8` 就是 Hi 的注册函数**：

```asm
3867e0  adrp x1,#0x318000 ; add x1,x1,#0x7e0   ; "cn/soulapp/android/ghost/Hi"
3867f0  ldr x8,[x0] ; ldr x8,[x8,#0x30] ; blr x8   ; FindClass
386800  adrp x8,#0x307000  ; add x8,x8,#0x9f3       ; "bth"
386804  adrp x9,#0x31e000  ; add x9,x9,#0x3d3       ; "(JLjava/lang/String;)Ljava/lang/String;"
386808  adrp x10,#0x386000 ; add x10,x10,#0x3a0     ; fn 0x3863A0
38680c  adrp x11,#0x309000 ; add x11,x11,#0x360     ; "btk"
386810  adrp x12,#0x309000 ; add x12,x12,#0x32a     ; "()Ljava/lang/String;"
386814  adrp x13,#0x386000 ; add x13,x13,#0x458     ; fn 0x386458
386830  stp x8,x9,[sp,#8]      ; name,sig
386834  stp x10,x11,[sp,#0x18] ; fn,name
386838  stp x12,x13,[sp,#0x28] ; sig,fn
386848  mov w3,#2
38684c  ldr x8,[x8,#0x6b8] ; blr x8
```

同一函数在 `0x3868E8` 用 `0x11` 条表注册 `0x315310` 指的另一个类；在 `0x386A64` 用 2 条表注册 `0x317A79` 指的类；`0x386AE0` 再注册一次 Hi（两处同表）。

## 3 Hi.btk

```asm
386458  sub sp,sp,#0x30 ; …栈保护…
386474  bl unk_397B68
386478  …canary 检查… RET
```

`sub_397B68`：`call_once` 初始化后把 `qword_51A548`（29 字节堆串）逐字节 `^ 0x1F` 推入 `std::string`，再 `NewStringUTF`（JNI op `0x538`）返回。

- 密文常量：`0x320CA0` 起 29 字节
  `7c7072727071406c7a7c6a6d766b66406d766c74406b76727a40777a67`
- `^ 0x1F` → `common_security_risk_time_hex`
- 内存镜像里 `qword_51A548[0]=0x745E117C20`，堆上已是明文，说明 btk 至少执行过一次（该镜像已缺，见 §2 复现状态）。

## 4 Hi.bth

`0x3863A0`：

```asm
3863cc  CBZ X3, loc_386418          ; str==NULL 时跳过
3863e0  ldr x8,[x8,#0x548]          ; GetStringUTFChars
3863f4  bl  unk_4DB630              ; atoi(chars)
3863fc  mov w22,w0
386408  ldr x8,[x8,#0x550]          ; ReleaseStringUTFChars
38641c  mov x0,x20 ; mov x1,x19 ; mov w2,w22
386428  bl  unk_397D50              ; 核心
```

`sub_397D50(env, jlong t, int arg2)`：

```asm
397d78  adrp x2,#0x30A000 ; add x2,x2,#0xE98   ; fmt = "%llx" @0x30AE98
397d8c  sub x0,x29,#0x30                        ; char buf[32]
397d90  mov w1,#0x20
397d94  mov x3,x20                              ; t
397d9c  bl  0x4DB640                            ; snprintf(buf,32,"%llx",t)
397da4  bl  0x4DB300                            ; strlen
397db8  …  std::string 构造（SSO<23 / 堆分配）
397e9c  ldr w22,[x8,#8]?                        ; v33 = qword_51A568[1]
```

校验位计算（反编译）：`chk = (qword_51A568[1] ^ ((t * 0x45E7B272F608770F) >> 78) ^ arg2) & 0xF`。`0x45E7B272F608770F = ceil(2^78 / 60000)`，`(t * M) >> 78 = t / 60000` 向下取整（实测 `t=1796210426000` 时得 `29936840`，与 `t/60000` 一致），即 `chk = (rand ^ (t/60000) ^ atoi(str)) & 0xF`。

写回：

```asm
397edc  v35 = (chk>=10) ? 87 : 48        ; 'a' : '0'
397ef0  v36 = v35 + chk                  ; '0'..'9' / 'a'..'f'
397efc  buf[len-2] = v36                 ; 覆盖倒数第二个字符
397f1c  NewStringUTF                     ; 返回
```

即返回值 = `"%llx"` 格式化串，**倒数第二位被换成十六进制校验字符**。

## 5 导入符号解析

`libsoulpower` 的 PLT 桩形如 `adrp x16,#0x510000; ldr x17,[x16,#imm]; br x17`，读 GOT 得运行时地址，减去 maps 段基址得文件偏移，再用 `tools/sym_at.py` 在 `libc.so` / `libc++_shared.so` 的 `.symtab` 里查符号。

| PLT | GOT | 符号 |
|---|---|---|
| `0x4DB630` | `0x510330` | `atoi`（`mov x1,xzr; mov w2,#0xa`） |
| `0x4DB640` | `0x510338` | `snprintf` |
| `0x4DB2B0` | `0x510170` | `pthread_once` |
| `0x4DB300` | `0x510198` | `strlen`（`0x1010101...` 掩码） |
| `0x4DB310` | `0x5101A0` | `operator new`（`_Znwm`） |
| `0x4DB320` | `0x5101A8` | `memcpy` |
| `0x4DB330` | `0x5101B0` | `operator delete`（`_ZdlPv`） |
| `0x4DB340` | `0x5101B8` | `std::__ndk1::__basic_string_common<true>::__throw_length_error` |
| `0x4DB430` | `0x510230` | `std::__ndk1::basic_string::push_back` |
| `0x4DB4A0` | `0x510268` | `std::__ndk1::basic_string::basic_string(const&)` |
| `0x4DB5C0` | `0x5102F8` | `std::__ndk1::__call_once` |

注意：`libc.so` 的 `.dynsym` 全是 `st_value=0`，必须用 `.symtab`（`SHT_SYMTAB=2`）解析；`maps` 里的 `offset` 字段是**文件偏移**，段内偏移要再加上段起点的文件偏移。

## 6 复现脚本

```powershell
python tools\_jnitab.py            # 解析 libGTNetwork 的 0xF57F8 表
python tools\_hi_reg.py            # 反汇编 libsoulpower 0x3867C0-0x386B60
python tools\_hi_sig.py            # 读 bth/btk 的 jni 签名
python tools\_btk_dec.py           # btk 常量 XOR 0x1F 解出明文
python tools\_bth_fmt.py           # 读 bth 的 "%llx"
python tools\_libc_fn.py           # 反汇编 libc 目标函数 + 读全局
python tools\sym_at.py _work\libs\libc.so <fileoff>...
```

## 7 仍未闭

1. `qword_51A568[1]` 的初始化来源（`__call_once` 内部，疑似 `rand()`/`getrandom`）——需要 frida 在此处读值，或继续追 `0x397E60` 起的 call_once 回调 `0x398034`（镜像已缺，UNVERIFIED）。
2. `off_7FB510` 的其它写者（`nativeInit` 已确认写入该槽，见 `docs/18` §2.5）。
3. `U8rFMc79Y*-mXZQi` 用途。
4. libIncite 的 `nativeAd` / `nativeAe` 语义仍开；`nativeIp` 已由 `docs/22` 闭合，`nativeAt` / `nativeAg` 已由 `docs/18` 闭合。

本章与 `docs/22` 无重叠：`docs/22` 只讲 auth / GT / nativeIp，不含 `bth`/`btk`/`chk`，两章的关键结论互不引用。

## 修订记录（2026-12-10）

1. §1：`jy/f.java:272` 更正为 `:236-238`，并按源码写明开关分支（`SConfiger.getBoolean` 为真或开关名为空才走 `Hi.bth`，否则回退 `Long.toHexString`）。
2. §2 增补复现状态：注册链、表地址与反汇编均来自缺失的 `gt_image.bin` / `soulpower_image.bin`，磁盘 `.so` 字符串已加密，除 `docs/16 §10` 的 GT 导出符号外本章无法静态复核。
3. §3：`qword_51A548[0]` 明文观测改为"内存镜像里"，并标注镜像已缺。
4. §4：校验位魔数由"除以 1000"更正为 `ceil(2^78/60000)`，即 `(t*M)>>78 = t/60000`（实测 `t=1796210426000 → 29936840`）。
5. §4：`(chk>=10)?87:48` 的字符注释由 `'W'` 更正为 `'a'`，写回区间更正为 `'0'..'9' / 'a'..'f'`（十六进制校验字符）。
6. §7：闭合项更新——`nativeIp` 归 `docs/22`，`nativeAt`/`nativeAg` 归 `docs/18`；保留 `qword_51A568[1]` 来源、`off_7FB510` 其它写者、`U8rFMc79Y` 与 `nativeAd`/`nativeAe` 为未闭项。

