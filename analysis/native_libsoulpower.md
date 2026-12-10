# Soul App 6.44.0 native 库静态分析报告：libsoulpower.so / libIncite.so

<!-- check_anchors: skip -->

本文锚点基于 6.44.0 的 jadx 树（未入库），行号不参与 `tools/check_anchors.py` 校验。

## 状态（2026-12-10）：本文为早期分析产物，部分被 docs/16-22 与 docs/23 取代，以 docs/23 为准

> 总表见 `docs/23-核验与修订总表.md`（§23.4 各章索引、§23.7 改动清单）。

- 已被取代的结论：§1.8「cs 常量静态不可解」、§1.9「AES/DES 密钥未找到 / 静态不可解」、§0 第 4/5 条，已被 `docs/07` §8.6（`getDESV2Key` 静态闭合）、`docs/13`（AES key/IV）、`docs/20`（IM 加密常量）、`docs/22`（Authentication / GT / nativeIp）与 `docs/05`（ELF 元数据复核）改写。
- 计数口径修正：§0 第 2 条与 §1.3/§1.4 的「4,118 条严格 0x20 定长 thunk、其余 298 条全是数据符号」是 6.44.0 时期自写扫描器的运行期视图口径；当前磁盘 `.dynsym` 实测为 4,729 条符号（`STT_FUNC` 4,416 / `STT_OBJECT` 311 / `NOTYPE` 2），有地址 4,416 条（FUNC 4,119 + OBJECT 297），旧记的 4,118/298 条数与磁盘定义符号基本吻合，但「长度恒 0x20、`bl` 全指 0x37370」无磁盘依据（`st_size==0x20` 的 FUNC 仅 78 条，多为真实 OpenSSL 符号）。该细节标 **UNVERIFIED**，以 `docs/05` §5.1 与 `docs/23` §23.4 为准。
- 路径口径修正：文中 `D:\workspace\Soul\analysis\…`、`D:\workspace\Soul\extracted\…`、`jadx_src\sources` 及 `analysis/tools/*.py`、`analysis/thunks.csv`、`analysis/thunk_slots.md` 均为 6.44.0 时期的工作路径与附件，当前仓库不存在（`analysis/` 目录只剩本文）；6.44.5 的复现脚本在 repo `tools/`，复现以 `docs/16`–`docs/22` 为准。

- 分析对象
  - `D:\workspace\Soul\extracted\lib\arm64-v8a\libsoulpower.so`（2,309,736 B = 0x233E68）
  - `D:\workspace\Soul\extracted\lib\arm64-v8a\libIncite.so`（2,962,184 B = 0x2D3308）
  - 附带结论：`libscs.so`（65,480 B）、`libysdsdk.so`（1,117,816 B）、`libGTNetwork.so`（467,688 B）
- Java 侧依据：jadx 反编译源码 `D:\workspace\Soul\jadx_src\sources`（65,135 个 .java）、APK 内 16 个 dex 原始字节
- 工具：LLVM 18.0.4（llvm-readelf / llvm-objdump / llvm-nm，NDK 27.3.13750724）、Python 3.14.10、IDA MCP（仅用于交叉核对，关键结论均以 objdump/自写解析器为准）
- 方法：全部结论来自文件字节、反汇编、动态段/重定位/符号表解析与 Java 源码引用；凡属推测均标注【推断】，凡未能证实均标注"静态不可解"并给出反证

**问题索引**

| 问题 | 章节 | 一句话结论 |
|---|---|---|
| A. JNI 接口清单 | 1.7、2.2 | 两库均无 `Java_*`；清单由 Java 声明反推：SoulPowerful 17 个、AESUtil/DESUtil 3 个、soulpower.EnvDetection 4 个、Incite.EnvDetection 11 个 |
| B. cs 是否变算法 | 1.8 | 调用契约未变；常量静态不可见（密文区 0 命中），**无法确认是否改盐** |
| C. AES/DES 密钥 | 1.9 | 算法参数已定（AES/CBC/PKCS5、DES/ECB/PKCS5）；**key/iv/密钥候选未找到**，且证明不在明文 |
| D. libIncite gbHost 与 nativeAg | 2.2、2.3、2.4 | gbHost 是完整 URL，**具体域名静态不可解**；采集字段 50+ 项已还原 |
| E. 打包/解密机制 | 1.10 | Virbox Protector + 匿名段自解密；**静态不可解**，附 5 条动态验证预测 |
| F. thunk→GOT 槽表 | 1.4 + `thunk_slots.md` | 4,118 条 thunk、4,118 个唯一槽、范围 0x381848–0x4D6B38 |

---

## 0. 结论摘要

1. **两个库都被 Virbox Protector（深盾/深信服 Android SO 加固）处理**。libsoulpower.so 偏移 0x1E72E0、libIncite.so 偏移 0x6538 处的 `.note`（NT_VERSION）名字都是 `roteVirbox Protector`（`Virbox Protector` 子串分别在 0x1E72E4 / 0x653C）；两库都内嵌了 Virbox 的自实现链接器（`fixup_get_addr_map`、`self dl_iterate_phdr`、`/proc/self/maps`、`mprotect`+`dlsym`/`dlvsym` 填 GOT）。
2. **libsoulpower.so 文件内不存在任何真实函数体**：4,729 条 `.dynsym` 中 4,416 条有地址，其中 **4,118 条是长度恒为 0x20 的跳板（thunk）**，其余 298 条全是数据（RTTI/vtable/ASN.1 表），`shndx=7(.text)` 的非 thunk 符号数为 **0**。所有 thunk 的 `bl` 目标都是同一个 0x37370，而该 stub 又跳到 0x191FE8 的垃圾指令——即"惰性绑定"路径静态不可执行。
3. **两个库都没有任何 `Java_*` 导出符号**，JNI 方法全部靠 `RegisterNatives` 在运行期注册；注册表（方法名+签名）位于被加密或匿名可执行段，静态不可读。可用的 JNI 清单只能从 Java 声明侧反推（本报告给出完整 17+11 条）。
4. **cs 签名算法无法在 6.44.0 静态确认常量**：`42765183`、`SoulPowerful`、`kG@yGB9`、`0123456789abcdef`、`PERM` 表在 libsoulpower.so 明文字节中 **0 命中**（`.rodata` 整体落在 0x37000–0x106000 加密区，熵 7.9978）。但 Java 侧调用形状与 6.37 完全一致（`SoulPowerful.l(ctx, ts, path, query)` → 请求头 `cs`），可确认"入口未变、实现仍在 native 且已加密"。
5. **AES 的 getKey()/getIv() 与 DES 的 getDESV2Key(String) 静态不可得**：两库明文中不存在 16 字节/8 字节候选常量，也不存在 `AES/CBC`、`DES/ECB`、`PKCS5Padding` 字符串（这些只在 Java 层）。已知算法参数为 **AES/CBC/PKCS5Padding，128 位 key + 128 位 IV，均来自 native 返回的 ASCII 字符串**；DES 为 `Cipher.getInstance("DES")`（即 DES/ECB/PKCS5Padding），key 材料 = `getDESV2Key(会话 token)`。
6. **libIncite.so 的 gbHost 具体域名静态不可解**（全文件无 `http://`、`https://`、`.com`、`.cn`、`soulapp` 明文）。但可确证它是**完整 URL**（Java 直接拼 `"?sdkv=2.2.46.024"` 后整串作为上传地址）。同族证据：soulpower 侧 `EnvDetection.gfh(int)` 返回值被直接当 `setBaseUrl()` 用，路径固定 `/fingerprint/androidUpload`，域名族为 `fingerprint.soulapp.cn`；白名单中另有 `data-collector.soulapp.cn`。二者均为**候选，未证明**。
7. **上传链路完整还原**：`GatherSession` 采集 → `a.java` 组 JSON（50+ 字段）→ `AESUtil.a(json)`（AES/CBC）→ Base64 → `a00.f.a()` → 与 `DESUtil.a(session+"-"+ts, session)` 一起交给 `a00.j.g(...)` → `EnvDetection.g() + "?sdkv=2.2.46.024"`。
8. **libsoulpower.so 的加密区占 57.63%**（1,331,200 B：0x37000–0x106000、0x108000–0x17A000、0x182000–0x186000），熵 7.9953–7.9978，零字节占比 0.49%；libIncite.so 加密区 0xA000–0x238000 占 77.16%，熵 7.9963。
9. **新发现 libscs.so 是 Soul 自研的指令虚拟化（SVMP）库**，内含 `AES128_CBC_encrypt_buffer`/`KeyExpansion`/`genmd5`/`thv3sign` 等符号名与 `SVMP-LLVM clangj11.0.1 (git@code.soulapp-inc.cn:security-technology/soul-vmp.git 4c8b5ee9...)` 编译器标识；libIncite.so 的 `DT_NEEDED` 中就有 `libscs.so`。
10. **静态不可解是结构性结论，不是分析不足**：`init_array` 三项均为 0x70000（加密区内）、`DT_INIT`=0x34240 只跳一条 `b 0x1E5748`（垃圾指令）、入口 0x18AA90 跳 `b 0x35720`（垃圾指令）、`JNI_OnLoad` 的 st_value=0x2B5408 落在文件之外的匿名可执行段（memsz 0x4E4680 − filesz 0x204270 ≈ 2.9 MB）。真实代码只在运行期被壳搬进该匿名段。

---

## 1. libsoulpower.so

### 1.1 ELF 头与程序头

```
Class: ELF64   Type: DYN   Machine: AArch64
Entry point address: 0x18AA90
Number of program headers: 10    Number of section headers: 28
```

程序头（llvm-readelf -l 实测）：

| 类型 | offset | vaddr | filesz | memsz | flags |
|---|---|---|---|---|---|
| PHDR | 0x40 | 0x40 | 0x230 | 0x230 | R |
| LOAD | 0x0 | 0x0 | **0x204270** | **0x4E4680** | R E（align 0x4000） |
| LOAD | 0x204680 | 0x4E8680 | 0x2C4D8 | 0x2C4D8 | RW |
| LOAD | 0x230B58 | 0x518B58 | 0x18C0 | 0x9A20 | RW |
| LOAD | 0x232418 | 0x526418 | 0xA68 | 0xA68 | RW |
| LOAD | 0x232E80 | 0x52AE80 | 0x830 | 0x830 | RW |
| DYNAMIC | 0x2334A0 | 0x52B4A0 | 0x210 | 0x210 | RW |
| NOTE | 0x1E72D8 | 0x1E72D8 | 0xDC | 0xDC | R |
| GNU_EH_FRAME | **0x204270** | 0x34986C | **0x0** | 0xAFB4 | R |
| GNU_STACK | 0 | 0 | 0 | 0 | RW |

要点：

- 第一个 LOAD 的 `memsz − filesz = 0x2E0410`（3,014,672 B）是**匿名可执行段**：0x204270–0x4E4680。文件里这段没有任何字节，但它是 AX，且大量符号（含 `JNI_OnLoad`）的 st_value 落在这里。
- `GNU_EH_FRAME` 的 filesz=0 而 memsz=0xAFB4，且 vaddr 0x34986C 落在上面那个匿名段内 → 异常处理帧表也被壳搬走了，标准 unwinder 在运行期前无法工作（与"函数体不在文件里"一致）。
- `.init_array`（0x50F468，size 0x18）三个 qword 原始值全为 **0x70000**；`.fini_array`（0x50F458，size 0x10）两个值也全是 **0x70000**。0x70000 位于 0x37000–0x106000 加密区中部。`.rela.dyn` 中与之相关的只有一条：`r_offset 0x50F470, r_info type=257(R_AARCH64_ABS64) sym=485, r_addend=0`（sym 485 = `OPENSSL_cpuid_setup`，其 st_value=0x1E21B8，实际也是 thunk 表内地址）。→ 标准 linker 执行 init_array 时会跳到密文里，必然崩溃；这证明**该 ELF 不能被系统 linker 正常加载**，必须由壳自己的加载路径接手。

### 1.2 动态段与节表（关键项）

```
NEEDED  libdl.so / libc.so / libz.so / liblog.so / libm.so / libc++_shared.so
SONAME  libsoulpower.so
HASH 0xBB10   GNU_HASH 0x17E6F0   STRTAB 0x1A740 (STRSZ 94948)
SYMTAB 0x1E7AF8 (dynsym 4729 条)  VERSYM 0x1CE3B0
RELA 0xEE8 (RELASZ 24480 = 1020 条)  RELACOUNT 310
INIT 0x34240   FINI 0x2A46E0   INIT_ARRAY 0x50F468   FINI_ARRAY 0x50F458
PLTGOT 0x510150   PLTRELSZ 0   FLAGS BIND_NOW | NOW
```

`PLTRELSZ = 0` 与 `BIND_NOW` 同时存在、却仍保留 `.got.plt`（0x510150，size 0x4A08），说明 PLT 被改造成"自填 GOT"模式：所有导出函数先用 thunk 取 GOT 槽，槽由壳在加载时写入。

节表已被打乱（例：`.bss` NOBITS 的 addr=0x204270 size=0x2E0410 flags=AX；另有 `.bss` addr=0x51A418 size=0x8160 且 sh_offset 为负值 0xFFFFFFFFFFFF8000；`.text` 被拆成 6 段：0x6E88+0x138B8、0x31A24+0x2CFC、0x34760+0x199C50、0x1D08A2+0x16A56、0x1E73B4+0x744、0x203650+0xC20），因此**一切地址判断以程序头为准**，不用节表。本报告所有 vaddr→文件偏移换算规则：

- vaddr < 0x204270：off = vaddr
- vaddr ∈ [0x4E8680, 0x513B58)：off = vaddr − 0x2E8000（例 0x50F458→0x22B458，已用原始字节验证）
- vaddr ∈ anon 段 [0x204270, 0x4E4680)：**文件内无对应字节**

### 1.3 符号系统：4729 条 dynsym，全部"有名无体"

统计（自写解析器读 `.dynsym`，脚本 `analysis/tools/q_syms.py`、`q_thunks.py`）：

- 总计 4,729 条；有 st_value 的已定义符号 **4,416** 条
- 其中 **thunk 4,118** 条；非 thunk **298** 条，按 shndx 分布：16（.data/.rodata 类）269、15（.text 类但值为数据）20、23 6、22 3、**7（真 .text）= 0**
- 其余 313 条为 UND（导入）
- 无任何 `Java_*`；`JNI_OnLoad` 唯一相关符号：**st_value 0x2B5408、st_size 1512**，落在匿名可执行段

符号名被整体改写成"伪 C++ mangled 名"，但**签名编码是真实的**，这是 libsoulpower 唯一泄漏的 JNI 原型信息：

| 原始符号名（st_value） | 解码后的真实原型 |
|---|---|
| `_Z10sub_202BCDP7_JNIEnvP7_jclassP8_jobjectiP8_jstringS6_` (0x203EA0) | `sub_202BCD(JNIEnv*, jclass*, jobject*, int, jstring, jstring)` |
| `_Z10sub_212BCDP7_JNIEnvP7_jclassP8_jobjectiP8_jstringS6_` (0x1C2298) | 同上 |
| `_Z10sub_222BCDP7_JNIEnvP8_jobject` (0x15980) | `sub_222BCD(JNIEnv*, jobject)` |
| `_Z10sub_232BCDP7_JNIEnvRNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES8_S8_` (0x17B560) | `sub_232BCD(JNIEnv*, std::string&, std::string&, std::string&)` |
| `_Z10sub_203BCDv` (0x1E7458) | `sub_203BCD(void)` |
| `JNI_OnLoad` (0x2B5408, size 1512) | 匿名段内，文件里无字节 |

【推断】前两条 6 参数原型正好等于 `h(Context,int,String,String)` / `k(Context,int,String,String)` 的 JNI 形态（env, clazz, context, int, jstring, jstring）；`(JNIEnv*, jobject)` 对应某个单参实例方法（SoulPowerful 里没有，可能属于 AESUtil/DESUtil 的私有 native 或 `Incite` 包）。**不能据此确定方法名到地址的映射**——名字已被擦除，映射只能靠运行期 RegisterNatives 表。

其余 4,400+ 符号名是真实的 OpenSSL/BoringSSL 导出名（`BF_set_key`、`aes_v8_cbc_encrypt`、`SM4_decrypt`、`DES_ecb3_encrypt`、`X509_*`、`EVP_*`…），但 st_value/st_size 已被打散或指向 thunk，**不可当作函数边界**使用（例：`SM4_decrypt` st_value=0x17BD60、size=2464，而 0x17BD60 实际是一条 thunk，见 1.4）。

### 1.4 thunk 机制（问题 F 的核心）

对全文件做指令级扫描（`analysis/tools/q_thunks3.py`，严格解码 adrp/add/br，adrp 取页按 `va+0x14`），得到 **4,118 条 thunk，长度恒 0x20，地址范围 0x6E90–0x203FE0**，与"有地址符号数 4,416 − 数据符号 298"完全吻合，即**一个符号一条 thunk，文件里没有第二条路径**。

原始字节（0x6E90，`EVP_PKEY_security_bits`）：

```
偏移   原始字节                                              指令
6E90:  FD 7B BF A9   (0xA9BF7BFD)  stp x29, x30, [sp, #-0x10]!
6E94:  E0 07 BF A9   (0xA9BF07E0)  stp x0, x1, [sp, #-0x10]!
6E98:  36 C1 00 94   (0x9400C136)  bl  0x37370            ; 0x6E98 + 0xC136*4
6E9C:  E0 07 C1 A8   (0xA8C107E0)  ldp x0, x1, [sp], #0x10
6EA0:  FD 7B C1 A8   (0xA8C17BFD)  ldp x29, x30, [sp], #0x10
6EA4:  D0 21 00 F0   (0xF00021D0)  adrp x16, 0x441000
6EA8:  10 12 1D 91   (0x911D1210)  add  x16, x16, #0x744
6EAC:  00 02 1F D6   (0xD61F0200)  br   x16                ; → GOT 槽 0x441744
```

（该 thunk 对应 `EVP_PKEY_security_bits`，槽 0x441744 与 `thunk_slots.md` 第 1 行一致。）

- 8 条指令固定编码：`0xA9BF7BFD / 0xA9BF07E0 / 0x97FAC4xx(bl 0x37370) / 0xA8C107E0 / 0xA8C17BFD / adrp x16 / add x16 / 0xD61F0200`
- 所有 4,118 条 thunk 的 `bl` 目标**全部**是 0x37370（imm26 相对偏移一致）
- 每条 thunk 尾部 `adrp+add` 计算的 GOT 槽地址**两两不同**（4,118 条 thunk 对应 4,118 个唯一槽，无重复）。注意 `adrp` 位于 thunk 内 `va+0x14`，须按 `(va+0x14)` 所在页取基准，否则跨页的 thunk（低 12 位 0xFF0/0xFF8）会算错 0x1000——这是本报告重算时踩过的坑。槽范围 **0x381848–0x4D6B38**，全部落在匿名可执行段（0x204270–0x4E4680）内
- 槽地址与 thunk 地址无任何线性关系（例：thunk 0x8000→槽 0x438EC0；0x1C9C78→0x456A14），即槽是按"符号序号"乱序分配的

槽地址 64 KB 直方图（说明分配有结构、非随机）：

```
0x380000:4  0x390000:7  0x3A0000:149 0x3B0000:295 0x3C0000:229 0x3D0000:97
0x3E0000:0  0x3F0000:13 0x400000:282 0x410000:198 0x420000:43  0x430000:325
0x440000:289 0x450000:173 0x460000:132 0x470000:306 0x480000:212 0x490000:76
0x4A0000:284 0x4B0000:583 0x4C0000:327 0x4D0000:94
```

`0x3E0000–0x3EFFFF` 是唯一整块空洞；0x380000/0x390000/0x3F0000 三个区间只有个位数——与 4,118 个槽相比，说明壳按"模块分区"预留了远大于实际用量的槽空间。

**stub 0x37370 不可执行**（这是判断"静态不可解"的关键反证）：

```
37370: 1E 6B 05 14   b   0x191FE8        ; 该 stub 唯一的有效指令
37374: (adrp x0, 0x52B000)                ; 典型的 _DYNAMIC 取址残迹
37378: (b 0x17A950)
```

而 0x191FE8 处是垃圾指令流：

```
191FE8: sub sp, sp, #0x10
191FEC: sub sp, sp, #0x20
191FF0: add sp, sp, #0x30          ; 三步互相抵消，净效果为 0
191FF4: stp x17, x30, [sp, #-0x10]!
191FF8: sub x0, x0, #0x0
192000: sub x0, x0, #0x55
192004: add x0, x0, #0xFF
192008: sub x0, x0, #0xAA          ; 0x55 + 0xAA = 0xFF，同样互相抵消
192018: ldr w0, 0x192060           ; 自引用
192028: ldr x1, 0x192028           ; 自引用
```

即：thunk 的 `bl 0x37370` 是**壳插入的死代码**，运行期不会走这条路径；GOT 槽在加载时被一次性写满（BIND_NOW）。这也是为什么"静态反汇编只能看到 thunk"——不是分析工具的问题，是文件里就这么多。

**完整"符号 → thunk 地址 → GOT 槽地址"表**见 `D:\workspace\Soul\analysis\thunk_slots.md`（4,118 行，由 `analysis/tools/q_slots.py` 从 `thunks.csv` 生成）。统计头：

```
- 有地址的已定义符号：4416
- 其中 thunk：4118（长度恒 0x20）
- thunk 地址范围：0x6e90 – 0x203fe0
- GOT 槽地址范围：0x381848 – 0x4d6b38
- 唯一槽数：4118（无重复）
```

前 5 行样例：

| # | symbol | thunk vaddr | thunk offset | GOT slot |
|---:|---|---|---|---|
| 1 | `EVP_PKEY_security_bits` | 0x6e90 | 0x6e90 | 0x441744 |
| 2 | `EC_GROUP_clear_free` | 0x6eb0 | 0x6eb0 | 0x3cf4a4 |
| 3 | `PKCS7_add_crl` | 0x6f00 | 0x6f00 | 0x480de4 |

用途：动态调试时只要在 0x381848–0x4D6B38 上设写断点，即可把"哪个槽被写成哪个真实地址"翻译回符号名，从而在没有符号的匿名段里重建调用图。

### 1.5 熵与明/密文边界（自算，4 KB 块）

| 区段 | 大小 | 熵 | 判定 |
|---|---|---|---|
| 0x000000–0x037000 | 225,280 | 0.68–6.27 | 明文（ELF 头/动态段/壳代码/thunk） |
| **0x037000–0x106000** | 847,872 | **7.9978** | 密文 |
| 0x106000–0x108000 | 8,192 | 6.88 | **高熵数据（非明文）**：反汇编全为 `<unknown>`，无可读串；判为壳的加密/编码段 |
| **0x108000–0x17A000** | 466,944 | **7.9953** | 密文 |
| 0x17A000–0x182000 | 32,768 | 4.27–6.45 | 明文（thunk 密集：0x170000 页 361 条、0x180000 页 818 条） |
| **0x182000–0x186000** | 16,384 | **7.9678** | 密文 |
| 0x186000–0x204270 | 516,720 | 0.28–6.91 | 明文（thunk 密集 + Virbox 运行时字符串/代码） |

密文区合计 1,331,200 B = **57.63%** 的文件体积，零字节占比 0.49%（随机数据特征；明文 ARM64 代码通常 5.5–6.5 熵、零字节 5–15%）。

注意：用户提供的熵图有三处需修正——① 0x106000–0x108000 被标为"明文"，实测 4 KB 块熵 6.8797/6.8866、反汇编全为 `<unknown>`（例：0x1069A0 起 `20 1F D5 03 24 48 D5 03 2C 4A A9 40 …` 无法构成合法 ARM64 序列），应判为**高熵数据**；② 0x17A000–0x182000 标"明文"与实测一致（H 4.27–6.45，thunk 密集）；③ "0x186000–0x233E68 全为明文"应改为"0x186000–0x204270 明文，0x204270 之后文件已结束"（0x204270 = filesz 上限，0x204270–0x233E68 是节表/节名区，不在任何 PT_LOAD 的 filesz 内）。

### 1.6 Virbox Protector 证据链

**(a) 明文标识**

| 偏移 | 内容 |
|---|---|
| 0x1E72E0 | `roteVirbox Protector`（0x1E72D8 起是 8 字节长度前缀 `14 00 00 00 00 00 00 00`，即 `.note` 内容 "Virbox Protector"，长度 0x14） |

同区（NOTE 段 0x1E72D8–0x1E73B4）随后是 `Android`、`r23b`、`7779620`（`.note.android.ident` 与 build-id），与 libIncite 的同名 NOTE 完全同构（后者在 0x6538）。

**(b) 壳自带的自实现链接器字符串（明文，含 vaddr）**

```
0x1C4FF5  f_gstrcmp
0x1C5008  error: symbol not found: %s
0x1C5029  error: special e_phoff found at %s
0x1C504C  %s(%x)->%s: %p-%p
0x1C505E  %s was remove because of no symtab
0x1C5081  getauxval
0x1C5093  getauxval found at %p
0x1C50B8  addr base: %p, %s
0x1C50CA  Found "%s" at %s(%s) with version matched
0x1C50F5  Found symbol "%s" at %p with version not matched
0x1C5126  Found weak symbol "%s" at  at %p
0x1C5147  Found "%s" by dlsym
0x1C515B  info = %p, size = %p, info->dlpi_phnum = %d
0x1C5187  addr = %p, name = %s
0x1C519C  self dl_iterate_phdr
0x1C51B2  /proc/self/maps
0x1C51D0  ### %s: %x
0x1C51DB  @@@ %s: %x
0x1C51E6  sigprocmask
0x1C51F2  sigaction
0x1C5203  fixup_get_addr_map: %p
0x1C521A  speical function: %s at %p
0x1C5235  [%s] check version: %s(%x), expected version: %s(%x)
```

引用这些字符串的 `adrp` 指令位于 **0x1DFCC4、0x1E01B0、0x1E037C、0x1E0410、0x1E0C9C**，对应代码是**真实可读的壳代码**（0x1DFCDC 附近可见 `ldur/ldrh`、链表遍历、`bl 0x1E04D4`、`bl 0x33CC0` 等，符合"遍历 phdr/符号表并回填地址"的行为）。

**(c) 导入表里同时存在 dlopen/dlsym/dlvsym/dl_iterate_phdr/getauxval/sigaction**

- `.dynstr`：`dlopen` 0x31871、`dlsym` 0x31899 / 0x31A04、`dlvsym` 0x31913、`dl_iterate_phdr` 0x3193A、`getauxval`、`libsoulpower.so` 0x31819
- `.text` 段内还有一处小的常量名表：`dl_iterate_phdr` 0x1C477、`getauxval` 0x1C487、`dlopen` 0x1B7E5、`dlsym` 0x1B7EC

**(d) 与 libIncite 的对照**：libIncite 的同一套字符串在 0x256BA0–0x256DC2（`fixup_get_addr_map: %p`、`self dl_iterate_phdr`、`/proc/self/maps`、`Found weak symbol ...`），并额外有 0x25987A 起的短名表（`libdl.so`、`libc.so`、`libz.so`、`liblog.so`、`libandroid.so`、**`libscs.so`**、`libm.so`、`libIncite.so`、`strcmp`、`memcpy`、`__android_log_print`、`malloc`、`memset`、`sysconf`、**`mprotect`**、`dlopen`、`dlerror`、`dlclose`、`munmap`、`dlsym`、`dlvsym`…）。该表被 0x23BFB0/0x23D0C0/0x23D0D8 等数据引用，是壳的"按需解析符号"名字池。

结论：**libsoulpower.so 与 libIncite.so 由同一套 Virbox Protector 版本处理**（同 NOTE 布局、同链接器字符串、同 `fixup_get_addr_map` 符号）。两者的真实代码都不在文件里：libsoulpower 把 4,118 个导出全部改成 thunk，libIncite 只改了 11 个 JNI 导出（见 2.2）；两库写文件的其余"代码"都是死代码填充。

### 1.7 JNI 接口清单（问题 A）

**结论先说**：两个库都**没有 `Java_*` 导出**，JNI 方法由 `RegisterNatives` 在运行期注册；注册表（方法名 + 签名）在密文区或匿名段，静态读不到。因此可靠的接口清单只能从 **Java 声明**取得（声明即签名），再用 1.3 的 mangled 原型与调用点交叉验证。

`cn.soulapp.android.soulpower.SoulPowerful`（classes14.dex，`D:\workspace\Soul\jadx_src\sources\cn\soulapp\android\soulpower\SoulPowerful.java`）共 **17 个 native**：

| # | Java 声明（行号） | Java 包装 / 调用点（jadx 全量统计） | 推测功能 |
|---:|---|---|---|
| 1 | `static native String c(String)` (L51) | 直接被 3 个文件调用：`c.java`、`k.java`、`f.java`（均在请求签名链路） | 对单个字符串做 native 变换（疑似 URL 编码/参数签名片段） |
| 2 | `static native String d()` (L53) | 被 `e()`(L55-58) 包装，调用点 1 处 `c.java` | 返回设备/环境标识 |
| 3 | `static native String e(Context)` (L60) | 被 `c(Context)`(L40-49) 缓存进 `f120835b` | 与 Context 相关的标识（结果被缓存，说明代价高、值稳定） |
| 4 | `static native String f(byte[], long)` (L62) | 被 `j(byte[],long)`(L87-90) 包装；6 个文件调用，含 `GroupMsgSender$sendVoiceMessage$1`、`GroupMsgSender$sendViewOnceVoiceMessage$1`、`j0.java`、`f5.java` | IM 消息体加密/摘要（入参是字节数组 + 长整型，语音消息） |
| 5 | `static native String g(Context, String×6)` (L64) | **全仓无调用点** | 历史/预留接口（7 参数，疑似分享或 SDK 授权） |
| 6 | `static native String h(Context,int,String,String)` (L70) | 被 `l(Context,int,String,String)`(L94-101) 调用，包装内先 `t(context)` | **cs 签名主入口**（见 1.8） |
| 7 | `static native boolean hwzyt()` (L72) | **全仓无调用点** | 疑似环境/root 检测（拼音缩写 hwzyt），无 Java 调用 |
| 8 | `static native String i()` (L74) | 被 `s()`(L122-125) 包装，调用点 1 处 `a.java` | 返回单值标识 |
| 9 | `static native String j()` (L85) | **全仓无调用点** | 返回单值标识 |
| 10 | `static native String k(Context,int,String,String)` (L92) | 被 `i(Context,int,String,String)`(L76-83) 调用，包装内先 `t(context)` | 第二签名入口（请求头 `sthor`，见 1.8） |
| 11 | `static native String l(String)` (L103) | 被 `m(String)`(L107-110) 包装；2 个文件 `AlipayAuthHelper`、`AlipaySimpleAuthHelper` | 支付宝授权串生成 |
| 12 | `static native String m()` (L105) | 被 `b()`(L35-38) 包装；4 个文件 `e0.java`、`a.java`、`SoulBaiduGeoClient`、`SoulBaiduPoiClient` | 返回设备标识/指纹（被定位 SDK 使用） |
| 13 | `static native int n()` (L112) | 被 `a()`(L30-33) 包装；1 处 `TaskApp.java` | 返回 int（App 计数或状态，见 1.8 对 b1 的讨论） |
| 14 | `static native String o()` (L114) | 无调用点 | 未知 |
| 15 | `static native String p()` (L116) | 无调用点 | 未知 |
| 16 | `static native String q()` (L118) | 无调用点 | 未知 |
| 17 | `static native String r()` (L120) | 1 处 `Utility.java` | 基础工具串 |

配套：

- `private static void t(Context)`（L127-146）不是 native，负责组 `f120834a = Build.MODEL(去空格/换行) + "|" + versionName + "|" + Utility.v().t()`，是 `h`/`k` 的前置上下文。
- `static { ... System.loadLibrary("soulpower"); }`（L23-28）被 `PatchProxy.proxy(...)` 包裹，**无 try/catch**：库加载失败即 `ExceptionInInitializerError`。

另有两个同类 native 包装类（同属 `System.loadLibrary("soulpower")`）：

| 类 | native 声明 | Java 用法（算法参数） |
|---|---|---|
| `cn.soulapp.android.soulpower.utils.AESUtil` | `private static native String getIv();` (L37)、`private static native String getKey();` (L39) | `Cipher.getInstance(LicenceCheck.AES_DECODE_ALGORITHM)`；`init(1, new SecretKeySpec(getKey().getBytes("utf-8"),"AES"), new IvParameterSpec(getIv().getBytes("utf-8")))`；返回 `byte[]` |
| `cn.soulapp.android.soulpower.utils.DESUtil` | `private static native String getDESV2Key(String);` (L133) | `Cipher.getInstance("DES")`；`init(1, b(getDESV2Key(str2)))`，`b()` 用 `new DESKeySpec(str.getBytes())`；输出自实现 base64（表 `ABC…xyz0123456789+/=`，L34） |

`cn.soulapp.android.soulpower.EnvDetection`（同包第二套，classes14.dex）：

```java
public static native String ga(Context context);     // L34
public static native String gfh(int i11);            // L36
public static native int isHaveHookMoudle();         // L38
public static native int upIp();                     // L40
```

`gfh(int)` 的返回值被 `FingerService.java:280-282` 直接当 baseUrl：

```java
String strGfh = EnvDetection.gfh(iB);                                  // L280
bVar.a(new ParamsInterceptor(str, str3, str2, j11,
        SoulPowerful.i(context, (int) (j11 / 1000), strGfh + "/fingerprint/androidUpload", "")));   // L281
HttpManager httpManagerBuild = HttpManagerBuilder.create().setBaseUrl(strGfh)...;                  // L282
```

即 `gfh(int)` 返回形如 `https://<host>` 的**基址**，随后拼 `/fingerprint/androidUpload` 去签名并请求（`IFingerprintApi` 的 `@POST("/fingerprint/androidUpload")` 可佐证路径）。该 host 同样在 native 密文里。

### 1.8 cs 签名在 6.44.0（问题 B）

**静态可见的调用契约（全部有原文）**

| 位置 | 原文 |
|---|---|
| `D:\workspace\Soul\jadx_src\sources\k.java:97` | `jSONObject.put("CS", SoulPowerful.l(context, (int) (j11 / 1000), String.valueOf(sb3), String.valueOf(sb2)));` |
| `D:\workspace\Soul\jadx_src\sources\SRStrategy.java` | `public static final String MEDIAINFO_KEY_CACHE_SIZE = "cs";` |
| `D:\workspace\Soul\jadx_src\sources\c.java:145` | `aVar.a(SRStrategy.MEDIAINFO_KEY_CACHE_SIZE, SoulPowerful.l(n.f3086a.c(), (int) (jCurrentTimeMillis / 1000), String.valueOf(sb3), String.valueOf(sb2)));` |
| `D:\workspace\Soul\jadx_src\sources\f.java:198` | `aVar.a(SRStrategy.MEDIAINFO_KEY_CACHE_SIZE, SoulPowerful.l(application, ...))` |
| `D:\workspace\Soul\jadx_src\sources\f.java:211 / 214` | `aVar.a("sthor", SoulPowerful.i(application, (int) (jCurrentTimeMillis / 1000), strValueOf, String.valueOf(sb3)));` |
| `D:\workspace\Soul\jadx_src\sources\b.java:38` | `return SoulPowerful.l(p0.v().q(), (int) (j11 / 1000), str2, str3);` |
| `FingerService.java:360` | `jSONObject.put(..., SoulPowerful.l(context, (int) j11, (str + "/fingerprint/androidUpload") + "?pv=2.0.26.81.18&model=" + ... , "deviceId=" + ... + "&systemVersionInt=" + ...));` |

由此可确证：

1. 时间戳单位是**秒**（`(int)(毫秒/1000)`），与 6.37 的 `ts` 语义一致。
2. 第 3 参数是**带 query 的路径**（FingerService 直接拼 `?pv=&model=`），第 4 参数是**额外的 k=v 串**——与 6.37 的 `sb3 = path + "?" + 排序后 query`、`sb2 = 若干字段值拼接` 的构造位置吻合。
3. 签名结果放在请求头 `cs`（JSON body 里字段名为 `"CS"`）；第二签名放 `sthor`，走 `i()`→`k()`。
4. `l(ctx,...)` 与 `i(ctx,...)` 在 native 侧是两个不同函数（`h` / `k`），但 Java 侧前置动作相同（都先 `t(context)`）。

**常量是否仍为 6.37 的那一套：无法静态确认。** 证据：

| 检索串 | libsoulpower.so 明文命中 | libIncite.so 明文命中 | APK 全量 dex 命中 |
|---|---|---|---|
| `42765183` (T1) | 0 | 0 | 0 |
| `SoulPowerful` (SEC_A) | 0 | 0 | 23 个 .java 文件（均为类名/调用方，非密钥） |
| `kG@yGB9` (SEC_B) | 0 | 0 | 0 |
| `0123456789abcdef` | 0 | 0 | 15 个文件（第三方库，均不在 soulpower 包） |
| `PERM1/PERM2` 字节序列 | 0 | 0 | — |

原因：libsoulpower 的 `.rodata`/字符串表整体位于 0x37000–0x106000 密文区（熵 7.9978）；libIncite 的字符串表在 0xA000–0x238000 密文区（熵 7.9963）。**是否改盐、是否有新增版本字节，静态无解**；能确认的只有"入口、参数顺序、时间戳单位、目标请求头"四点未变。

可静态断言的一条负面结论：**6.44.0 的 cs 结果不是 Java 侧拼出来的**——`SoulPowerful.l`/`i` 是 native，Java 只传 `(context, ts, path, extra)`，与 6.37 相同。

### 1.9 AES / DES 密钥候选（问题 C）

**算法参数（Java 侧唯一权威来源）**

- AES：`LicenceCheck.AES_DECODE_ALGORITHM` = **`"AES/CBC/PKCS5Padding"`**（`D:\workspace\Soul\jadx_src\sources\com\tencent\xmagic\license\LicenceCheck.java`，同文件内 `Cipher.getInstance(AES_DECODE_ALGORITHM)`）。`AESUtil.a()` 用 `ENCRYPT_MODE(1)`，key/iv 均取 native 返回字符串的 UTF-8 字节 → **key 必须 16 B、IV 必须 16 B**（否则 `InvalidKeyException`/`InvalidAlgorithmParameterException`）。
- DES：`Cipher.getInstance("DES")`（JCE 默认 = `DES/ECB/PKCS5Padding`），key 材料 = `getDESV2Key(str2)` 的字节，`DESKeySpec` 只取前 8 字节。

**密钥候选：没有找到，且可证明不在文件明文里。**

- 在 libsoulpower.so 与 libIncite.so 明文区（libsoulpower：0x0–0x37000、0x17A000–0x182000、0x186000–0x204270；libIncite：0x0–0xA000、0x238000–0x2D3308）逐段扫描可打印串，得到的全部是 `.dynstr` 的 libc/libc++/OpenSSL 符号名与 Virbox 运行时串，**没有 16 字节或 8 字节的高熵可打印常量，也没有 `AES/CBC`、`DES/ECB`、`PKCS5Padding` 字样**（这三者在 Java 层，见上）。高熵段 0x106000–0x108000 与三段密文同样扫描过，只得到不可打印字节。
- 明文侧唯一的"类密钥"字符串是 `libsoulpower.so` 自己：`0x1E72E0 "roteVirbox Protector"`、`0x31819 "libsoulpower.so"`，与 AES/DES 无关。
- 因此 `getKey()`/`getIv()`/`getDESV2Key(String)` 的实现体只在运行期解密后的匿名段里，**静态不可解**。

**可用于动态验证的判据**（不依赖解密算法）：

1. `getKey()`/`getIv()` 返回值长度必为 16（按 `SecretKeySpec`/`IvParameterSpec` 的约束）。
2. `AESUtil.a(json)` 的密文长度 = `((len(json)/16)+1)*16`（PKCS5 填充），由此可反推明文长度是否等于 `a.java` 组出的 JSON。
3. `DESUtil.a(session+"-"+ts, session)` 的 key 只依赖会话 token（`GatherSession.f120792d`，初值 `""`，见 `GatherSession.java`；另可从 SharedPreferences `sp_info_gather` 的 `"token"` 读取），因此对同一 token 可离线枚举验证 `getDESV2Key` 是否是"token 的某种 hash 前 8 字节"。

### 1.10 打包与解密机制（问题 E）

**可验证事实链（每条都有地址/字节）**

1. 入口 `e_entry = 0x18AA90`：`b 0x35720`；0x35720 起是死代码（`sub x12,x12,#0x3B` 紧跟 `add x12,x12,#0x3B` 互相抵消，`add x0,x0,x1` 后 `sub x0,x0,x1`，并 `stp x0,x1,[sp,#-0x10]!` 反复压栈）。→ **入口是假的**。
2. `DT_INIT = 0x34240`：`b 0x1E5748`（下一条 0x34244 是 SVE 垃圾 `fcmla z7.h,...`，0x34248 又 `b 0x1E24F8`）；0x1E5748 处 `and x7,x7,x7` 后接同类死代码。→ **初始化函数是假的**。
3. `DT_INIT_ARRAY = 0x50F468`，三项原始值全为 **0x70000**；文件偏移 0x22B458 处实测 8 字节：`00 00 07 00 00 00 00 00`。0x70000 位于 0x37000–0x106000 密文区（熵 7.9978）。→ **init_array 指向密文**，系统 linker 执行必崩。
4. 全部 4,118 条 thunk 的 `bl` 目标 = 0x37370，而 0x37370 = `b 0x191FE8`，0x191FE8 是死代码（`sub sp,#0x10 / sub sp,#0x20 / add sp,#0x30` 净零）。→ **惰性绑定路径也是假的**。
5. `GNU_EH_FRAME` 的 filesz=0、vaddr=0x34986C 落在匿名段；`JNI_OnLoad` st_value=0x2B5408、size=1512 也在匿名段。→ 真实代码确实被安排在文件之外。
6. 文件里能"干活"的只剩壳本身：Virbox 链接器字符串（1.6b）+ 其引用点 0x1DFCC4/0x1E01B0/0x1E037C/0x1E0410/0x1E0C9C 所在函数，以及 `.data` 中批量写入的 0x70000 占位指针（`.data` 熵仅 1.359，开头是大量重复 8 字节 `00 00 07 00 00 00 00 00`）。
7. `BIND_NOW + PLTRELSZ=0 + .got.plt 存在 + 4,118 个唯一 GOT 槽`：GOT 不是由 linker 按 `.rela.plt` 填的，而是由壳在加载时按内部表填的。

**机制（推断，附可证伪判据）**

【推断】加载顺序为：壳的 loader（入口被改写成壳代码，或由 `JNI_OnLoad`/`__attribute__((constructor))` 的替身触发）→ 用 `getauxval(AT_PHDR)` / 自实现 `dl_iterate_phdr` 取得自身 phdr → `mprotect` 匿名段为 RWX → 把 0x37000–0x106000 等三段密文解密后写入 0x204270–0x4E4680 → 按内部表把 4,118 个槽（0x381848–0x4D6B38）写成真实函数地址 → 再走正常 JNI 注册。

支持该推断的尺寸关系：匿名段 0x2E0410（3,014,672 B）≈ 密文总量 1,331,200 B 的 2.26 倍，说明匿名段并非简单 1:1 解密拷贝（可能含对齐填充、VM 展开代码或第二层数据）；libIncite 同指标：匿名段 0x52C470（5,423,216 B）vs 密文 0x228000（2,260,992 B），比值 2.40。**二者一致，说明是同一套壳的固定膨胀策略**，而不是随机现象。

**静态不可解的证据（为什么不是"没找到"，而是"不可能"）**

- 密文区熵 7.9953–7.9978、零字节 0.49%，且**没有任何明文密钥材料**（无 16/32 字节高熵常量、无 AES S-box、无 RSA/DER 公钥、无 `AES` 字样）——若是标准 AES-CBC 解密，密钥必然以某种形式存在于壳代码里；而壳代码本身也在匿名段（见 1.10-5/6），形成自举闭环。
- 三段密文的边界不与任何节边界对齐（0x37000、0x106000、0x108000、0x17A000、0x182000、0x186000），说明加密是按壳自定义的分块表做的，块表本身也在密文/匿名段里。
- 因此**无法通过纯静态手段还原真实函数体**；`E` 的答案是"静态不可解 + 上述可验证证据"，而不是"再试一个工具"。

**动态可验证预测**（按此可一步确认上述推断）

1. 进程启动后读 `/proc/<pid>/maps`，`libsoulpower.so` 的 r-xp 段应出现大小约 3.0 MB 的匿名映射（0x204270–0x4E4680 区间）。
2. 在该段内 0x2B5408 处应能读到合法 ARM64 序言（`STP x29,x30,[sp,#-0x10]!` = `FD 7B BF A9`），而文件里该偏移不存在。
3. 0x381848–0x4D6B38 的槽在加载后应全部指向该匿名段内部；未加载时应为 0 或密文。
4. `init_array` 三项（内存地址 0x50F468 起）在加载后应被改写成 0x2xxxxxx 的匿名段地址。
5. 三段密文对应内存区在加载后熵应降到 5.5–6.5、零字节比例升到 5% 以上（ARM64 代码特征）。

---

## 2. libIncite.so（网易易盾同名无关；EnvDetection 宿主）

### 2.1 结构与熵

文件 `D:\workspace\Soul\extracted\lib\arm64-v8a\libIncite.so`，**2,962,184 B = 0x2D3308**；`e_entry = 0x3880`；`SONAME = libIncite.so`；`e_phnum = 10`。

| # | 段 | off | vaddr | filesz | memsz | flags |
|---:|---|---|---|---|---|---|
| 5 | LOAD | 0x0 | 0x0 | 0x29B270 | **0x7C76E0** | R E (5) |
| 6 | LOAD | 0x29B6E0 | 0x7C86E0 | 0x34748 | 0x34748 | RW (6) |
| 7 | LOAD | 0x2CFE30 | 0x7FDE30 | 0x1DC0 | 0xC6C8 | RW (6) |
| 8 | LOAD | 0x2D1BF0 | 0x80BBF0 | 0x710 | 0x710 | RW (6) |
| 9 | LOAD | 0x2D2300 | 0x80D300 | 0x850 | 0x850 | RW (6) |

节（节头同样被改乱，多段 `.text`、`.bss` 为 AX）：`.rela.dyn` 0xB38+0x840、`.rela.plt` 0x1378(size 0)、`.text` 0x1378+0x51D8、`.note.android.ident` 0x6550、`.note.gnu.build-id` 0x65E8、`.text` 0x660C+0xBF4、`.gnu.version` 0x7200、`.text` 0x7572+0x267E、`.gnu.version_r` 0x9BF0、`.text` 0x9C30+0x231360、`.dynsym` 0x23AF90+0x2958、`.text` 0x23D8E8+0x1A9F8、`.dynstr` 0x2582E0+0x18DA、`.text` 0x259BBA+0x416B6、`.data` 0x7C86E0(off 0x29B6E0)+0x32A40、`.fini_array` 0x7FB120、`.init_array` 0x7FB130(off 0x2CE130)+0x60、`.data` 0x7FB190+0x210、`.got` 0x7FB3A0+0x1110、`.got.plt` 0x7FC4B0+0x978、`.data` 0x7FDE30+0x1DC0、`.data` 0x80BBF0+0x710、`.data` 0x80D300+0x620、`.dynamic` 0x80D920+0x230、`.shstrtab`。

动态：`DT_NEEDED` = libdl / libc / libz / liblog / **libandroid** / **libGLESv2** / **libscs** / libm；`DT_PLTRELSZ = 0`、`DT_BIND_NOW`、`DT_INIT = 0x23E500`、`DT_FINI = 0x3477E0`、`DT_INIT_ARRAY = 0x7FB130` size 96、`DT_RELA = 0xB38` size 2112、`DT_RELACOUNT = 17`、`DT_HASH = 0x23FBF0`。readelf 同样报警 `nchain (346) differs from symbol count derived from SHT_DYNSYM section header (441)`。

**init_array 的 6 项与 fini_array 的 2 项在文件里都是 0xAC000**（文件偏移 0x2CE130，位于高熵区）。`DT_INIT` 0x23E500 只有一条 `B 0x38B0`；0x38B0 反编译为 `JUMPOUT(0x237E00)`；0x237E00 起是 `AND/LDR/RBIT/…` 垃圾 + `B 0x257F5C`。→ 与 libsoulpower 完全同构的假入口链。

**熵（4KB）**：明文 `0x0–0xA000`（H 1.27–5.95）、`0x238000–0x24D000`、`0x24E000–0x2D4000`；密文 `0xA000–0x238000`：n=2,285,568、**H=7.9963**、零字节 0.59%（占全文件 **77.16%**）；局部 0x1B1000、0x184000 为 mixed。

**libIncite 的 JNI 同样是 thunk。** 441 条 dynsym、42 条已定义（FUNC 12 / OBJECT 30），其中**仅 11 条是 thunk**：

| 序号 | thunk 地址 | 槽地址 | 符号原型（st_size 为符号表声明值） |
|---:|---|---|---|
| 1 | 0x23A0 | 0x501FB0 | `ass(JNIEnv*, jobject*, …)`（68 B） |
| 2 | 0x39C0 | 0x501F70 | `bb(JNIEnv*)`（64 B） |
| 3 | 0x5310 | 0x4FDE38 | `_Z10sub_324BCDRNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEEP7_JNIEnvP8_jobjectl` → `(string&, JNIEnv*, jobject, long)`（**声明 9232 B**） |
| 4 | 0x9B70 | 0x5011D0 | `_Z10sub_323BCDv` → `void(void)`（56 B） |
| 5 | 0x2382F0 | 0x500E14 | `_Z10sub_322BCDP7_JNIEnvP8_jobjectP8_jstringi` → `(JNIEnv*, jobject, jstring, int)`（956 B） |
| 6 | 0x23DCB0 | 0x504310 | `_Z10sub_321BCDP7_JNIEnvP8_jobjecti` → `(JNIEnv*, jobject, int)`（1272 B） |
| 7 | 0x253AB0 | 0x501FF4 | `acc`（280 B） |
| 8 | 0x253B30 | 0x4C72A0 | `_Z10sub_101BCDP7_JNIEnvP8_jobject` → `(JNIEnv*, jobject)`（392 B） |
| 9 | 0x255460 | 0x50210C | `sub_202BCD(JNIEnv*, jobject)`（196 B） |
| 10 | 0x25A7C8 | 0x502DB0 | `_Z10sub_203BCDPci` → `(char*, int)`（152 B） |
| 11 | 0x29A488 | 0x502E48 | `sub_201BCD(JNIEnv*, jobject)`（1068 B） |

（上表槽值由 `analysis/tools/q_join.py` 逐符号解码得到：`defined=42 thunk=11 nonthunk=31`、`slot min 0x4C72A0 max 0x504310 unique 11`、`bl targets: ['0x2386e0']`；槽地址全部 > filesz 0x29B270，同样落在匿名段。）11 条 thunk 的 `bl` 目标统一 **0x2386E0**，而 0x2386E0 = `b 0x259BC0`，0x259BC0 同样是死代码（`stp x0,x30 / add x0,x0,x1 / sub x1,x0,x1` 净零，`ldr x1,0x259C1C` 自引用）。第 12 个 FUNC 是 **`JNI_OnLoad`**：`st_value = 0x372BC8`、`st_size = 776`，`0x372BC8 > filesz 0x29B270` → 同样落在匿名段（memsz 0x7C76E0）里 → **libIncite 的 JNI_OnLoad 也不在文件内**。

11 条 thunk 的 8 条指令与 libsoulpower 完全一致（`a9bf7bfd a9bf07e0 <bl> a8c107e0 a8c17bfd <adrp> <add> d61f0200`），唯一差别是 `bl` 偏移不同（统一指向 0x2386E0 而非 0x37370）。原始字节（0x5310）：

```
5310: a9bf7bfd a9bf07e0 9408ccf2 a8c107e0 a8c17bfd 900027d0 9138e210 d61f0200
      stp      stp      bl 0x2386e0 ldp     ldp      adrp x16,0x4fd000  add #0xe38  br x16  ; 槽 0x4FDE38
```

`st_size` 在这里**不可信**：`sub_324BCD` 声明 9232 B，但 thunk 只有 0x20 B；这条声明值大概原本属于被搬走的真函数（说明壳保留了原始符号表信息作为"尺寸提示"，可用于动态 dump 后校验）。

因此"libIncite 保留真代码"的说法只对了一半：文件里保留的是**壳代码 + 死代码填充 + 字符串**；11 个 JNI 入口全是 thunk，真实实现与 libsoulpower 一样在匿名段。

### 2.2 JNI 清单（问题 D 上半）

`cn.soulapp.android.Incite.EnvDetection`（classes11.dex）11 个 native，及其 Java 包装与调用方：

| # | Java 声明（行号） | 包装（行号） | 调用方 / 用途 |
|---:|---|---|---|
| 1 | `void bssNative()` (L53) | — | 无包装、无 Java 调用点（推测由 nativeInit 内部或壳调用） |
| 2 | `int nativeAb()` (L177) | `a()` L20-33 | `j()` L167-170 转调；`EnvDetection.j()` 被 `a.java:136` 用于 `is_have_hm` |
| 3 | `int nativeAc(Context,int)` (L179) | `b(ctx,i)` L35-51 | 2 处 Java 调用 |
| 4 | `int nativeAd(Context,String,String)` (L181) | **无** | 无 Java 调用点；三参数（Context + 两个 String），疑似 URL/代理配置 |
| 5 | `int nativeAe(Context,int)` (L183) | `c(ctx,i)` L55-71 | 2 处 Java 调用 |
| 6 | `boolean nativeAg(String)` (L185) | `d(String)` L73-86 | 开关查询，见 2.4 |
| 7 | `int nativeAt(String)` (L187) | `e(String)` L88-101 | 2 处 Java 调用 |
| 8 | `int nativeBb()` (L189) | `f()` L103-116 | `EnvDetection.f()` 被 `a.java:220` 用于 `nib` |
| 9 | `String nativeGetGbHost()` (L191) | `g()` L118-129（null→`""`） | **上传 URL 供体**，见 2.3 |
| 10 | `int nativeInit(int)` (L193) | `h(i)` L131-147 | 初始化（入参 int，疑似超时/模式） |
| 11 | `int nativeIp(Context,String,int)` (L195) | `i(ctx,s,i)` L149-165 | 5 处 Java 调用；名字暗示 IP 探测/上报 |

`nativeAd(Context,String,String)` **没有任何 Java 调用点**（jadx 全量 grep `nativeAd`/`.ad(`），是刻意留下的未使用入口——这类"有声明、无调用"的 native 在 6.44 的 EnvDetection 里只有它一个。

加载器 `a00\n.java`：`b()` 先判 `s.f() && !p.a().equals(Constant.SOUL_PACKAGE_NAME)`，不满足就 `f1528b=false; return false`（**包名校验**，非本包不加载）；通过后 `System.loadLibrary("Incite")` 并置 `f1527a=true`；异常被 `catch(Throwable)` 吞掉。`EnvDetection.k()` 返回 `n.a()`（即 `f1527a`），供 Java 判断 native 是否可用。

### 2.3 gbHost：返回的域名（问题 D 核心）

**能确证的部分**

1. `nativeGetGbHost()` 是**唯一**给上传提供 URL 的方法。`D:\workspace\Soul\jadx_src\sources\xz\t.java`：

```java
/* 内部类 a */  public String geturl() {
      String strG = EnvDetection.g();
      a00.l.c("uploadData:" + strG);        // 日志把 URL 打出来
      return strG;
  }
/* 内部类 b */  public String geturl() {
      return EnvDetection.g() + "?sdkv=2.2.46.024";   // t.java:54
  }
```

→ 返回值是**完整 URL**（可安全拼 `?sdkv=`），不是裸域名；协议/主机/路径全在 native 里。

2. 上传调用（`xz/t.java:64` 与 `:82`）：

```java
a00.j.g(new a(),
        DESUtil.a(GatherSession.f120792d + "-" + System.currentTimeMillis(), GatherSession.f120792d).trim(),
        AppStatus.APPLY,
        a00.f.a(Base64.encodeToString(AESUtil.a(str), 0)));   // str = 指纹 JSON
```

成功判据是响应 `msg` 等于 `"success"`（忽略大小写），失败把 `errContent` 塞回 JSON 重试。→ 采集数据的**最终形态**：`AES-128-CBC(JSON)` → Base64 → `a00.f.a()`，另附 `DES(session+"-"+ts, key=session)` 作为票据；`GatherSession.f120792d` 初值 `""`（`GatherSession.java`），真实会话 token 来自 SharedPreferences `sp_info_gather` 的 `"token"`。

3. 同族域名在 Java 代码里以明文存在，但它们都走**另一条通道**（OkHttp/Retrofit 直连，不经过 `EnvDetection.g()`），因此不能据此断言 gbHost 就是其中任何一个：`fingerprint.soulapp.cn`（`ba\j.java:80` 白名单、`component\startup\utils\m0.java:39`、`ty\b.java:26`）、`IFingerprintApi.java:15 @POST("/fingerprint/androidUpload")`，以及 dex 内明文 `data-collector.soulapp.cn`、`gateway-mobile-gray.soulapp.cn`。

**gbHost 候选（全部未证实，按语义与结构排序）**

| # | 候选 | 依据 | 反证/风险 |
|---:|---|---|---|
| 1 | `fingerprint.soulapp.cn` | 同包另一套 `soulpower.EnvDetection.gfh(int)` 的返回值被 `FingerService.java:282` 直接 `setBaseUrl()`，路径固定 `/fingerprint/androidUpload`；`Incite.EnvDetection.nativeGetGbHost()` 与之同构（都返回 base url） | gfh 与 nativeGetGbHost 是两个不同的 native 方法，可能指向不同 host |
| 2 | `data-collector.soulapp.cn` | 名字语义最匹配"采集数据上报"；出现在 dex 明文中 | 无法静态确认其调用方是否为 `xz.t` |
| 3 | `gateway-mobile-gray.soulapp.cn` | `xz.t` 的 b 分支会拼 `"?sdkv=2.2.46.024"`，灰度网关常带版本参数 | 纯语义推测 |

**判据（可在动态/抓包时一步证伪）**：请求 host 后跟 `?sdkv=2.2.46.024`（b 分支），或 logcat 出现 `uploadData:<url>`（`a00.l.c`）；body 是 Base64（AES-CBC 密文）且伴随一个 `DESUtil.a(session+"-"+ts, session)` 生成的票据。

**静态不可得的部分**：`nativeGetGbHost` 的实现是 thunk（slot 0x4C72A0 一类），真实体在匿名段；libIncite 的字符串表在 0xA000–0x238000 密文区（H=7.9963），明文区 `grep` `http://`、`https://`、`.com`、`.cn`、`soul`、`api`、`soulapp`、`gbHost` **全部 0 命中**。→ **gbHost 的具体域名静态不可解**；只能给出三条可验证线索：①它是 `EnvDetection.g()` 的返回值；②运行时日志 `uploadData:<url>`（`a00.l.c`）会原样打印；③`b` 分支会拼 `?sdkv=2.2.46.024`，可用该串在流量中定位。

### 2.4 nativeAg 开关名与采集数据结构

`nativeAg(String)` 的入参就是开关名，Java 侧可静态看到的全部取值：

| 开关名 | 调用点 | 语义（由调用上下文推断） |
|---|---|---|
| `java_applist` | `InfoGather.java:254`：`return EnvDetection.d("java_applist") ? xz.a.b() : "";` | 是否采集已安装应用列表（`xz.a.b()` 返回值直接进 JSON） |
| `java_tee_data` | `a.java:238`、`a.java:384`：`if (EnvDetection.d("java_tee_data")) { ... jSONObject.put("tee_data", xz.s.a(...)); }` | 是否采集 TEE/KeyStore 证据 |
| `java_proc_version` | `yz\a.java` | 进程版本相关开关 |
| `java_aospSensorInt` | `yz\g.java` | AOSP 传感器完整性开关 |

采集 JSON 的字段全集见 1.7 之后的 `a.java` 清单（`fp`/`is_have_hm`/`find_hook_app`/`device_info`/`git_hash`/`version_code`/`data_dir`/`battery_status`/`verTrack`/`statfsid`/`soloader`/`channel`/`device_change`/`wua`/`now_wua`/`launch_count`/`google_play`/`power_sdkv`/`test_env`/`ghost_sdkv`/`loc`/`slk`/`gms`/`adb_enabled`/`mock_location`/`dev_option`/`cmcnt`/`hasFlash`/`openGps`/`memory`/`veritySo`/`binh`/`locale_region`/`appsdk`/`pkgResPath`/`imtp`/`cimt`/`clipText`/`autotime`/`airplane`/`devname`/`nfc`/`nib`/`shcset`/`ipneighbors`/`wired`/`widevine`/`keychain`/`yybr`/`pms`/`sdkbvi="20260924"`/`tpmt`/`dapp`/`tee_data`/`nu`/`vf`/`token`/`spend`），失败分支写 `errType`/`errContent`。其中 `is_have_hm` = `Incite.EnvDetection.j()`（nativeAb）、`nib` = `Incite.EnvDetection.f()`（nativeBb）→ 反向证明 libIncite 的输出直接进入风控指纹。

---

## 3. 相关库

| 库 | 大小 | 是否加固 | 关键事实 |
|---|---:|---|---|
| `libsoulpower.so` | 2,309,736 | Virbox Protector | 4118 thunk / 3 段密文 / 真实代码在匿名段 |
| `libIncite.so` | 2,962,184 | Virbox Protector | 11 个 JNI thunk、INIT_ARRAY 6×0xAC000、依赖 libscs |
| `libscs.so` | 65,480 | **Soul 自研 SVMP** | 见下 |
| `libysdsdk.so` | 1,117,816 | 否（网易易盾） | `e_entry=0`，`DT_PLTRELSZ=13512`（真 PLT）、`DT_RELACOUNT=1343`、PLTGOT 0x1102C0、`DT_RELA=0x3BB80/87000`、SYMTAB 0x2F8、STRTAB 0x1A858/135976、dynsym 2678 行；NEEDED libandroid/liblog/libm/libdl/libc；**无 Virbox 痕迹**（无 `getauxval`/`dlsym` 壳特征串） |
| `libGTNetwork.so` | — | Virbox Protector | 亦含 `Virbox`(0x5270C) 与 `fixup_get_addr_map`(0x6E51B) |
| `libzxprotect.so` | — | 第三方 | 依赖 `libzx-core-d.so`（APK 内**不存在**）→ 不是本任务的加载器 |

`libscs.so`（`D:\workspace\Soul\extracted\lib\arm64-v8a\libscs.so`，65,480 B）是 Soul 自研的指令虚拟化 + 密码学原语库：

- `e_entry = 0x256C`；`DT_NEEDED` = liblog / libm / libdl / libc；`DT_PLTRELSZ = 336`；`DT_INIT_ARRAY = 0xB188` size 32。
- 符号/字符串：`.scscscscscsc18017189389472022464`(0x73D)、`.scscscscscsc16893589289083664148`(0x7F8)、`.scscscscscsc1087594115133372445`(0x824)、`.scscscscscsc5146084502517098560`(0x859)、`O0O0O0O01`–`O0O0O0O04`(0x81A–0x87A)；导出名表 0xD2B9–0xD3D0：`external_aes_sbox`、`external_aes_Rcon`、`external_aes_rsbox`、`external_ref_k`、`external_ref_r`、`AES128_CBC_encrypt_buffer`、`KeyExpansion`、`Cipher`、`AddRoundKey`、`AES128_CBC_decrypt_buffer`、`InvCipher`、`genmd5`、`thv3sign`。
- 编译器串 0xD3F5：`SVMP-LLVM clangj11.0.1 (git@code.soulapp-inc.cn:security-technology/soul-vmp.git 4c8b5ee9ddb56d5c77ef9449ba98dd9898746844)`。
- 导入：`__android_log_print`、`__cxa_atexit`、`calloc`、`gettimeofday`、`malloc`、`memcpy`、`memset`、`printf`、`realloc`、`sscanf`、`strlen`、`vsnprintf`、`__stack_chk_fail`、`__vsprintf_chk`。

→ 推论：Soul 自己实现了 AES-128-CBC、MD5、`thv3sign`（疑为 sign v3），并用 SVMP 把关键函数虚拟化；`libIncite` 通过 `libscs` 调用这些原语。**这意味着即使还原 `nativeGetGbHost`，其字符串也可能由 SVMP 字节码在运行期拼出，而不是普通 rodata。**（`libsoulpower` 不含 `libscs` 依赖，两者走不同保护链。）

`libysdsdk.so` 属于网易易盾标准 SDK，未加固、有完整 PLT，可作为"对照组"验证本报告 1.1/1.2 里"加固库的 PLTRELSZ=0"判据（该库 PLTRELSZ=13512、PLTGOT 正常）。

---

## 4. 未解开的点

| # | 未解点 | 静态结论 | 需要什么才能解 |
|---:|---|---|---|
| 1 | cs 的 SEC_A/SEC_B/T1/PERM 是否沿用 6.37 | **不可判定**。两库明文区 0 命中；常量只在密文/匿名段 | 动态 dump 匿名段，或在 `cs` 生成后做输入-输出对拍 |
| 2 | 是否新增版本字节/盐 | **不可判定**。call-site 契约（4 参数、秒级 ts、`cs`/`sthor` 头）未变，但字节级格式无法验证 | 同 #1；另可比对同 ts/同路径两次调用是否稳定 |
| 3 | AES 的 getKey()/getIv() | **未找到**。算法已确证 `AES/CBC/PKCS5Padding`，key/iv 各 16 B，均在匿名段 | 在 `AESUtil.a()` 返回处下断，读 `SecretKeySpec`/`IvParameterSpec` 内部字节 |
| 4 | DES 的 getDESV2Key(String) | **未找到**。仅知 key = f(会话 token) 的前 8 字节被 `DESKeySpec` 使用 | 同上；或用 `DESUtil.a(token+"-"+ts, token)` 的输出反推（8 字节空间不可暴搜，需 hook） |
| 5 | libIncite 的 gbHost 域名 | **未找到**。明文 0 命中，实现在匿名段 | 运行时日志 `uploadData:<url>`（`a00.l.c`）；或 hook `EnvDetection.g()` |
| 6 | nativeAg 各开关的判定逻辑 | 只知道 4 个开关名与"返回 boolean" | 需 dump nativeAg 实现或逐开关对拍 |
| 7 | 匿名段的内容构成 | 只知道尺寸（libsoulpower 0x2E0410、libIncite 0x52C470）与"约为密文的 2.3–2.4 倍" | 内存 dump；需确认是"解密+填充"还是"解密+VM 展开" |
| 8 | 两库的 RegisterNatives 表位置 | 只知道必然存在（无 `Java_*`） | 在 `JNI_OnLoad`（匿名段 0x2B5408 / 0x372BC8）下断，跟 `(*env)->RegisterNatives` 的第二个参数 |
| 9 | libscs 的 SVMP 字节码格式 | 只知道编译器串与导出原语名 | 需专门逆向 libscs（本次未展开） |
| 10 | `nativeAd(Context,String,String)` 的用途 | 无 Java 调用点，参数形态像 URL/代理 | 需实现体 |

**动态验证的最小路径**（供后续工作参考）：root 设备 → `frida -U -f cn.soulapp.android` → hook `libsoulpower.so!JNI_OnLoad`（等匿名段就绪）→ 枚举 `RegisterNatives` 拿到完整 `{name, sig, fnPtr}` 表 → 在 `SoulPowerful.h/k/l` 的 fnPtr 处读参数与返回值 → 对拍 6.37 的 18 字节布局。gbHost 走 `EnvDetection.g()` 返回值或直接读 `uploadData:` 日志。

---

## 5. 复现与证据索引

**工具**（全部在 `D:\workspace\Soul\analysis\tools\`，只读分析，不改目标文件）

| 脚本 | 作用 |
|---|---|
| `elfutil.py` | phdr 驱动的 vaddr↔offset 映射、节/dynsym/rela 解析 |
| `q_str.py` | 全库字节串检索，输出 off/vaddr/上下文（`q_str.py [@lib] pat…`） |
| `q_dump.py` | 区间可打印串转储 |
| `q_build.py` | **权威版**：解析 .dynsym，在 st_value 处严格解码 thunk（按 adrp 真实 PC=`va+0x14` 取页），一次性生成 `thunks.csv` 与 `thunk_slots.md`，并打印槽唯一性/范围校验 |
| `q_thunks.py` / `q_thunks2.py` / `q_thunks3.py` | 全文件扫描版（不依赖符号表）：初版 → 修 ADD 立即数位域 → 修 adrp 取页；`q_thunks3.py` 结论 = 4,118 条、槽 4,118 唯一、bl 目标全 0x37370 |
| `q_verify.py` | 拿 `thunks.csv` 逐行复核；早期版本因 adrp 取页错误，23 条跨页 thunk（低 12 位 0xFF0/0xFF8）的槽偏差 0x1000，已由 `q_build.py` 修正 |
| `q_slots.py` | 从 `thunks.csv` 渲染 `thunk_slots.md`（旧路径，现由 `q_build.py` 直接产出） |
| `q_join.py` | 解析 .dynsym + 解码 thunk，输出 symbol→thunk va→GOT 槽（libIncite 的 11 条 thunk 表由它首次得到，槽值与 `q_build.py` 一致） |
| `q_rela.py` | .rela.dyn 统计与明细（type 257/1027/1025） |
| `q_entropy.py` | 4KB/1KB 块熵与连续区段分类 |
| `q_virbox.py` | 关键字批量扫描 + 文件名搜索（跨库） |
| `q_which.py` | 判断哪个 so 引用某关键字 |
| `q_adrp2.py` | 解码 adrp(+add)，定位"谁引用了某地址" |
| `jread.py` / `mbody.py` | jadx 源码按行号取函数体（d8 风格） |
| `q_apkstr.py` | 直接在 APK 内 dex 中检索字符串 |

**产物**

| 文件 | 内容 |
|---|---|
| `D:\workspace\Soul\analysis\native_libsoulpower.md` | 本报告 |
| `D:\workspace\Soul\analysis\thunks.csv` | 4416 行：symbol, st_value, st_size, shndx, is_thunk, slot_vaddr（libsoulpower） |
| `D:\workspace\Soul\analysis\thunk_slots.md` | 4118 行完整 thunk→slot 表（含 thunk 文件偏移） |

**关键命令行**（可复现）

```powershell
# 节/程序头/动态段
& "D:\dev-tools\android-sdk\ndk\27.3.13750724\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-readelf.exe" -hlSd "D:\workspace\Soul\extracted\lib\arm64-v8a\libsoulpower.so"
# 入口/init 链反汇编（按地址区间，不看函数边界）
& "...\llvm-objdump.exe" -d --start-address=0x18AA80 --stop-address=0x18AAA0 "…\libsoulpower.so"
# 原始字节（init_array 实值：0x50F458 的 vaddr→off 为 0x22B458）
& "D:\dev-tools\python-3.14.10\python.exe" -c "d=open(r'D:\workspace\Soul\extracted\lib\arm64-v8a\libsoulpower.so','rb').read(); print(d[0x22B458:0x22B498].hex())"
# thunk 全量扫描（参数为 so 路径）
& "D:\dev-tools\python-3.14.10\python.exe" D:\workspace\Soul\analysis\tools\q_thunks3.py
# thunk 表重建（so 路径 + 两个输出文件）
& "D:\dev-tools\python-3.14.10\python.exe" D:\workspace\Soul\analysis\tools\q_build.py "D:\workspace\Soul\extracted\lib\arm64-v8a\libsoulpower.so" "D:\workspace\Soul\analysis\thunks.csv" "D:\workspace\Soul\analysis\thunk_slots.md"
```

**证据强度声明**：本报告中所有地址、字节、字符串均来自 `llvm-readelf`/`llvm-objdump` 输出或对目标文件的直接字节读取；"推断"段落均已标注，且给出可证伪判据。凡标注"不可判定/未找到"的条目，均已给出"为什么静态不可能"的证据（密文熵、匿名段 filesz=0、thunk 指向死代码），而非分析遗漏。
