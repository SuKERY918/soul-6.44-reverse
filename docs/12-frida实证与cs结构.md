# 12 动态实证：Frida/内存直读与 cs 结构

> 版本口径：12.1–12.3、12.4.3 的动态实证来自 **6.44.0**（模拟器 frida + 真机抓包）；12.4.1/12.4.2/12.4.4 为 **6.44.5**（versionCode 26112404）的源码复核与真机 `/proc/pid/mem` 取证。

## 12.1 环境与方法

| 项 | 值 |
|---|---|
| 真机 | OnePlus PLQ110，Android 17（SDK 37），arm64-v8a；6.44.5（versionCode 26112404）安装于本机 |
| 权限 | KernelSU 3.3.1（`ksud 3.3.1-153-gbd8a65e7`，uapi 6），`su -c` 可用；cENV 模块在运行 |
| Frida | **真机上不可用**：attach 即被 cENV 反注入终止，服务端日志为 `agent connection closed`（16.7.19/17.30 均试过），见 11.9。模拟器（MuMu x86_64）上的 Frida 路径只用于 6.44.0 取证 |
| 内存读取 | 零注入：root 下 `dd if=/proc/<pid>/mem` 直读目标进程（`_work/dump/readmem`），用于 GOT 与 `libIncite` 镜像取证 |
| MITM | 系统 CA 可装（文件名须用 `openssl x509 -subject_hash_old`，mitmproxy 为 `c8750f0d.0`），`curl` 经 mitmproxy 验证 `SSL certificate verify ok`；但 **Soul App 不经系统 TrustManager 校验证书**，对 mitmproxy 一律 `tlsv1 alert unknown ca`，因此 MITM 抓不到 `cs`（2026-12-10 实测） |

关键经验（踩坑记录）：

1. **frida 在真机 6.44.5 上不可用**（cENV 反注入）：`frida -U -f` 起 App 即断、attach 后脚本加载被静默终止（`agent connection closed`）。可行替代是零注入的 `/proc/pid/mem` 直读 + `ld.so` 侧解析（GOT → 符号 → 偏移），见 12.4.2。
2. 模拟器路径（MuMu + frida 16.7.19）在 6.44.0 上仍可用；真机 6.44.5 的单次会话须控制在 30 s 内，超时被 cENV 周期检查杀掉（本轮两次中断即此因）——该结论来自模拟器，真机未再复现。
3. 调用 `SoulPowerful.c()/d()/e()/f()` 这类需要内部缓存的 native 方法会让进程变得不稳定，只调用 `h()` 与加密工具类是安全的。
4. MITM 走不通的根因不是 CA 未装：装好 CA 后 `curl` 经 mitmproxy 完全正常，App 仍拒绝（`unknown ca`），说明证书校验在 App 自管实现里（`networkSecurityConfig` 未声明 pinning，见 manifest `@0x7f14000d` 仅 `cleartextTrafficPermitted`）。

## 12.2 密钥实证（AES / DES）

在 App 进程内直接调用 Java 层声明、native 实现的取值函数：

| 取值 | 结果 |
|---|---|
| `cn.soulapp.android.soulpower.utils.AESUtil.getKey()` | `L8rFMb79q.-mCZsi` |
| `cn.soulapp.android.soulpower.utils.AESUtil.getIv()` | `aTACefKpu2Z-im-i` |
| `cn.soulapp.android.soulpower.utils.DESUtil.getDESV2Key("10000003")` | `soulapp123!@#` |
| `…getDESV2Key("300013102832")` / `("soulapp")` | 同为 `soulapp123!@#` |

验证方式不是"看着像"，而是让 App 自己加密、再用本地实现比对：

* App 内 `AESUtil.a("hello")` 返回 16 字节 `37cada4bfc75944a6303e7a06adc57ab`；
* 本地 `AES-128-CBC(PKCS5, key="L8rFMb79q.-mCZsi", iv="aTACefKpu2Z-im-i")` 对 `"hello"` 加密结果**逐字节相同**；
* App 内 `DESUtil.a("10000003-1730000000000","10000003")` 返回 `QH6O4VR7I/Fv3t09R/NE0FQfiC79Wdbo`；
* 本地 `DES-ECB-PKCS5(key="soulapp1")` + Base64 结果**逐字节相同**；且与真机 19:42 抓到的采集头 `sign: QH6O4VR7I/E+dQg9puWWK6O4ZcFWGcEA` 前 10 字符一致（同 key、同为 `10000003-` 开头的首块）。

至此采集通道的两个密码学参数全部闭环：

```
sign = Base64( DES-ECB-PKCS5( appid + "-" + millis , key = "soulapp1" ) )        # 前 8 字节
body = gzip( Base64( AES-128-CBC-PKCS5( json , key = "L8rFMb79q.-mCZsi" , iv = "aTACefKpu2Z-im-i" ) ) )
```

`DESUtil.getDESV2Key` 在 6.44 里对所有入参都返回同一个常量 `soulapp123!@#`（与埋点通道同源），即 6.37 时代"按 appid 派生不同 key"的设计已被简化。

### 12.2.1 真机载荷回解验证

模拟器上取到的 key 是否就是真机在用的 key，用真机抓到的密文反向验证（原始密文 `dyn/collect_ct.bin` **未入库**）：

> 复现状态：UNVERIFIED（缺 dyn/collect_ct.bin 入库，"重新加密后逐字节相同"无法复跑）

| 步骤 | 结果 |
|---|---|
| 真机采集密文 `dyn/collect_ct.bin` | 8,240 B（原始制品未入库） |
| AES-128-CBC 解密（key/iv 同上） | 8,232 B 合法 JSON，`type="GLOBLE_BASE"`，`aid="10000003"`，`extra_data` 62 键（解出明文见 `evidence/payload-goble-base-from-cipher.json`） |
| 对解出的 8,232 B 明文重新加密 | 未重跑（密文未入库）；历史记录称与真机密文 8,240 B 逐字节相同（`reencrypt_matches=True`），标 UNVERIFIED |

密钥一致性仍有仓库内可复核的证据：`evidence/payload-goble-base-from-cipher.json` 就是上述解密产物，`evidence/keys-soulpower.txt` 与 `tools/collect_crypto.py` 的向量可独立验证 AES/DES；但"对真机密文原样加密回去"这一步缺少入库密文，不能作为已复核结论。

（`dyn/collect_body.bin`（未入库）的 8,491 B 与 `Content-Length` 一致，但它不是标准 gzip 流——开头是 `72 dc bf 40`，说明堆里截到的那段 body 前后带了别的字节；gzip/Base64 这层以 10.4 的"8,491 B→11,133 B→8,240 B"长度链为准，不影响上面的结论。）

## 12.3 cs 结构实证（oracle 差分）

以 App 自身的 `SoulPowerful.h(ctx, ts, sb3, sb2)` 作预言机（ts 取秒），固定两个入参、逐项变化再逐字节比对。口径：本章 22 组 oracle（`evidence/cs-oracle.txt`）来自 **6.44.0** 模拟器；12.4.4 的 3 组 harness 来自 **6.44.5** 真机，两个版本的数据不混算。

**样本 A（ts=1796210426, sb3="/p", sb2="abc"）**

```
cs = 02 ad d1 fb e9 fe fb f6 7a a0 00 20 8e 0d 58 0a 00 8e
```

其中 `[1]=0xad`（counter）、`[10..11]=00 20`、`[16]=0x00`、`[17]=0x8e` 是实验时的注入/观测值，不是公式推导结果；本行可推导的只有 `[0]`、`[2..9]`、`[12..15]`，以及由注入 counter 推得的 `[17]`。

对照 `md5("abc" + "SoulPowerful") = d1 e9 fb 7a 2f f1 ce 50`：

| 下标 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
|---|---|---|---|---|---|---|---|---|
| 实际 | d1 | fb | e9 | fe | fb | f6 | 7a | a0 |
| 解释 | m1[0] | t[0:2] | m1[1] | t[2:4] | m1[2] | t[4:6] | m1[3] | t[6:8] |

其中 `t = perm1("6b0ffefa", [3,1,6,5,4,0,7,2]) = "fbfef6a0"`，`ts` 的 8 位十六进制串按 PERM1 重排后**每两个字符塞进一个字节**（有效映射就是这 8 个 hex 字符直接按 ASCII 字节写入，`fbfef6a0` → `fb fe f6 a0`；反汇编层的 `strtoul`/`bswap32` 描述与 oracle 数据不符，见 12.4.2），与 m1 的前 4 字节交错排列。这解释了 6.37 文档里"时间因子与 m1 交错"的说法，也解释了为什么 ts 每 +1 只有第 9 字节按 0x10 步进。

**ts 差分**（sb2/sb3 固定，aa=0）：ts+1/+2 只改变下标 9（`a0→b0→c0`），ts+15/+16 的进位才会波及下标 8 —— 与"两字符一字节"的结论一致。

**sb2 差分**：sb2 从 `""` 到 `"abcdefgh"`，下标 2–9 全变、下标 12–15 不变 —— 印证 `m1 = md5(sb2 + SEC_A)` 且 sb2 不参与 m2。

**sb3 差分**：sb3 从 `"/a"` 到 `"/a?b=c&d=e"`，下标 12–15 全变、下标 2–9 不变 —— 印证 m2 段只吃 sb3 与时间。

**aa 差分**（把 `InfoGather.aa` 置 0/0x11/0x77）：下标 16 原样跟随 aa（`00`/`11`/`77`），下标 17 恒为 `counter ^ 0x23`；再补测 0x80/0xff 时下标 16 变成 `0x77` —— Java `byte` 有符号，负值被 native 回落到 `0x77`（采集完成态）。

**aa 状态机（6.44.5 树实证）**：`InfoGather.java:10` 声明 `aa = 0`；`j()` 里 `aa |= 0x11`（开始），已采集进程再 `|= 0x77` 直接返回；`c.b()` 用**局部** `bArr[0] |= 0x22`（组装）、`|= 0x44`（上传成功），返回后 `h()` 才写回静态字段。cs 在 native 里读静态 `aa`，取值时刻早于写回，故 `[16]` 只会是 `0x11`（首采）或 `0x77`（已采集），不会是 `0x33`/`0x55`。与 6.44.0 真机 4 样本 `0x11/0x11/0x11/0x77` 吻合，详见 `evidence/cs-native-6445.txt` §7。

**[10..11] 的定性（已闭合，2026-12-10 重启实测 + 反汇编）**：`[10]` 是 native 采集**状态字**，`[11]` 是 `(十进制个位 << 4) | v50&0xF`：

* `[10] = *(uint8_t*)libIncite[0x804500]`。GOT `libsoulpower:0x51A418` 指向 libIncite `0x39C0`（跳板），最终执行 `0x501F70`：`adrp x10,#0x804000; ldrb w0,[x10,#0x500]; ret`。该 dword 的形态是 **byte0=状态位图、byte1=标志位**：pid 18291 读得 `0x00000477`（byte0=0x77 上传完成，byte1=0x04），pid 20167 启动后 0.2–6.4 s 读得 `0x11`、8.5 s 起 `0x33`、21:45 读得 `0x00000433`（`evidence/cs-native-6445.txt` §9）；byte0 由 5 处 `ldxrb/stxrb` 单调 OR（`0x11/0x22/0x44/0x88`），byte1 由 `0x501208` 经槽 `0x7FB628` 做 `\|4`/`\|8`（`evidence/cs-writer-chain-6445.txt`）。旧写法 `0x400 \| state` 是把 byte1 的 `0x04` 误读成 dword 的 `0x400`。**不是进程盐**。
* `[11]` = `(D << 4) | (v50 & 0xF)`：`D` = 栈地址 `x29-0xa8` 派生的 3 位十进制串的**个位**（写 cs 串第 22 字符，`0x3855dc` 生成、`0x385708` 拷入）；`v50` = `sub_4DB5A0`（`0x5102E8` GOT → `0x381848`，`/fingerprint/` 路径解析）返回值，**只取低 4 位**（`0x3857F0` 写第 23 字符）。同进程内 `0x385754` 还写过一次 `0x41 + rnd%26` 的第 23 字符，但被后者覆盖（死存储）。
* 因此 `[10]` 与 `[16]` 是**同一采集状态机的两次独立读取**（native int 低字节 vs Java 静态字段）：同刻通常相等（真机 5/5），但可瞬时不同步（pid 20167 样本 C `[10]=0x00` 而 `[16]=0x11`）。所谓"oracle 22 组 `a0`"是 harness 的 GOT 未重定位假象。
* 6.44.5 harness 三向量的 `a6 28`/`3a 68`/`87 78` 同样是 harness 缺陷：mmap 镜像后 `0x51A418` GOT 未重定位（=0），`cbz x8` 跳过 `blr x8`，`w0` 落回 `strtol(var_A8)` 的值。

**最终布局**

```
[0]      = 0x02
[1]      = counter（RW 0x518bd8，实测 0xad/0xaf；语义=环境/状态检测位图，非自增，见 23 §23.11.2）
[2..9]   = interleave( md5(sb2 + "SoulPowerful")[0..3], perm1(hex8(ts)) )
[10]     = libIncite[0x804500] 低字节 = (0x400 | 采集状态) & 0xFF（0x00/0x11/0x33/0x77）
[11]     = 十进制个位 << 4 | sub_4DB5A0 返回值低 4 位
[12..15] = md5(sb3 + perm2(hex8(ts)) + "kG@yGB9")[:4]
[16]     = InfoGather.aa（采集状态字：首采 0x11、已采集 0x77）
[17]     = counter ^ 0x23
```

> 下标是"二进制字节"视角；Java 层拿到的 `CS` 是这 18 字节的 **36 字符十六进制串**（见 12.4.2 的返回值说明）。

与 6.37 相比：PERM1、`SEC_A="SoulPowerful"`、`SEC_B="kG@yGB9"`、0x02 魔数、counter 机制保留；把 `0x133-counter` 换成了 `counter ^ 0x23`，并且时间从"4 字节数值"变成"8 位 hex 串按 PERM1 重排后两字符一字节"。6.37 文档（参考项目 docs/06 章）的"进程盐"说法在 6.44 上应改读为**采集状态字**（`[10]` 与 `[16]` 同源），见 12.4.2 与 `evidence/cs-native-6445.txt` §9/§11。

## 12.4 4 字节段的最终解

把 PERM2 从参考项目的 `[1,4,7,6,2,5,3,0]` 改成**由常量表 `25387164` 逐字符减 0x31** 得到的 `[1,4,2,7,6,0,5,3]` 后，

```
ys = "".join(("%08x" % ts_sec)[i] for i in PERM2)      # 8 个 hex 字符，按 ASCII 串使用
md5( sb3 + ys + "kG@yGB9" )[:4] == cs[12..15]
```

给定观测注入的 `[1]`（counter）、`[10..11]`、`[16]`（aa）后，22 组 6.44.0 oracle 的 **12 个可预测字节（`[2..9]` 与 `[12..15]`）22/22 全部命中**（`tools/cs_spec.py` 可现场复算；`tools/verify_cs_oracle.py` 只断言这 12 字节，注入值不作推导）。这不是"cs 18 字节全部复现"：`[10..11]` 仍为 UNVERIFIED。

参考项目文档里 PERM2 的取值是把 `25387164` 当"索引串"的方式算错的（`[1,4,7,6,2,5,3,0]`），6.37 时代它能拼出前 10 字节、所以一直被当成对的；6.44 用它算 m2 段必然对不上，这也是我前几轮卡在"剩 4 字节"的根因。

**真机样本的残差**：用同一算法回算真机 `at=1a2367c010e` 那条，用抓包头构造的 `sb2` 可复现 `m1=cb ae 91 97`、`p1=fb fe f6 a0`；`[1]=0xaf`、`[10..11]=11 17`、`[16]=0x11`、`[17]=0x8c` 是观测/注入值（`p1` 是直接映射，不存在"前缀/后缀"关系）。与真机 `02afcbfbaefe91f697a011174593257b118c` 相比，`[0]`、`[2..9]`、`[16]`、`[17]` 一致，`[12..15]=45 93 25 7b` 未闭合。穷举排除见 12.4.3：6.44.5 公式已由 12.4.2/12.4.4 证明，6.44.0 这 4 条样本的残差只能归因于 `Q`（sb3）不可得或版本差异，不得再写成"算法已闭合、18/18 一致"。

### 12.4.1 6.44.5 的入参构造（源码级，残差已可解释）

6.44.5 里 `cs` 的调用链在 Java 侧就能读全，不必 hook：

* `cn.soulapp.android.net.utils.k.b(Context, ua, url, tsMs)`（即 6.44.0 的 `SignUtils`）与拦截器 `jy.f`（即 `ParamsInterceptor`）是同一套逻辑的两个副本。
* **`at`**：`jy.f.e(ms)` = `Hi.a()` 非空且 `SConfiger.getBoolean(Hi.a(), true)` 时取 `Hi.bth(ms, iy.t.f235944h)`，否则 `Long.toHexString(ms)`。
* **`ts`（传给 native）**：`(int)(Long.parseLong(at, 16) / 1000)` —— 由**已写入的 `at` header** 反解，不是 `ms/1000`。
* **`sb2`**：header 名 `{tk,di,sdi,aid,av,at,User-Agent}` 排序后，取**非空值**按序直接拼接（`Arrays.sort` 对 7 个字符串）。
* **`sb3`**：签名时刻请求的 `path`，若 query 非空再拼 `?` + 按名排序的 `k=v&...`；query 值取 `HttpUrl.E(i)`（OkHttp 返回的是**已解码值**），若 body 是 `FormBody` 则 `URLDecoder.decode` 后并入同一张表。
* 顺序很关键：`intercept` 先 `a()` 注入 `bi/bik`（必要时 `use_policy_page_id`），再 `d()` **重排并重写 URL 的 query**，最后 `b()` 才计算 `sb2/sb3` 并签名 —— 因此签名用的 `sb3` 永远是被规范化**之后**的 query。
* 拦截链顺序是 `a()`（注入 `bi`/`bik`）→ `d()`（重排 query）→ `b()`（签名），所以**被注入的 query 也在签名内**；对没有后续改写的请求，抓到的请求行应当就是 `sb3`。12.4.3 用 4 条真机样本做的穷举说明：这几条样本的 `sb3` 另含抓包未记录的内容，而不是注入发生在签名之后。

### 12.4.2 6.44.5 native 段复核（`sub_38515C` = `SoulPowerful.h`）

> 复现状态：UNVERIFIED（缺 6.44.5 解密镜像入库；工作区 `_work/nh/soulpower_full.bin` 为填充样本，`0x305130`/`0x31317c` 等地址处全是 `0x11`，无法重跑 IDA 反编译）

对已 dump 的 `libsoulpower.so` 解密镜像在 IDA 里反编译 `0x38515c`（406 行），逐条对上上文布局：

* 入参：`(JNIEnv*, jclass, jobject ctx, jint ts, jstring sb3, jstring sb2)`；`ctx == NULL` 或 `ts == 0` 直接返回空串，`sb3 == NULL` 返回 NULL。
* `v76[0]=0x02`、`BYTE1(v76[0])=*(BYTE*)off_50F6A0`（counter）—— 即 `[0]=0x02`、`[1]=counter`。
* `sprintf("%08x", ts)` 后按 `PERM1`（`0x518B70 → 0x31317c` 的 `"42765183"`）取位得到 8 个 hex 字符；**有效映射是这 8 个字符直接按 ASCII 字节写入**并交错进 `[2..9]`（如 ts=1796210426 → `"fbfef6a0"` → 字节 `fb fe f6 a0`）；`md5(sb2 + "SoulPowerful")` 取前 4 字节 `m1`，写入序 `m1[0],p1[0],m1[1],p1[1],m1[2],p1[2],m1[3],p1[3]`。反汇编曾读出的 `strtoul`/`bswap32` 与 22 组 oracle + 3 组 harness 数据不符，该实现细节 **UNVERIFIED**（不排除反汇编层存在等价写法）。
* `PERM2`（`0x518B78 → 0x3030e3` 的 `"25387164"`）同样取位得到 8 个 hex 字符 `ys`，以字符串形式拼在 `sb3` 之后再加 `"kG@yGB9"`，`md5` 取前 4 字节 → `[12..15]`（ts=1796210426 → `ys="bf0af6ef"`，`[12..15]=8e 0d 58 0a`）。`strtoul`+`bswap32` 的旧描述同 p1 一并撤回，实现细节 UNVERIFIED。
* `[16]` = `GetStaticByteField(FindClass("cn/soulapp/android/soulpower/InfoGather"), "aa")`；`[17]` = `counter ^ 0x23`。
* `[10..11]` **已闭合（2026-12-10，反汇编 + 重启实测，见 `evidence/cs-native-6445.txt` §9/§11）**：
  - `[10]` = `*(uint8_t*)MEMORY[0x51A418]()`。真机 GOT `0x51A418` = `libIncite base+0x39C0`，该 thunk `bl 0x2386E0`（Virbox 块，`b 0x259BC0`）后 `br 0x501F70` = `adrp 0x804000; ldrb w0,[x10,#0x500]; ret`，即返回 **incite 镜像 `0x804500` 的低字节**。该 dword = `0x400 | 采集状态`：重启实测 pid 20167 在 0.2–6.4 s 为 `0x11`、8.5 s 起 `0x33`、21:45 为 `0x00000433`；pid 18291 在上传完成后为 `0x00000477`。**是状态字，不是进程盐**。
  - `[11]` = `(D << 4) | (v50 & 0xF)`：`D` = `var_A8[2]`（`0x385584-0x385608` 由栈地址 `x29-0xa8` 生成 3 位十进制 ASCII 的第 3 位，`0x385708` 拷入）；`v50` = `sub_4DB5A0`（thunk → GOT `0x5102E8` → 镜像 `0x381848`，`"/fingerprint/"` URL 解析）返回值，取**低** 4 位（`0x3857F0` 写 cs 串第 23 字符）。同一位置先写过 `0x41 + rnd%26`，被覆盖（死存储）。7 条真机样本的低 nibble 恒为 `7`、高 nibble 覆盖 `0/2/3/5/7`（`evidence/cs-native-6445.txt` §11.1）；`v50` 的具体返回值仍 UNVERIFIED，实现签名器时可取任意 `D`。
  - `[10]` 与 `[16]` **同源**（同一采集状态机的两次读取）：真机 5/5 相等，但 pid 20167 样本 C 出现 `[10]=0x00` / `[16]=0x11` 的瞬时不同步；oracle 22 组 `a0 00` 是 harness GOT 未重定位的假象，不构成"不等于 aa"的证据。
  - harness 的 `a6 28`/`3a 68`/`87 78` 是 harness 缺陷：镜像 `0x51A418` GOT 未重定位（=0）→ `cbz x8` 跳过 `blr` → `w0` 保留 `strtol(var_A8)` 结果（0–999）。故 harness 数据不能反推真机语义。
* 返回值：`sub_38D3BC(env, buf)` → `NewStringUTF`，所以 Java 侧拿到的 `CS` 是**36 字符的十六进制字符串**（18 字节的 hex 表示），不是 18 字节原始二进制。这也是为什么日志里看到的 `cs` 全都是 `0-9a-f`。

### 12.4.3 真机 6.44.5 抓包实测（phone 18/18 闭合）

> 复现状态：已实测。2026-12-10 在 PLQ110（Android 17 / KernelSU）抓得 `api-account.soulapp.cn` 三条请求，完整输入与 `cs` 见 `evidence/cs-native-6445.txt` §8；2026-12-11 又用假账号在同一端点触发一次 POST，并从进程内存取出**含 FormBody 的完整 Q**，见 `evidence/cs-post-form-6445.txt`。校验脚本 `tools/verify_cs_native_6445.py`（8/8 PASS）。

抓包方法见 23.10：mitmproxy 经 `adb reverse` 作系统代理。关键障碍是 App 的 mount namespace 在开机时已把
`/apex/com.android.conscrypt/cacerts` bind 到随后被删除的源 inode（mountinfo 显示 `//deleted`），Conscrypt
因此读不到 CA；修复是对 App 进程 `nsenter -t <pid> -m -- umount` 后重新 bind，再触发请求。

三条样本逐字节比对（`H` 按 `k.java:34-42` 排序：`User-Agent,aid,at,av,di,sdi`，`tk` 空跳过；
`Q` = path + `?` + 解码后按 key 排序的 query）：

| 请求 | 结果 |
|---|---|
| `/v2/account/phoneRegistered` | **18/18 一致**：`[2..9]=m1\|p1`、`[10..11]=77 57`、`[12..15]=m2`、`[16]=0x77`、`[17]=0x8c` |
| `/zzt/get/mobile` | `[2..9]`、`[10..11]`、`[16]`、`[17]` 一致；`[12..15]` 实测 `fbce0f74` vs 计算 `6f85abbf` |
| `/v7/account/login` | 同上；`[12..15]` 实测 `e0503be1` vs 计算 `e0bbbec9` |
| `/v7/account/login`（2026-12-11 动态） | **18/18 一致**：Q 含表单字段 `area`/`password`/`phone`/`sMDeviceId`（按 key 排序并入），`[10..11]=77 87`、`[12..15]=ef 9a 69 37`、`[16]=0x77`、`[17]=0x8c` |

`phoneRegistered` 与 2026-12-11 的 `v7/account/login` 都是 18/18 全字节证据：前者验证 GET，后者验证 POST。
`zzt`/`login` 与 `phoneRegistered` 同走 `k.b`，但当年只留 URL、没留 body，`[12..15]` 无法用抓到的 URL 复算
（已排除 ts ±30s、`bi` 编码变体、去 `area/phone`、无 query、加 host、不排序、原始编码直接追加）。
2026-12-11 的动态样本证明根因是 **`Q` 少了 FormBody 字段**，不是公式错误（`evidence/cs-post-form-6445.txt` §6）；
拦截器 `jy/f.java` 把表单字段 `URLDecoder.decode` 后与 URL 参数合并（同名 body 覆盖），再按 key 排序生成 `Q`。
两条历史样本的 body（`password`/`phone`/`token`/`opToken`/`operator`）无法从历史抓包恢复，故保留「不可复现」标注。

历史：6.44.0 的 4 条样本（10.4）当时 `[12..15]` 未闭合，原因同为 `Q` 不可得；6.44.5 抓包已证明公式成立，
6.44.0 样本不再作为反例。

### 12.4.4 6.44.5 native 实测（harness 直接调用 `h`）

反编译只能证明"代码看起来是什么"，本节用真机上的原生 harness 直接执行 `h` 来证明"它实际算什么"。

> 复现状态：UNVERIFIED（缺 harness 二进制与 6.44.5 解密镜像入库；`tools/native_harness/` 只有源码，实测向量记录在 `evidence/cs-native-6445.txt`）

方法（`tools/native_harness/`）：把解密镜像 mmap 回原基址 `0x7b5683c000`；把镜像里 339 个指向外部库的指针按 `imports.txt` 用 `dlsym` 重新解析；再构造假 `JNIEnv`，实现 `h` 实际用到的槽位——`FindClass`(0x30)、`GetStaticFieldID`(0x480)、`GetStaticByteField`(0x498)、`GetStaticMethodID`(0x388)、`CallStaticObjectMethodV`(0x398)、`NewStringUTF`(0x538)、`GetStringUTFChars`(0x548)、`DeleteLocalRef`(0xB8)、`ExceptionCheck`(0x720)、`ExceptionClear`(0x88)，最后按 6 参数调用 `h(env, NULL, ctx, ts, sb3, sb2)`。

三组实测（假 Context 非空、`aa` 固定 `0x11`、cave 桩把 `0x51A418` 相关函数固定返回 `0x42`）：

| `ts` | `sb3` | `sb2` | `CS` |
|---|---|---|---|
| 1796210426 | `/p` | `abc` | `02afd1fbe9fefbf67aa0a6288e0d580a118c` |
| 1796210426 | `/p` | `abd` | `02afd2fbaafe8bf6fba03a688e0d580a118c` |
| 1796210427 | `/p` | `abc` | `02afd1fbe9fefbf67ab0877846566415118c` |

与 `tools/cs_spec.py` 的规范逐字节对比：

* `[2..9]` = `m1`（`md5(sb2 + "SoulPowerful")`）与 `p1`（`PERM1` 取位后 8 个 hex 字符**直接成字节**，不是 `bswap32`）交错 —— 一致（`d1 e9 fb 7a` / `fb fe f6 a0`）；
* `[12..15]` = `md5(sb3 + ys + "kG@yGB9")` 前 4 字节，`ys` 为 PERM2 取位后的 8 个 hex 字符 —— 一致（`8e 0d 58 0a`；`ts` 加 1 后变成 `46 56 64 15`）；
* `[16]` = `aa`（`0x11`）、`[17]` = `counter ^ 0x23`（`0xaf ^ 0x23 = 0x8c`）—— 一致；
* `[10..11]` = `a6 28` / `3a 68` / `87 78`：**harness 缺陷，不是真机语义**。镜像 `0x51A418` 的 GOT 项未按真机重定位（=0），`h` 的 `cbz x8` 跳过 `blr x8`，`w0` 保留 `strtol(var_A8)` 的结果（0–999），hex 回写即观测值。真机语义已由 GOT 链 + 反汇编 + 重启实测闭合（12.4.2 与 `evidence/cs-native-6445.txt` §9/§11）：`[10]` = incite `0x804500` 低字节（`0x400|采集状态`），`[11]` = 十进制个位<<4 | `v50&0xF`。

输入边界也验了：`ts = 0` 时 `h` 返回空串，与 12.4.2 的 `ctx == NULL || ts == 0 → NewStringUTF("")` 吻合。

**结论**：6.44.5 的 `h` 在 12 个可预测字节（`[2..9]`、`[12..15]`）及观测项 `[16]`/`[17]` 上与 12.3/12.4 的公式一致；`[10..11]` 已闭合为采集状态字与指纹派生 nibble。因此 12.4.3 的 `[12..15]` 残差只能是 `Q`（sb3）入参或版本差异，与算法实现无关。

## 12.5 复现工具

以下脚本都在仓库 `tools/` 下（工作目录 = `soul-6.44-reverse`）：

| 工具 | 用法 | 说明 |
|---|---|---|
| `tools/collect_crypto.py` | `verify` / `sign <appid> <millis>` / `enc <json_file>` / `dec <b64_file>` | 12.2 的 AES/DES 与 gzip 信封；`verify` 用两组向量自检（需 pycryptodome） |
| `tools/cs_spec.py` | `selftest`；`rest --at --path [--query] [--headers] --counter --salt --aa`；`diff … --observed` | 6.44.5 cs 公式的参考实现：只复算 12 个可预测字节，`[1]`/`[10..11]`/`[16]` 由调用方注入观测值 |
| `tools/verify_cs_oracle.py` | `python tools/verify_cs_oracle.py [--oracle evidence/cs-oracle.json] [--counter … --salt … --aa …]` | 断言 22 组 6.44.0 oracle 的 12 个可预测字节，失败非零退出 |
| `tools/cs_oracle_from_evidence.py` | `python tools/cs_oracle_from_evidence.py [cs-oracle.txt] [cs-oracle.json]` | 由原始文本重建 oracle JSON |
| `tools/verify_cs_device.py` | `python tools/verify_cs_device.py [--allow-known-residual]` | 6.44.0 真机 4 条样本逐字节比对；mismatch 默认非零退出，`--allow-known-residual` 只容忍未闭合的 `[12..15]` |
| `tools/verify_cs_native_6445.py` | `python tools/verify_cs_native_6445.py` | 6.44.5 真机 4 条 cs 样本逐字节比对（`phoneRegistered`/`bundlePatches` 18/18，`zzt`/`login` 核心字节一致、`[12..15]` 计残差）+ §10.2 三条堆内样本 `[2..9]` 断言，7/7 PASS |
| `tools/soulcrypt_fp.py` | `selftest` / `decrypt` / `build` | 13 章指纹体 |

历史命令里的 `work/`、`dyn/` 等原始分析目录未入库，按本表复跑即可。

## 12.6 证据文件

| 文件 | 内容 |
|---|---|
| `evidence/keys-soulpower.txt` | AES key/iv、DES key 的取值与来源说明 |
| `evidence/cs-oracle.txt` | 本轮全部 oracle 输入/输出（22 组，原始文本） |
| `evidence/cs-oracle.json` | 由上一行解析出的 22 组 `[ts, sb3, sb2, cs]`；`tools/verify_cs_oracle.py` 只断言其中 12 个可预测字节（`[1]`/`[10..11]`/`[16]` 取观测注入），`tools/cs_oracle_from_evidence.py` 可重新生成 |
| `evidence/collect-crypto-vectors.txt` | AES/DES 两组加解密向量 |
| `evidence/cs-formula.txt` | 22 组 oracle 与最终公式（可复算 12 字节；`tools/verify_cs_oracle.py` 可复跑） |
| `evidence/cs-samples.txt` | 6.44.0 真机 4 条样本（`at`/`cs`/字节，含 aa 0x11→0x77 的 `[10]==[16]` 对照） |
| `evidence/soulcrypt-h-vectors.txt` | 指纹体 `SoulCrypt.h` 的三条真机向量（13 章） |
| `evidence/cs-native-6445.txt` | 6.44.5 `sub_38515C` 反编译证据、`jy/f`/`k` 入参构造（12.4.1/12.4.2）；§8 为 2026-12-10 真机抓包的三条 cs 与 headers；§9 为 `libIncite[0x804500]` 状态字重启实测；§10 为 `bundlePatches` 18/18 样本与四条零注入堆内样本；§11 为 `[10]`/`[11]` 最终语义 |

`dyn/collect_ct.bin`、`dyn/collect_body.bin` 等原始抓包制品未入库，相关结论见 12.2.1 的 UNVERIFIED 标记。

## 修订记录（2026-12-10）

1. 全文补版本口径：22 组 oracle 与 12.1–12.3/12.4.3 的动态实证为 **6.44.0**，12.4.1/12.4.2/12.4.4 与 3 组 harness 为 **6.44.5**，两版本数据不混算。
2. §12.2.1：原始密文 `dyn/collect_ct.bin` 未入库，"重新加密逐字节相同"改标 UNVERIFIED，只保留可复核的解密产物与密钥向量。
3. §12.3/§12.4：`[10..11]` 的定性历经两次修订——先撤回"进程盐、同进程恒定"（三套数据矛盾，标 UNVERIFIED），后于 2026-12-10 重启实测闭合为「`[10]` = incite 状态字低字节、`[11]` = 十进制个位<<4 | `v50&0xF`」，布局表已同步。
4. §12.4：把"22/22 全命中、cs 18/18 完全复现"改为"注入 `[1]`/`[10..11]`/`[16]` 观测值后，12 个可预测字节 22/22"；删除不存在的 `dyn/verify_cs_full.py`。
5. §12.4.2：`strtoul`+`bswap32` 的旧描述与 22 组 oracle + 3 组 harness 数据不符，改为"按 PERM 取位后 8 个 hex 字符直接成字节"，实现细节标 UNVERIFIED；`[10..11]` 的"hex 20–23 回写"解释一并撤回。
6. §12.4.3：残差段改为"`[0]`/`[2..9]`/`[16]`/`[17]` 一致、`[12..15]` 未闭合"，补 UNVERIFIED 标记，并写明 6.44.0 残差原因是 `Q` 不可得或版本差异，不得断言 18/18。
7. §12.4.4：补 harness 二进制与解密镜像未入库标记；`p1` 改为直接映射（非前缀/后缀关系）；`[10..11]` 标 UNVERIFIED。
8. §12.5：工具清单按仓库实际 `tools/` 重列（collect_crypto / cs_spec / verify_cs_oracle / cs_oracle_from_evidence / verify_cs_device / soulcrypt_fp），删除失效的绝对路径。
9. §12.6：`cs-oracle.json`/`cs-formula.txt` 描述改为只断言 12 字节；补 `cs-samples.txt`；注明 dyn 制品未入库。
10. §12.4.3：改为 6.44.5 真机抓包实测——`phoneRegistered` 18/18 全字节闭合，`zzt`/`login` 仅 `[12..15]` 残差；新增 `tools/verify_cs_native_6445.py` 与 `evidence/cs-native-6445.txt` §8；撤回「MITM 与 uprobe 两条路都已失败」的表述（MITM 已通，取决于 mount namespace 修复）。
