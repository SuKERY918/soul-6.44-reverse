# 12 模拟器 + Frida 实证：采集密钥与 cs 结构

## 12.1 环境与方法

| 项 | 值 |
|---|---|
| 模拟器 | MuMu（MuMuNx），`adb 127.0.0.1:16384`，x86_64 / Android 15（SDK 35）/ 型号伪装 PHY110 |
| 权限 | KernelSU（`id` → `context=u:r:ksu:s0`），ARM 翻译 `libnb.so`，Soul 的 arm64 so 经 houdini 运行 |
| Frida | `frida-server 16.7.19 android-x86_64`，`/data/local/tmp/.fs16`，监听 127.0.0.1:27042 |

关键经验（踩坑记录）：

1. **frida 17 的 `Java` 桥在 attach 场景下不可用**（`ReferenceError: 'Java' is not defined`），必须换 **frida 16.7.19**（服务端与 Python 绑定都用同一版本）。
2. **frida-server 在跑时启动 App，App 会立即退出**：cENV 在启动阶段就能发现注入环境。可行顺序是「先启动 App → 等 10 s → 起 frida-server → attach → 单次会话控制在 30 s 内 → detach → 杀 server」。超过约 40 s，cENV 的周期检查会杀掉进程（本轮两次被中断即此因）。
3. 调用 `SoulPowerful.c()/d()/e()/f()` 这类需要内部缓存的 native 方法会让进程变得不稳定，只调用 `h()` 与加密工具类是安全的。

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

模拟器上取到的 key 是否就是真机在用的 key，用真机抓到的密文反向验证：

| 步骤 | 结果 |
|---|---|
| 真机采集密文 `dyn/collect_ct.bin` | 8,240 B |
| AES-128-CBC 解密（key/iv 同上） | 8,232 B 合法 JSON，`type="GLOBLE_BASE"`，`aid="10000003"`，`extra_data` 62 键 |
| 对解出的 8,232 B 明文重新加密 | **与真机密文 8,240 B 逐字节相同**（`reencrypt_matches=True`） |

这条比"模拟器里加密 hello 能对上"更硬：同一把 key/iv 能把**真机抓到的线上密文**解成合法采集 JSON 并原样加回去，密钥不可能再有偏差。解出的明文已存 `report/evidence/payload-goble-base-from-cipher.json`。

（`dyn/collect_body.bin` 的 8,491 B 与 `Content-Length` 一致，但它不是标准 gzip 流——开头是 `72 dc bf 40`，说明堆里截到的那段 body 前后带了别的字节；gzip/Base64 这层以 10.4 的"8,491 B→11,133 B→8,240 B"长度链为准，不影响上面的结论。）

## 12.3 cs 结构实证（oracle 差分）

以 App 自身的 `SoulPowerful.h(ctx, ts, sb3, sb2)` 作预言机（ts 取秒），固定两个入参、逐项变化再逐字节比对。

**样本 A（ts=1796210426, sb3="/p", sb2="abc"）**

```
cs = 02 ad d1 fb e9 fe fb f6 7a a0 00 20 8e 0d 58 0a 00 8e
```

对照 `md5("abc" + "SoulPowerful") = d1 e9 fb 7a 2f f1 ce 50`：

| 下标 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
|---|---|---|---|---|---|---|---|---|
| 实际 | d1 | fb | e9 | fe | fb | f6 | 7a | a0 |
| 解释 | m1[0] | t[0:2] | m1[1] | t[2:4] | m1[2] | t[4:6] | m1[3] | t[6:8] |

其中 `t = perm1("6b0ffefa", [3,1,6,5,4,0,7,2]) = "fbfef6a0"`，`ts` 的 8 位十六进制串按 PERM1 重排后**每两个字符塞进一个字节**，与 m1 的前 4 字节交错排列。这解释了 6.37 文档里"时间因子与 m1 交错"的说法，也解释了为什么 ts 每 +1 只有第 9 字节按 0x10 步进。

**ts 差分**（sb2/sb3 固定，aa=0）：ts+1/+2 只改变下标 9（`a0→b0→c0`），ts+15/+16 的进位才会波及下标 8 —— 与"两字符一字节"的结论一致。

**sb2 差分**：sb2 从 `""` 到 `"abcdefgh"`，下标 2–9 全变、下标 12–15 不变 —— 印证 `m1 = md5(sb2 + SEC_A)` 且 sb2 不参与 m2。

**sb3 差分**：sb3 从 `"/a"` 到 `"/a?b=c&d=e"`，下标 12–15 全变、下标 2–9 不变 —— 印证 m2 段只吃 sb3 与时间。

**aa 差分**（把 `InfoGather.aa` 置 0/0x11/0x77）：下标 16 原样跟随 aa（`00`/`11`/`77`），下标 17 恒为 `counter ^ 0x23`；再补测 0x80/0xff 时下标 16 变成 `0x77` —— Java `byte` 有符号，负值被 native 回落到 `0x77`（采集完成态）。

**进程盐（重要更正）**：早前把下标 10–11 当成 `f(aa)` 是错的。同一 aa 值在不同进程里得到不同值（本机三轮分别观测到 `00 20`、`33 80`、`33 10`），而同一进程内换任何 aa 都恒定 —— 这与参考项目 6.37 文档里"b10–11 是进程盐、高 nibble 随机、跨进程变化、服务端不可能校验"的结论完全一致，6.44 保留了这个字段。12.4.2 的反编译进一步显示这 4 个 hex 位是「进程相关函数低字节 + 栈地址派生字符 + 校验函数首字符」拼出来的复合标记，按"服务端不校验"处理仍然成立。

**最终布局**

```
[0]      = 0x02
[1]      = counter（RW 0x518bd8，实测 0xad/0xaf，随进程内计数变化）
[2..9]   = interleave( md5(sb2 + "SoulPowerful")[0..3], perm1(hex8(ts)) )
[10..11] = 进程盐              # 同一进程恒定、跨进程随机，服务端不校验
[12..15] = md5(sb3 + perm2(hex8(ts)) + "kG@yGB9")[:4]
[16]     = InfoGather.aa
[17]     = counter ^ 0x23
```

> 下标是"二进制字节"视角；Java 层拿到的 `CS` 是这 18 字节的 **36 字符十六进制串**（见 12.4.2 的返回值说明）。

与 6.37 相比：PERM1、`SEC_A="SoulPowerful"`、`SEC_B="kG@yGB9"`、0x02 魔数、counter 机制、10–11 进程盐全部保留；把 `0x133-counter` 换成了 `counter ^ 0x23`，并且时间从"4 字节数值"变成"8 位 hex 串按 PERM1 重排后两字符一字节"。6.37 文档 `参考项目 docs/06 章` 对 10–11 的定性（进程盐、服务端无法校验）在 6.44 依然成立，本轮一度把它误判成 aa 派生，是靠"同 aa 跨进程取值不同"这一组对照才纠正的。

## 12.4 4 字节段的最终解

把 PERM2 从参考项目的 `[1,4,7,6,2,5,3,0]` 改成**由常量表 `25387164` 逐字符减 0x31** 得到的 `[1,4,2,7,6,0,5,3]` 后，

```
md5( sb3 + perm2(hex8(ts)) + "kG@yGB9" )[:4] == cs[12..15]
```

22/22 组 oracle 样本全部命中（`dyn/verify_cs_full.py`），cs 至此 **18/18 字节完全复现**，`tools/cs_spec.py` 已同步为 6.44 算法并通过同一批样本校验。

参考项目文档里 PERM2 的取值是把 `25387164` 当"索引串"的方式算错的（`[1,4,7,6,2,5,3,0]`），6.37 时代它能拼出前 10 字节、所以一直被当成对的；6.44 用它算 m2 段必然对不上，这也是我前几轮卡在"剩 4 字节"的根因。

**真机样本的残差**：用同一算法回算真机 `at=1a2367c010e` 那条，用抓包头构造的 `sb2` 可复现 `m1=cb ae 91 97`、`p1=fb fe f6 a0`、`[10..11]=11 17`、`[16]=0x11`、`[17]=0x8c`，即 **前 12 字节与末 2 字节全部一致**，只剩 `[12..15]`。`[12..15]` 的穷举排除见 12.4.3：算法本身已闭合，残差只剩"这些样本的 `sb3` 入参不可得"。

### 12.4.1 6.44.5 的入参构造（源码级，残差已可解释）

6.44.5 里 `cs` 的调用链在 Java 侧就能读全，不必 hook：

* `cn.soulapp.android.net.utils.k.b(Context, ua, url, tsMs)`（即 6.44.0 的 `SignUtils`）与拦截器 `jy.f`（即 `ParamsInterceptor`）是同一套逻辑的两个副本。
* **`at`**：`jy.f.e(ms)` = `Hi.a()` 非空且 `SConfiger.getBoolean(Hi.a(), true)` 时取 `Hi.bth(ms, iy.t.f235944h)`，否则 `Long.toHexString(ms)`。
* **`ts`（传给 native）**：`(int)(Long.parseLong(at, 16) / 1000)` —— 由**已写入的 `at` header** 反解，不是 `ms/1000`。
* **`sb2`**：header 名 `{tk,di,sdi,aid,av,at,User-Agent}` 排序后，取**非空值**按序直接拼接（`Arrays.sort` 对 7 个字符串）。
* **`sb3`**：签名时刻请求的 `path`，若 query 非空再拼 `?` + 按名排序的 `k=v&...`；query 值取 `HttpUrl.E(i)`（已编码），若 body 是 `FormBody` 则 `URLDecoder.decode` 后并入同一张表。
* 顺序很关键：`intercept` 先 `a()` 注入 `bi/bik`（必要时 `use_policy_page_id`），再 `d()` **重排并重写 URL 的 query**，最后 `b()` 才计算 `sb2/sb3` 并签名 —— 因此签名用的 `sb3` 永远是被规范化**之后**的 query。
* 拦截链顺序是 `a()`（注入 `bi`/`bik`）→ `d()`（重排 query）→ `b()`（签名），所以**被注入的 query 也在签名内**；对没有后续改写的请求，抓到的请求行应当就是 `sb3`。12.4.3 用 4 条真机样本做的穷举说明：这几条样本的 `sb3` 另含抓包未记录的内容，而不是注入发生在签名之后。

### 12.4.2 6.44.5 native 段复核（`sub_38515C` = `SoulPowerful.h`）

对已 dump 的 `libsoulpower.so` 解密镜像在 IDA 里反编译 `0x38515c`（406 行），逐条对上上文布局：

* 入参：`(JNIEnv*, jclass, jobject ctx, jint ts, jstring sb3, jstring sb2)`；`ctx == NULL` 或 `ts == 0` 直接返回空串，`sb3 == NULL` 返回 NULL。
* `v76[0]=0x02`、`BYTE1(v76[0])=*(BYTE*)off_50F6A0`（counter）—— 即 `[0]=0x02`、`[1]=counter`。
* `sprintf("%08x", ts)` 后按 `PERM1`（`0x518B70 → 0x31317c` 的 `"42765183"`）重排，`strtoul(...,0,16)` 再 `bswap32` → 4 字节 `p1`；`md5(sb2 + "SoulPowerful")` 取前 4 字节 `m1`，交错写入 `[2..9]`：`m1[0],p1[0],m1[1],p1[1],m1[2],p1[2],m1[3],p1[3]`。
* `PERM2`（`0x518B78 → 0x3030e3` 的 `"25387164"`）同样重排后 `strtoul`/`bswap32`，`hex()` 回 8 字符，拼在 `sb3` 之后再加 `"kG@yGB9"`，`md5` 取前 4 字节 → `[12..15]`。
* `[16]` = `GetStaticByteField(FindClass("cn/soulapp/android/soulpower/InfoGather"), "aa")`；`[17]` = `counter ^ 0x23`。
* `[10..11]` 不是简单随机：`h` 把前 16 字节 `hex()` 成 32 字符后，**回写第 20–23 字符**（即二进制 `[10..11]` 的 4 个 hex 位），来源是 `MEMORY[0x51A418]()` 的低字节 hex（2 字符）、一个由栈地址参与计算的字符、以及 `sub_4DB5A0(...)` 结果 hex 的首字符。这解释了"同进程内换 aa 恒定、跨进程随机"的表象：它其实是一段与进程/请求相关的 4 字符标记，服务端无法校验，按 12.3 的"进程盐"处理即可。
* 返回值：`sub_38D3BC(env, buf)` → `NewStringUTF`，所以 Java 侧拿到的 `CS` 是**36 字符的十六进制字符串**（18 字节的 hex 表示），不是 18 字节原始二进制。这也是为什么日志里看到的 `cs` 全都是 `0-9a-f`。

### 12.4.3 真机 4 条样本的残差（已定界，未闭合）

用 10.4 抓到的完整请求头构造 `sb2` 复算样本 01（`at=1a2367c010e`）：`m1 = cb ae 91 97`、`p1 = fb fe f6 a0`、`[10..11] = 11 17`、`[16] = 0x11`、`[17] = 0x8c`，
与真机 `02afcbfbaefe91f697a011174593257b118c` 的 **前 12 字节与末 2 字节完全一致**，只剩 `[12..15] = 45 93 25 7b`。

对 `[12..15]` 做了四轮排除（脚本在 `D:\workspace\Soul\work\`，未入库）：

1. `sb3` 取抓到的 path `/api/v1/preAppUpgrade/bundlePatches` 及其 `…?`、`…/`、去掉前导 `/`、带 host 的写法 —— 全不匹配；
2. 从 jadx 源码抽 **2295 条** `/…` 路径字面量 × `{"", "?", "/"}` 后缀 —— 0 命中；
3. 把 `ts` 在 `at/1000` ± 20 s 内浮动（含把毫秒直接当 `ts`）—— 0 命中；
4. 样本 01 与 02（相隔 120 ms、同一次启动）用同一条 `sb3` 做联合约束（8 字节）—— 0 命中。

结论：这 4 条样本的 `sb3` 不是纯 path，必然带了抓包未记录的内容（最可能是运行期 query，如 `?bik=…&bi=…`），
或者样本里 `at` 与 `cs` 的配对来自不同请求。算法本身由 22/22 oracle（12.4）与 6.44.5 反编译（12.4.2）双重确认，
残差只剩"特定样本的入参不可得"。闭合方式：in-app hook `SoulPowerful.h` 的入参（受 cENV 反注入限制，见 11.9），
或补抓一条带完整 query 的请求行与同一条请求的 `cs`。

### 12.4.4 6.44.5 native 实测（harness 直接调用 `h`）

反编译只能证明"代码看起来是什么"，本节用真机上的原生 harness 直接执行 `h` 来证明"它实际算什么"。

方法（`tools/native_harness/`）：把解密镜像 mmap 回原基址 `0x7b5683c000`；把镜像里 339 个指向外部库的指针按 `imports.txt` 用 `dlsym` 重新解析；再构造假 `JNIEnv`，实现 `h` 实际用到的槽位——`FindClass`(0x30)、`GetStaticFieldID`(0x480)、`GetStaticByteField`(0x498)、`GetStaticMethodID`(0x388)、`CallStaticObjectMethodV`(0x398)、`NewStringUTF`(0x538)、`GetStringUTFChars`(0x548)、`DeleteLocalRef`(0xB8)、`ExceptionCheck`(0x720)、`ExceptionClear`(0x88)，最后按 6 参数调用 `h(env, NULL, ctx, ts, sb3, sb2)`。

三组实测（假 Context 非空、`aa` 固定 `0x11`、进程字节函数固定返回 `0x42`）：

| `ts` | `sb3` | `sb2` | `CS` |
|---|---|---|---|
| 1796210426 | `/p` | `abc` | `02afd1fbe9fefbf67aa0a6288e0d580a118c` |
| 1796210426 | `/p` | `abd` | `02afd2fbaafe8bf6fba03a688e0d580a118c` |
| 1796210427 | `/p` | `abc` | `02afd1fbe9fefbf67ab0877846566415118c` |

与 `tools/cs_spec.py` 的规范逐字节对比：

* `[2..9]` = `m1`（`md5(sb2 + "SoulPowerful")`）与 `p1`（`PERM1` 重排 + `bswap32`）交错 —— 一致（`d1 e9 fb 7a` / `fb fe f6 a0`）；
* `[12..15]` = `md5(sb3 + PERM2重排 + "kG@yGB9")` 前 4 字节 —— 一致（`8e 0d 58 0a`；`ts` 加 1 后变成 `46 56 64 15`）；
* `[16]` = `aa`（`0x11`）、`[17]` = `counter ^ 0x23`（`0xaf ^ 0x23 = 0x8c`）—— 一致；
* 只有 `[10..11]`（那 4 个 hex 字符的进程/栈标记）每次调用都不同，与 12.4.2 的"由进程函数字节 + 栈地址数字 + `sub_4DB5A0` 首字符"一致，服务端不可校验。

输入边界也验了：`ts = 0` 时 `h` 返回空串，与 12.4.2 的 `ctx == NULL || ts == 0 → NewStringUTF("")` 吻合。

**结论**：6.44.5 的 `h` 与 12.3/12.4 的 18 字节公式完全一致。因此 12.4.3 的 `[12..15]` 残差只能是 `sb3` 入参问题，与算法实现无关。

## 12.5 复现工具

`D:\workspace\Soul\tools\collect_crypto.py`（已实现并通过自检）：

* `sign <appid> <ms>` → 采集/指纹通道的 `sign` 头；
* `enc <json_file>` → 生成 `gzip(Base64(AES(json)))` 请求体；
* `dec <b64_file>` → 反向解出明文 JSON（用于以后抓到报文时验证）；
* `verify` → 用 12.2 的两组向量自检。

## 12.6 证据文件

| 文件 | 内容 |
|---|---|
| `evidence/keys-soulpower.txt` | AES key/iv、DES key 的取值与来源说明 |
| `evidence/cs-oracle.txt` | 本轮全部 oracle 输入/输出（22 组，原始文本） |
| `evidence/cs-oracle.json` | 由上一行解析出的 22 组 `[ts, sb3, sb2, cs]`，`tools/verify_cs_oracle.py` 直接读它复跑 22/22（`tools/cs_oracle_from_evidence.py` 可重新生成） |
| `evidence/collect-crypto-vectors.txt` | AES/DES 两组加解密向量 |
| `evidence/cs-formula.txt` | 22 组 oracle 与最终 18 字节公式（`tools/verify_cs_oracle.py` 可复跑） |
| `evidence/soulcrypt-h-vectors.txt` | 指纹体 `SoulCrypt.h` 的三条真机向量（13 章） |
| `evidence/cs-native-6445.txt` | 6.44.5 `sub_38515C` 反编译证据与 `jy/f`、`k` 的入参构造（12.4.1/12.4.2） |
