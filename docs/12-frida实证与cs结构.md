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

**进程盐（重要更正）**：早前把下标 10–11 当成 `f(aa)` 是错的。同一 aa 值在不同进程里得到不同值（本机三轮分别观测到 `00 20`、`33 80`、`33 10`），而同一进程内换任何 aa 都恒定 —— 这与参考项目 6.37 文档里"b10–11 是进程盐、高 nibble 随机、跨进程变化、服务端不可能校验"的结论完全一致，6.44 保留了这个字段。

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

与 6.37 相比：PERM1、`SEC_A="SoulPowerful"`、`SEC_B="kG@yGB9"`、0x02 魔数、counter 机制、10–11 进程盐全部保留；把 `0x133-counter` 换成了 `counter ^ 0x23`，并且时间从"4 字节数值"变成"8 位 hex 串按 PERM1 重排后两字符一字节"。6.37 文档 `参考项目 docs/06 章` 对 10–11 的定性（进程盐、服务端无法校验）在 6.44 依然成立，本轮一度把它误判成 aa 派生，是靠"同 aa 跨进程取值不同"这一组对照才纠正的。

## 12.4 4 字节段的最终解

把 PERM2 从参考项目的 `[1,4,7,6,2,5,3,0]` 改成**由常量表 `25387164` 逐字符减 0x31** 得到的 `[1,4,2,7,6,0,5,3]` 后，

```
md5( sb3 + perm2(hex8(ts)) + "kG@yGB9" )[:4] == cs[12..15]
```

22/22 组 oracle 样本全部命中（`dyn/verify_cs_full.py`），cs 至此 **18/18 字节完全复现**，`tools/cs_spec.py` 已同步为 6.44 算法并通过同一批样本校验。

参考项目文档里 PERM2 的取值是把 `25387164` 当"索引串"的方式算错的（`[1,4,7,6,2,5,3,0]`），6.37 时代它能拼出前 10 字节、所以一直被当成对的；6.44 用它算 m2 段必然对不上，这也是我前几轮卡在"剩 4 字节"的根因。

**真机样本的残差**：用同一算法回算真机 `at=1a2367c010e` 那条，前 11 字节完全一致（含进程盐 `11 17`），仅 12–15 不符 —— 说明 `uy/f` 传给 native 的 `sb3` 并不是最终 URL 的 path（拦截器在同一步注入了 `bi`/`bik` 等 query，或 sb3 带 `?` 与排序后的空串）。算法本身已闭合，残差只在"入参 sb3 的构造时机"，需 hook `SoulPowerful.l/h` 的入参才能逐字节对齐。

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
| `evidence/cs-oracle.txt` | 本轮全部 oracle 输入/输出（22 组） |
| `evidence/collect-crypto-vectors.txt` | AES/DES 两组加解密向量 |
| `evidence/cs-formula.txt` | 22 组 oracle 与最终 18 字节公式（`tools/verify_cs_oracle.py` 可复跑） |
| `evidence/soulcrypt-h-vectors.txt` | 指纹体 `SoulCrypt.h` 的三条真机向量（13 章） |
