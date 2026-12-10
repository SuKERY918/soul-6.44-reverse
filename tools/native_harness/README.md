# native harness：在设备上直接跑 `libsoulpower` 的解密镜像

`libsoulpower.so` 被 Virbox 保护，磁盘上是密文，代码只有运行期才解密进匿名 BSS。注入会被 `cENV` 反杀（[05](../../docs/05-native分析.md)），所以取证走 root 直读 `/proc/<pid>/mem`，然后在**自己的进程里重建同一份镜像**直接调用目标函数——不解密算法，只复现执行环境。

本目录脚本与 dump 产物均未入库：除 `cs` 模式的 3 条基线向量已固化到 `evidence/cs-native-6445.txt` 外，其余步骤需要真机 6.44.5 进程 dump 才能重跑（离线默认 SKIP）。

```
/proc/<pid>/mem 分段 dump
        │  assemble_full.py
        ▼
soulpower_full.bin (0x52c000)  ──patch_bl_to_b.py──▶ _sp_fix.elf（IDA 用）
        │  mkelf.py
        ▼
_sp_raw.elf                    ── NDK clang ──▶ harness（设备上运行）
                                   ▲
                     got_table.h ───┘  GOT 回填表
```

## 步骤

1. 取分段（`skip` 是页号 = 绝对地址/4096，见 [13](../../docs/13-指纹体加密.md) §13.2）；
2. `python assemble_full.py --dumps dumps --so libsoulpower.so --out soulpower_full.bin`；
3. `python mkelf.py soulpower_full.bin _sp_raw.elf`，IDA 打开可直接反编译；若函数边界被 `bl <noreturn>` 污染，跑 `python patch_bl_to_b.py soulpower_full.bin _sp_raw.elf _sp_fix.elf`；
4. `python gen_got.py imports.txt got_table.h` 生成 GOT 回填表（imports.txt 来源见下）；
5. `python gen_rt.py imports.txt rt_table.h` 生成外部指针重解析表（`0x510000-0x515000` 段外的 vtable/typeinfo 等，见"关键约束"）；
6. 编译并推送：

```bash
aarch64-linux-android26-clang -O1 -fPIE -pie -o harness harness.c -ldl
adb push harness soulpower_full.bin /data/local/tmp/
adb shell chmod 755 /data/local/tmp/harness
```

编译依赖 C++ 运行时（`jstring -> std::string` 走 libc++）：设备上需同时推送 `libc++_shared.so`，或改用 `-static-libstdc++`/`-stdlib=libc++ -static` 链接；具体编译参数未复核（UNVERIFIED）。

## 运行

```bash
./harness hello aes     # 直接调 AES（0x3950f8），对拍 pycryptodome
./harness hello jstr    # jstring -> std::string（0x38d284）
./harness x boot        # boot_id（0x393c34）
./harness x smb         # MAC 派生值（0x3a1150）
./harness x smn         # socid/serial 派生值（0x3a8b7c）
./harness x b64         # Base64（0x396938）
./harness in.json gds   # g()，跳过 drmid + smb
./harness in.json gd    # g()，跳过 drmid
./harness in.json g3    # g()，把 in.json 跑一遍并把 drmid 缓存注入为设备真实值
./harness cs1.txt cs    # h()，ts/sb3/sb2 三行输入，输出 36 字符 hex 串
```

## 关键约束

- 镜像必须 `mmap` 到 dump 时的基址（默认 `0x7b5683c000`）；失败会整体重定位，但个别绝对地址（如 `0x51A528` 的缓存对象）会错位；换设备/重启后 dump 的基址会变，需同步修改 `harness.c` 顶部的基址宏与镜像路径宏（默认 `/data/local/tmp/soulpower_full.bin`、输入 `/data/local/tmp/in.json`）后重编；
- GOT 里 3 个 IFUNC 槽（`strlen/memcpy/memset`）必须手工按名字回填，否则会被解析成 `__libc_init+off` 而崩；
- `__sF`（`0x50f760`）也要回填，`sub_3A1FA8` 用 `__sF+0x130` 当 `stderr`；
- `g` 是 static native：`x0=env, x1=jclass, x2=jstring`；`sub_38D284`/`sub_393C34` 用 `x8` 传 sret，C 里要用内联汇编；
- 本机没有 `media.drm` 服务，`drmid` 用 cave 桩跳过（`0x395dd4` 的 `bl` 改成 `strb wzr,[x8]; b 0x395dd8`），或按 §13.4 从 app 内存里读真实缓存后注入（`g3`）。

## imports.txt

`imports.txt` 的生成方式：读 `maps.txt` 的模块区间 + 各 so 的 `.dynsym`，把镜像 RW 区（`0x510000-0x515000`）里的 qword 反查成 `lib!symbol+off`。这一步只依赖 dump，不需要注入。

生成脚本未入库：`imports.txt`、`maps.txt` 与各 so 均来自真机 dump（UNVERIFIED，无法离线复核）；当前 `_work/nh/imports.txt` 仅为本地分析产物，不入库。

## `cs` 模式：直接跑 `SoulPowerful.h`

最初用假 `JNIEnv` 调 `h` 会在第二次 `GetStringUTFChars` 崩（`s=0x8080808080808080`），根因是 **参数个数/顺序错了**：
`h` 的签名是 `(JNIEnv*, jclass, jobject ctx, jint ts, jstring sb3, jstring sb2)`，6 个寄存器参数；少传一个 `ctx` 会让 `sb3/sb2` 整体错位。

补齐后，`h` 还会调用这些 JNI 槽位，都必须实现：

| 槽位 | 函数 | 桩行为 |
|---|---|---|
| `0x030` | `FindClass` | 返回假 class |
| `0x388` | `GetStaticMethodID` | 返回假 methodID |
| `0x398` | `CallStaticObjectMethodV` | 返回 `"1"`（`SoulPowerful.getSoulPowerfulString()` 的值，只影响 `[10..11]` 标记） |
| `0x480` / `0x498` | `GetStaticFieldID` / `GetStaticByteField` | `InfoGather.aa` 固定 `0x11` |
| `0x548` / `0x538` / `0x0B8` | `GetStringUTFChars` / `NewStringUTF` / `DeleteLocalRef` | 直接返回/保存 C 串 |
| `0x720` / `0x088` | `ExceptionCheck` / `ExceptionClear` | 恒 0 / 空操作 |

另外 `0x51A418` 是"进程字节"函数指针（dump 下来是 app 里的地址），要改写成 cave 里的 `mov w0,#0x42; ret`。
镜像里还有 339 个指向外部库的指针不在 `0x510000` 段内（`libc++` 的 vtable/typeinfo 等），由 `gen_rt.py` 生成的 `rt_table.h` 统一重解析，否则会跳到 app 进程的地址。

运行：

```bash
# cs 输入文件三行：ts（十进制）、sb3、sb2
printf '1796210426\n/p\nabc\n' > cs1.txt
./harness cs1.txt cs
# -> 02afd1fbe9fefbf67aa0a6288e0d580a118c
```

`[10..11]`（4 个 hex 字符）与 `[1]` 的 counter 每次调用都可能不同，其余字节与 `tools/cs_spec.py` 完全一致；
`ts=0` 时返回空串。完整对比见 `docs/12-frida实证与cs结构.md` §12.4.4。

## 未跑通的入口

`SoulPowerful.k`（`0x383bcc`，`sthor` 签名器，1330 行）可以用同样方式调用：

```c
void *(*k_fn)(void **, void *, void *, int, const char *, const char *) = img + 0x383bcc;
k_fn(env, NULL, (void *)1, ts, sb3, sb2);
```

本机实测会崩在外部模块（`pc=0x799d2b13a0`，`lr` 仍在镜像内）：该函数除了取 `InfoGather`
字段，还会读 `ro.build.fingerprint`（`0x30bb16`）、拼 `thv3_` 前缀（`0x30a1c0`/`0x3079e5`）、
调 `sub_396938`(Base64) 与 `sub_391A64`/`sub_38306C`/`sub_383278` 等，需要比 `h` 更多的
Java 侧上下文；要跑通得继续补 JNI 槽位或补 `rt_table.h` 里未解析的指针。

