# native harness：在设备上直接跑 `libsoulpower` 的解密镜像

`libsoulpower.so` 被 Virbox 保护，磁盘上是密文，代码只有运行期才解密进匿名 BSS。注入会被 `cENV` 反杀（[05](../05-native分析.md)），所以取证走 root 直读 `/proc/<pid>/mem`，然后在**自己的进程里重建同一份镜像**直接调用目标函数——不解密算法，只复现执行环境。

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
4. `python gen_got.py imports.txt got_table.h` 生成回填表（imports.txt 来源见下）；
5. 编译并推送：

```bash
aarch64-linux-android26-clang -O1 -fPIE -pie -o harness harness.c -ldl
adb push harness soulpower_full.bin /data/local/tmp/
adb shell chmod 755 /data/local/tmp/harness
```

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
```

## 关键约束

- 镜像必须 `mmap` 到 dump 时的基址（默认 `0x7b5683c000`）；失败会整体重定位，但个别绝对地址（如 `0x51A528` 的缓存对象）会错位；
- GOT 里 3 个 IFUNC 槽（`strlen/memcpy/memset`）必须手工按名字回填，否则会被解析成 `__libc_init+off` 而崩；
- `__sF`（`0x50f760`）也要回填，`sub_3A1FA8` 用 `__sF+0x130` 当 `stderr`；
- `g` 是 static native：`x0=env, x1=jclass, x2=jstring`；`sub_38D284`/`sub_393C34` 用 `x8` 传 sret，C 里要用内联汇编；
- 本机没有 `media.drm` 服务，`drmid` 用 cave 桩跳过（`0x395dd4` 的 `bl` 改成 `strb wzr,[x8]; b 0x395dd8`），或按 §13.4 从 app 内存里读真实缓存后注入（`g3`）。

## imports.txt

`imports.txt` 的生成方式：读 `maps.txt` 的模块区间 + 各 so 的 `.dynsym`，把镜像 RW 区（`0x510000-0x515000`）里的 qword 反查成 `lib!symbol+off`。这一步只依赖 dump，不需要注入。

## 已知限制：`SoulPowerful.h` 不能在 harness 里跑

`h`（虚址 `0x38515c`）内部会 `FindClass("cn/soulapp/android/soulpower/InfoGather")`、`GetStaticFieldID`
读静态 byte 字段 `aa`，再 `NewStringUTF` 返回 36 字符 hex 串，必须有真实 JavaVM。用假 JNIEnv 调用会在
第二次 `GetStringUTFChars` 处崩溃（`GetStringUTFChars s=0x8080808080808080`）；本仓库因此不提供 `cs` 模式，
6.44.5 的 cs 复核改为静态反编译，证据见 `evidence/cs-native-6445.txt`。
