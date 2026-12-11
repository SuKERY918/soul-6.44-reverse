# native_scan：从运行中的 App 进程取签名输入

两个独立的小工具，都是 root 下直读 `/proc/<pid>/mem`，不注入、不 hook、不改 App 状态。

| 工具 | 用途 |
|---|---|
| `nativescan` | 全堆（可读映射）按十六进制 pattern 扫描，打印命中地址与上下文；支持多个 pattern、`--hits`、`--ctx`、`--utf16` |
| `memdump` | 从指定地址起 dump 一段内存，按可打印串打印，用于读命中区前后内容 |

## 构建

用 Android NDK 的 clang 静态链接（`aarch64-linux-android`，API ≥ 29）：

```text
$NDK/toolchains/llvm/prebuilt/<host>/bin/aarch64-linux-android29-clang -O2 -static -o nativescan nativescan.c
$NDK/toolchains/llvm/prebuilt/<host>/bin/aarch64-linux-android29-clang -O2 -static -o memdump  memdump.c
adb push nativescan memdump /data/local/tmp/
adb shell chmod 755 /data/local/tmp/nativescan /data/local/tmp/memdump
```

## 用法

```text
# 扫 App 里所有 「&bik=」 出现的位置
adb shell su -c "/data/local/tmp/nativescan <pid> 2662696b3d --hits=20 --ctx=200"

# 已知 Q 的路径前缀，直接定位签名输入
adb shell su -c "/data/local/tmp/nativescan <pid> 2f76372f6163636f756e742f6c6f67696e3f --hits=5 --ctx=400"

# 读命中地址前后 800 字节
adb shell su -c "/data/local/tmp/memdump <pid> 0x68ac800 800"
```

`<pid>` 用 `adb shell pidof cn.soulapp.android` 取。

## 典型流程（见 docs/23 §23.14）

1. 在 App 里触发一次业务请求（GET 或 POST 都可以；POST 的签名 Q 含 body 字段）。
2. 立即用 `nativescan` 扫 `path?` 前缀或 `&bik=`，命中 Q 与同一区域里的 `cs`。
3. 用 `memdump` 打印命中区，取 Q、请求体、`cs`。
4. 按 `tools/cs_spec.py` 复算并逐字节比对。

注意：地址只在当前进程生命周期内有效；App 重启后需重新扫描。请求对象在内存中保留时间有限，扫描要尽快。
