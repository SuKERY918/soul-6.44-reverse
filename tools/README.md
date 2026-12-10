# tools 目录说明

本目录是 `soul-6.44-reverse` 的分析工具链，全部脚本以 `Path(__file__).resolve().parents[1]` 为仓库根，
输入/输出路径可用 `--src/--out/--so/--dir` 覆盖，**默认命令在仓库根执行**。

## 分类与运行前置

| 类别 | 脚本 | 离线可跑 | 说明 |
|---|---|---|---|
| 自检/断言 | `run_selftests.py`、`cs_spec.py selftest`、`verify_cs_oracle.py`、`verify_cs_device.py --allow-known-residual`、`soulcrypt_fp.py selftest`、`collect_crypto.py verify`、`known_keys.py`、`gen_evidence_login.py --check`、`check_report.py`、`test_check_anchors.py`、`apk_manifest.py --selftest`、`check_anchors.py` | ✅ | 前 11 个只依赖入库的 `evidence/`、`docs/`、`README.md`、`tests/anchors/`、`samples/*.apk`；`check_anchors.py` 额外需要 `_work/jadx/sources`（缺则 `exit 2` 计 SKIP） |
| Manifest | `apk_manifest.py` | ✅ 需 `samples/Soul_6.44.5.apk` | 纯标准库解析 APK 内二进制 AXML：`--json` / `--markdown` 出表，`--selftest` 断言 docs/15 §15.3.3 的 11 条结论 |
| 反编译 | `jadx_build.py` | ⚠️ 需 `samples/Soul_6.44.5.apk` | 一键产出 `_work/jadx/sources` 与 `_work/jadx/build.json`（`--force` 重解析；`JADX_XMX` 调堆上限，默认 16g） |
| 离线提取 | `keys.py`、`extract_puts.py`、`gen_fields.py` | ⚠️ 需未入库 jadx 源 | 默认找 `jadx_src/sources`（6.44.0 记录口径）；6.44.5 的 jadx 树在 `_work/jadx/sources`，用 `--src` 指定 |
| 需未入库输入 | `verify_collect_body.py`（`--dir` 指 `dyn/` 抓包）、`relocs.py`（`--so` 指磁盘 `libsoulpower.so`）、`sym_at.py`、`entropy.py`、`arm64_xref.py`、`jni_scan.py`、`jnitab.py`、`jnitab2.py`、`mkelf_gen.py`、`dexstrings.py` | ⚠️ | 缺输入时打印明确错误并 `exit 2`，不静默空跑 |
| 需设备 | `mem_dump.py`（root 直读 `/proc/<pid>/mem`，adbd 可用 + `su`）、`fr_probe.py`（frida-server + 目标进程） | ❌ | 无设备时在自检里按 SKIP 计 |
| native harness | `native_harness/` | ⚠️ 需 6.44.5 进程 dump | 镜像拼装/ELF 重建/GOT 回填/设备内执行，见该目录 README；产物未入库，默认 SKIP |

## `_*.py`：42 个一次性分析脚本

`_bth_*`、`_btk_*`、`_dec_emu`、`_fmt2`、`_dbg`、`_fn*`、`_got*`、`_gt*`、`_hi_*`、`_inc_*`、`_jni*`、`_libc_fn`、
`_plt`、`_ptrscan*`、`_secs`、`_soul_*`、`_sp_reg`、`_str*`、`_t`、`_unpack`、`_xor*` 共 42 个文件，是一次性逆向分析片段
（反汇编取样、JNI 表探测、字符串/指针扫描、GOT 解析等），**不是稳定命令行工具**：

- 多数没有参数校验与自检，直接读 `_work/` 下的未入库 dump（`libsoulpower`/`libIncite`/`libGTNetwork` 解密镜像）
  或依赖真机/frida 环境，仓库内无法运行；
- 不纳入 `tools/run_selftests.py`，默认 SKIP；保留是为了让报告里的分析步骤可追溯；
- 需要复现时先按 `docs/05`/`docs/10`/`docs/16` 补齐镜像，再按脚本内的偏移/地址改路径运行。

## 自检入口

```bash
python tools/run_selftests.py          # 全量离线自检；有 FAIL 时非零退出
python tools/run_selftests.py --list   # 列出用例
```

状态口径：`PASS`=exit 0，`SKIP`=exit 2（缺未入库输入/设备），`FAIL`=其他非零退出。

## 文档锚点对账（`check_anchors.py`）

`docs/*.md` 里大量 `` `Cls.java:行号` `` 声明，换版本后容易整体失效。`check_anchors.py` 把每条锚点落到 jadx 树上逐行核对：

```bash
python tools/check_anchors.py                 # 全量；有异常 exit 1
python tools/check_anchors.py --only 04       # 只查 docs/04-*.md（前缀匹配）
python tools/check_anchors.py --dump 04       # 打印该篇每条锚点及对应源码行
python tools/check_anchors.py --json          # 机器可读：checks/problems/warnings
```

支持形式：`pkg/Cls.java:N`、`pkg/Cls.java:N-M`、`Cls.java:N`、`pkg/Cls:N`（无 `.java`）、
`` `路径:N` → `Cls.method(` `` 映射行（校验目标行确有该方法调用），以及紧跟在锚点后的简写 `` `:N` ``
（取同行/前文最近的类；若前面是「旧锚 →」则取旧锚的类）。

判定口径：区间端点必须存在且非空行；`原`/`基线为`/`旧文档`/`6.44.x`/`→`/`改为` 等标记后的旧值按历史值跳过；
全文首 6 行含 `check_anchors: skip` 的文档整篇跳过（用于锚点仍基于旧树的勘误记录）。
同名类多份时按「文档行是否写了全路径 → 行号是否落在文件内 → 上下文栈」排序，并列才报 ambiguous。
锚点后紧跟 `` `Cls.method(` `` 时还会核对目标行确有该调用（`PAIR` 告警，`--strict-pairs` 升级为失败）。
树旁存在 `build.json` 且其 `args` 缺 `--no-imports` 时，先告警「行号口径与 `docs/` 不一致」，
提示用 `tools/jadx_build.py` 重建，避免静默错位。

解析规则本身有夹具回归：`tests/anchors/` 是一棵假源码树 + 两组文档（合法锚点、越界/空行/同名类/行数声明/skip/PAIR 不符），
`python tools/test_check_anchors.py` 用 `--src tests/anchors/sources --docs-dir tests/anchors/good/docs` 断言 20 项，
不依赖 jadx 树与 APK；`--docs-dir` 就是为此加的（默认仍扫仓库根 README + `docs/` + `analysis/`）。
`.github/workflows/selftest.yml` 在 push/PR 上跑离线自检；手动触发时额外拉 LFS 样本、下载 jadx 1.5.6
反编译（按 LFS OID 缓存 `_work/jadx`）并跑全量锚点对账。

## APK Manifest 解析（`apk_manifest.py`）

`docs/15` §15.3.3 的 Manifest 结论原先靠 `aapt2 dump xmltree` 手工数。`apk_manifest.py` 用标准库
（`zipfile` + 手写 AXML 解析）直接从 `samples/Soul_6.44.5.apk` 读二进制 `AndroidManifest.xml`：

```bash
python tools/apk_manifest.py              # 摘要：包名/版本/sdk/权限数/queries/组件/导出数
python tools/apk_manifest.py --markdown   # 生成 docs/15 那张表
python tools/apk_manifest.py --json       # 全量：权限清单、meta-data、queries 包名等
python tools/apk_manifest.py --selftest   # 断言 docs/15 的 11 条结论（缺 APK 时 exit 2 → SKIP）
```

断言覆盖：包名、versionName、`<queries>` 542 包、显式导出 71 个、`usesCleartextTraffic`、
`extractNativeLibs`、`allowBackup`、`QUERY_ALL_PACKAGES`、九个高风险权限、三个设备 ID 服务、`CurrentEnvironment`。
