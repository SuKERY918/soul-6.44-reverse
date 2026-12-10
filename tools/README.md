# tools 目录说明

本目录是 `soul-6.44-reverse` 的分析工具链，全部脚本以 `Path(__file__).resolve().parents[1]` 为仓库根，
输入/输出路径可用 `--src/--out/--so/--dir` 覆盖，**默认命令在仓库根执行**。

## 分类与运行前置

| 类别 | 脚本 | 离线可跑 | 说明 |
|---|---|---|---|
| 自检/断言 | `run_selftests.py`、`cs_spec.py selftest`、`verify_cs_oracle.py`、`verify_cs_device.py --allow-known-residual`、`soulcrypt_fp.py selftest`、`collect_crypto.py verify`、`known_keys.py`、`gen_evidence_login.py --check`、`check_report.py` | ✅ | 只依赖入库的 `evidence/`、`docs/`、`README.md` |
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
