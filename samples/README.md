# 样本

本仓库分析所用的 Soul APK，由 Git LFS 存储。

| 项目 | 值 |
|---|---|
| 文件 | `Soul_6.44.5.apk` |
| 大小 | 166,753,320 字节 |
| SHA-256 | `13DE38D57446CAFEDCC2FE32B53F7CC62E5AAD540FAAA488863EEF8BD0BE1A62` |
| 包名 | `cn.soulapp.android` |
| versionName / versionCode | 6.44.5 / 26112404 |
| minSdk / targetSdk | 21 / 30 |
| ABI | arm64-v8a |
| 签名证书 | `CN=shijiu`，证书 SHA-256 `56223d3c4e068fd8ea7b50b9855d4a1891e106dd2f251178a32e6f52a6d18a85` |

## 获取与校验

```bash
git lfs install
git lfs pull
sha256sum Soul_6.44.5.apk
```

```powershell
git lfs pull
Get-FileHash -Algorithm SHA256 .\Soul_6.44.5.apk
```

仓库其余内容均针对 6.44.0 记录；6.44.0 → 6.44.5 的类名再锚定见 [14 章](../docs/14-6.44.5类映射与再锚定.md)。
