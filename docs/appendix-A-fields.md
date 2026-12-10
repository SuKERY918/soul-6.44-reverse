# 附录 A：字段 put 全量机器提取

由 `tools/gen_fields.py` 解析 jadx 源码生成并解析同名类中的 `static final String` 常量；`file:line` 为反编译行号，key 仍为 `Class.field` 形式时表示该常量未能在源码中定位（多在未反编译成功的类里）。

> **版本与效力声明（2026-12-10 补）**：本附录是 **6.44.0 基线历史产物，不是 6.44.5 的证据**。下表类名/行号/条数均出自 6.44.0 反编译树；6.44.5 已重命名或改行（如 `a.java`→`soulpower/c.java`、`xz/b.java`→`soulpower/b.java`、`uy/f`→`jy/f`、`FingerService.f134597a`→`f134236a`），核对请以 docs/01、docs/02、docs/10 的 6.44.5 锚点为准。
>
> **生成链状态（2026-12-10 复核）**：`tools/gen_fields.py` 已参数化为 `--src/--out`（`--src` 默认依次探测 `jadx_src/sources`、`../jadx_src/sources`；`--out` 默认 stdout，不覆盖本文）。仓库内未归档 6.44.0 反编译树，故本附录**当前不能在仓库内重生成**，仅作历史对照；6.44.5 字段以 docs/02 与正文证据为准。

## a.java（6.44.0）— GLOBLE_BASE extra_data（132 条）

> 本节 `a.java` 是 6.44.0 的 GLOBLE_BASE 组装类；6.44.5 对应 soulpower/c.java（344 行，c() 直接 put 与 `b.java` 信封字段分布已变，见 docs/01 §1.4），而 6.44.5 的 soulpower/a.java 是 AppListCollector（268 行、0 个 put）。下文行号/条数仅对 6.44.0 有效。

| # | 行 | key | 取值表达式 |
|---|---|---|---|
| 1 | 124 | `extra_data` | `jSONObject` |
| 2 | 128 | `fp` | `strR` |
| 3 | 136 | `is_have_hm` | `cn.soulapp.android.Incite.EnvDetection.j()` |
| 4 | 137 | `find_hook_app` | `f.b(GatherSession.f120790b)` |
| 5 | 139 | `device_info` | `yz.a.b(GatherSession.f120790b)` |
| 6 | 140 | `smid` | `Utility.v().D()` |
| 7 | 141 | `git_hash` | `"e8487d4"` |
| 8 | 142 | `version_code` | `yz.l.o(GatherSession.f120790b)` |
| 9 | 144 | `data_dir` | `GatherSession.f120790b.getApplicationInfo().dataDir` |
| 10 | 145 | `battery_status` | `yz.l.c(GatherSession.f120790b)` |
| 11 | 146 | `verTrack` | `new m(GatherSession.f120790b).g()` |
| 12 | 148 | `statfsid` | `e.a()` |
| 13 | 149 | `soloader` | `"false"` |
| 14 | 150 | `channel` | `Utility.v().s()` |
| 15 | 162 | `device_change` | `0` |
| 16 | 164 | `device_change` | `4` |
| 17 | 166 | `device_change` | `3` |
| 18 | 172 | `wua` | `string5` |
| 19 | 173 | `now_wua` | `WebSettings.getDefaultUserAgent(GatherSession.f120790b)` |
| 20 | 174 | `launch_count` | `GatherSession.b().getInt(str3, 0)` |
| 21 | 175 | `google_play` | `GatherSession.f120791c` |
| 22 | 176 | `power_sdkv` | `"2.0.26.81.16"` |
| 23 | 177 | `test_env` | `i11` |
| 24 | 178 | `ghost_sdkv` | `"1.0.0.19"` |
| 25 | 180 | `loc` | `a00.a.a(GatherSession.f120790b)` |
| 26 | 181 | `slk` | `s.e(GatherSession.f120790b)` |
| 27 | 182 | `gms` | `g.a(GatherSession.f120790b)` |
| 28 | 183 | `adb_enabled` | `yz.l.b(GatherSession.f120790b.getContentResolver())` |
| 29 | 184 | `mock_location` | `yz.l.v(GatherSession.f120790b.getContentResolver())` |
| 30 | 185 | `dev_option` | `yz.l.u(GatherSession.f120790b.getContentResolver())` |
| 31 | 187 | `cmcnt` | `jSONObjectA.getInt("camera_count")` |
| 32 | 188 | `hasFlash` | `jSONObjectA.getBoolean("has_flash")` |
| 33 | 189 | `openGps` | `s.d(GatherSession.f120790b)` |
| 34 | 190 | `memory` | `s.b(GatherSession.f120790b)` |
| 35 | 197 | `veritySo` | `n.c()` |
| 36 | 198 | `binh` | `n.a()` |
| 37 | 199 | `locale` | `Locale.getDefault().getLanguage()` |
| 38 | 200 | `locale_region` | `Locale.getDefault().getCountry()` |
| 39 | 204 | `appsdk` | `GatherSession.f120790b.getApplicationInfo().minSdkVersion + "#" + GatherSession.f120790b.getApplicationInfo().targetSdkVersion` |
| 40 | 206 | `pkgResPath` | `GatherSession.f120790b.getApplicationContext().getPackageResourcePath().toString()` |
| 41 | 211 | `com.alipay.sdk.m.m.b.f185442k` | `Integer.toHexString(iB)` |
| 42 | 212 | `imtp` | `yz.l.f(GatherSession.f120790b)` |
| 43 | 213 | `cimt` | `yz.l.d(GatherSession.f120790b)` |
| 44 | 214 | `clipText` | `""` |
| 45 | 215 | `autotime` | `yz.l.t(GatherSession.f120790b)` |
| 46 | 216 | `timezone` | `TimeZone.getDefault().getDisplayName()` |
| 47 | 217 | `airplane` | `yz.l.r(GatherSession.f120790b)` |
| 48 | 218 | `devname` | `yz.l.e(GatherSession.f120790b)` |
| 49 | 219 | `nfc` | `yz.l.q(GatherSession.f120790b)` |
| 50 | 220 | `nib` | `Integer.toHexString(cn.soulapp.android.Incite.EnvDetection.f())` |
| 51 | 222 | `shcset` | `(String) yz.l.l().stream().collect(Collectors.joining(","))` |
| 52 | 223 | `ipneighbors` | `(String) yz.l.g().stream().collect(Collectors.joining(","))` |
| 53 | 226 | `wired` | `d(GatherSession.f120790b)` |
| 54 | 227 | `widevine` | `yz.l.h()` |
| 55 | 228 | `keychain` | `yz.l.w(GatherSession.f120790b)` |
| 56 | 229 | `yybr` | `t.b()` |
| 57 | 230 | `pms` | `a(GatherSession.f120790b)` |
| 58 | 231 | `sdkbvi` | `"20260924"` |
| 59 | 232 | `tpmt` | `a00.e.a("/data/local/tmp")` |
| 60 | 234 | `dapp` | `n.b(GatherSession.f120790b)` |
| 61 | 236 | `dapp` | `""` |
| 62 | 239 | `tee_data` | `xz.s.a(GatherSession.a())` |
| 63 | 242 | `rootOfTrust_error` | `""` |
| 64 | 243 | `strongbox` | `false` |
| 65 | 244 | `keyDescriptionSize` | `""` |
| 66 | 245 | `deviceLocked` | `""` |
| 67 | 246 | `tee_data` | `jSONObject2` |
| 68 | 251 | `nu` | `z11` |
| 69 | 252 | `vf` | `FingerService.f134597a` |
| 70 | 253 | `token` | `str` |
| 71 | 254 | `spend` | `jCurrentTimeMillis2 - jCurrentTimeMillis` |
| 72 | 305 | `device_change` | `3` |
| 73 | 307 | `device_change` | `3` |
| 74 | 310 | `device_change` | `3` |
| 75 | 312 | `device_change` | `3` |
| 76 | 318 | `wua` | `string6` |
| 77 | 319 | `now_wua` | `WebSettings.getDefaultUserAgent(GatherSession.f120790b)` |
| 78 | 320 | `launch_count` | `GatherSession.b().getInt(str3, 0)` |
| 79 | 321 | `google_play` | `GatherSession.f120791c` |
| 80 | 322 | `power_sdkv` | `"2.0.26.81.16"` |
| 81 | 323 | `test_env` | `i11` |
| 82 | 324 | `ghost_sdkv` | `"1.0.0.19"` |
| 83 | 326 | `loc` | `a00.a.a(GatherSession.f120790b)` |
| 84 | 327 | `slk` | `s.e(GatherSession.f120790b)` |
| 85 | 328 | `gms` | `g.a(GatherSession.f120790b)` |
| 86 | 329 | `adb_enabled` | `yz.l.b(GatherSession.f120790b.getContentResolver())` |
| 87 | 330 | `mock_location` | `yz.l.v(GatherSession.f120790b.getContentResolver())` |
| 88 | 331 | `dev_option` | `yz.l.u(GatherSession.f120790b.getContentResolver())` |
| 89 | 333 | `cmcnt` | `jSONObjectA2.getInt("camera_count")` |
| 90 | 334 | `hasFlash` | `jSONObjectA2.getBoolean("has_flash")` |
| 91 | 335 | `openGps` | `s.d(GatherSession.f120790b)` |
| 92 | 336 | `memory` | `s.b(GatherSession.f120790b)` |
| 93 | 343 | `veritySo` | `n.c()` |
| 94 | 344 | `binh` | `n.a()` |
| 95 | 345 | `locale` | `Locale.getDefault().getLanguage()` |
| 96 | 346 | `locale_region` | `Locale.getDefault().getCountry()` |
| 97 | 350 | `appsdk` | `GatherSession.f120790b.getApplicationInfo().minSdkVersion + "#" + GatherSession.f120790b.getApplicationInfo().targetSdkVersion` |
| 98 | 352 | `pkgResPath` | `GatherSession.f120790b.getApplicationContext().getPackageResourcePath().toString()` |
| 99 | 357 | `com.alipay.sdk.m.m.b.f185442k` | `Integer.toHexString(iB2)` |
| 100 | 358 | `imtp` | `yz.l.f(GatherSession.f120790b)` |
| 101 | 359 | `cimt` | `yz.l.d(GatherSession.f120790b)` |
| 102 | 360 | `clipText` | `""` |
| 103 | 361 | `autotime` | `yz.l.t(GatherSession.f120790b)` |
| 104 | 362 | `timezone` | `TimeZone.getDefault().getDisplayName()` |
| 105 | 363 | `airplane` | `yz.l.r(GatherSession.f120790b)` |
| 106 | 364 | `devname` | `yz.l.e(GatherSession.f120790b)` |
| 107 | 365 | `nfc` | `yz.l.q(GatherSession.f120790b)` |
| 108 | 366 | `nib` | `Integer.toHexString(cn.soulapp.android.Incite.EnvDetection.f())` |
| 109 | 368 | `shcset` | `(String) yz.l.l().stream().collect(Collectors.joining(","))` |
| 110 | 369 | `ipneighbors` | `(String) yz.l.g().stream().collect(Collectors.joining(","))` |
| 111 | 372 | `wired` | `d(GatherSession.f120790b)` |
| 112 | 373 | `widevine` | `yz.l.h()` |
| 113 | 374 | `keychain` | `yz.l.w(GatherSession.f120790b)` |
| 114 | 375 | `yybr` | `t.b()` |
| 115 | 376 | `pms` | `a(GatherSession.f120790b)` |
| 116 | 377 | `sdkbvi` | `"20260924"` |
| 117 | 378 | `tpmt` | `a00.e.a("/data/local/tmp")` |
| 118 | 380 | `dapp` | `n.b(GatherSession.f120790b)` |
| 119 | 382 | `dapp` | `""` |
| 120 | 385 | `tee_data` | `xz.s.a(GatherSession.a())` |
| 121 | 388 | `rootOfTrust_error` | `""` |
| 122 | 389 | `strongbox` | `false` |
| 123 | 390 | `keyDescriptionSize` | `""` |
| 124 | 391 | `deviceLocked` | `""` |
| 125 | 392 | `tee_data` | `jSONObject3` |
| 126 | 397 | `nu` | `z11` |
| 127 | 398 | `vf` | `FingerService.f134597a` |
| 128 | 399 | `token` | `str` |
| 129 | 400 | `spend` | `jCurrentTimeMillis3 - jCurrentTimeMillis` |
| 130 | 535 | `extra_data` | `jSONObject` |
| 131 | 536 | `errType` | `str` |
| 132 | 537 | `errContent` | `str2` |

## yz/a.java（6.44.0）— device_info（88 条）

> yz/a.java 在 6.44.5 反编译树中反编译失败，无法逐行对照；6.44.5 的 device_info 组装见 docs/02 §2.3（
z/a.java）。下表不构成 6.44.5 证据。

| # | 行 | key | 取值表达式 |
|---|---|---|---|
| 1 | 33 | `ur` | `strArrD[0]` |
| 2 | 34 | `uv` | `strArrD[1]` |
| 3 | 36 | `ur` | `""` |
| 4 | 37 | `uv` | `""` |
| 5 | 39 | `bc` | `a00.k.b(context)` |
| 6 | 40 | `bi` | `Build.ID` |
| 7 | 41 | `bdi` | `kVar.a("ro.build.display.id")` |
| 8 | 42 | `bdp` | `kVar.a("ro.build.description")` |
| 9 | 43 | `bibfp` | `kVar.a("ro.bootimage.build.fingerprint")` |
| 10 | 44 | `bfp` | `Utility.w(context).r()` |
| 11 | 45 | `bvi` | `kVar.a("ro.build.version.incremental")` |
| 12 | 46 | `pb` | `Build.BRAND` |
| 13 | 47 | `pd` | `Build.DEVICE` |
| 14 | 48 | `pmf` | `kVar.a("ro.product.manufacturer")` |
| 15 | 49 | `bh` | `kVar.a("ro.build.host")` |
| 16 | 50 | `bp` | `kVar.a("ro.build.product")` |
| 17 | 51 | `pm` | `kVar.a("ro.product.model")` |
| 18 | 52 | `pn` | `kVar.a("ro.product.name")` |
| 19 | 53 | `bvr` | `kVar.a("ro.build.version.release")` |
| 20 | 54 | `bvs` | `kVar.a("ro.build.version.sdk")` |
| 21 | 55 | `btgs` | `kVar.a("ro.build.tags")` |
| 22 | 56 | `nhn` | `kVar.a("net.hostname")` |
| 23 | 57 | `bt` | `kVar.a("ro.build.type")` |
| 24 | 58 | `ud` | `String.valueOf(System.currentTimeMillis())` |
| 25 | 59 | `bbdu` | `kVar.a("ro.bootimage.build.date.utc")` |
| 26 | 60 | `bbd` | `kVar.a("ro.bootimage.build.date")` |
| 27 | 61 | `bdu` | `kVar.a("ro.build.date.utc")` |
| 28 | 62 | `bd` | `kVar.a("ro.build.date")` |
| 29 | 63 | `bu` | `kVar.a("ro.build.user")` |
| 30 | 64 | `bf` | `kVar.a("ro.build.flavor")` |
| 31 | 65 | `ccs` | `Runtime.getRuntime().availableProcessors()` |
| 32 | 66 | `pbd` | `Build.BOARD` |
| 33 | 67 | `bpf` | `kVar.a("ro.board.platform")` |
| 34 | 68 | `hw` | `Build.HARDWARE` |
| 35 | 69 | `radioVersion` | `Build.getRadioVersion()` |
| 36 | 70 | `buildDisplay` | `Build.DISPLAY` |
| 37 | 71 | `ApiConstants.DomainKey.FINGERPRINT` | `Build.FINGERPRINT` |
| 38 | 72 | `incremental` | `Build.VERSION.INCREMENTAL` |
| 39 | 73 | `codename` | `Build.VERSION.CODENAME` |
| 40 | 75 | `sku` | `Build.SKU` |
| 41 | 76 | `odmsku` | `Build.ODM_SKU` |
| 42 | 77 | `soc_model` | `Build.SOC_MODEL` |
| 43 | 78 | `soc_mf` | `Build.SOC_MANUFACTURER` |
| 44 | 80 | `oplv` | `kVar.a("ro.opengles.version")` |
| 45 | 81 | `qemu` | `kVar.a("ro.boot.qemu")` |
| 46 | 82 | `rpca` | `kVar.a("ro.product.cpu.abi")` |
| 47 | 83 | `rvpb` | `kVar.a("ro.vendor.product.brand")` |
| 48 | 84 | `rvpm` | `kVar.a("ro.vendor.product.model")` |
| 49 | 85 | `rvpma` | `kVar.a("ro.vendor.product.manufacturer")` |
| 50 | 86 | `pvpd` | `kVar.a("ro.vendor.product.device")` |
| 51 | 87 | `rdpn` | `kVar.a("ro.device.product_name")` |
| 52 | 88 | `rvpn` | `kVar.a("ro.vendor.product.name")` |
| 53 | 89 | `lineageos` | `kVar.a("ro.lineage.build.version")` |
| 54 | 90 | `treble` | `kVar.a("ro.treble.enabled")` |
| 55 | 91 | `rbh` | `kVar.a("ro.boot.hardware")` |
| 56 | 92 | `rb` | `Build.BOOTLOADER` |
| 57 | 93 | `gvb` | `kVar.a("gsm.version.baseband")` |
| 58 | 94 | `gvbd` | `kVar.a("gsm.version.baseband1")` |
| 59 | 95 | `gvri` | `kVar.a("gsm.version.ril-impl")` |
| 60 | 96 | `gss` | `kVar.a("gsm.sim.state")` |
| 61 | 97 | `gsse` | `kVar.a("gsm.sim.state.2")` |
| 62 | 98 | `gsou` | `kVar.a("gsm.sim.operator.numeric")` |
| 63 | 99 | `gon` | `kVar.a("gsm.operator.numeric")` |
| 64 | 100 | `goa` | `kVar.a("gsm.operator.alpha")` |
| 65 | 101 | `psuc` | `kVar.a("persist.sys.usb.config")` |
| 66 | 102 | `suc` | `kVar.a("sys.usb.config")` |
| 67 | 103 | `sus` | `kVar.a("sys.usb.state")` |
| 68 | 104 | `rbvd` | `kVar.a("ro.boot.vbmeta.digest")` |
| 69 | 105 | `rs` | `kVar.a("ro.secure")` |
| 70 | 106 | `wi` | `kVar.a("wifi.interface")` |
| 71 | 107 | `systspro` | `kVar.a("ro.runtime.firstboot")` |
| 72 | 117 | `dev` | `a(context)` |
| 73 | 118 | `msa` | `c(context)` |
| 74 | 119 | `dffs` | `j.d(context)` |
| 75 | 122 | `sensor` | `""` |
| 76 | 123 | `sensorSize` | `"0"` |
| 77 | 125 | `sensor` | `mapA.get("sensorstrMd5")` |
| 78 | 126 | `sensorSize` | `mapA.get("sensorSize")` |
| 79 | 129 | `aospSensorInt` | `str != null ? str : "0"` |
| 80 | 130 | `sensorCapability` | `new d(context).b()` |
| 81 | 131 | `ams` | `ca.b.a(context)` |
| 82 | 132 | `frigerprint` | `c.g(context)` |
| 83 | 143 | `oaid` | `Utility.w(context).z()` |
| 84 | 146 | `oaidStatus` | `mVarA.a()` |
| 85 | 147 | `source` | `mVarA.b()` |
| 86 | 148 | `support` | `mVarA.e()` |
| 87 | 149 | `limit` | `mVarA.c()` |
| 88 | 150 | `isSupportRequestOAIDPermission` | `mVarA.d()` |

## yz/c.java（6.44.0）— frigerprint（91 条）

> 6.44.5 无 yz/c.java；frigerprint 现由 
z/c.java 生成，共 **43** 键（旧口径 91 条为 6.44.0 计数），见 docs/02 §2.3。

| # | 行 | key | 取值表达式 |
|---|---|---|---|
| 1 | 91 | `acen` | `Settings.Secure.getInt(context.getContentResolver(), "accessibility_enabled", 0)` |
| 2 | 92 | `setv` | `Settings.Secure.getString(context.getContentResolver(), "enabled_accessibility_services")` |
| 3 | 99 | `accList` | `arrayList` |
| 4 | 100 | `accinsList` | `accessibilityManager.getInstalledAccessibilityServiceList().size()` |
| 5 | 106 | `accInfo` | `jSONObject2` |
| 6 | 132 | `ipaddr` | `arrayList` |
| 7 | 153 | `sign` | `a00.m.a(encoded)` |
| 8 | 159 | `subject` | `subjectDN.getName()` |
| 9 | 183 | `appcnt` | `size` |
| 10 | 184 | `applist` | `setE` |
| 11 | 185 | `xpfound` | `resultB.getStatus()` |
| 12 | 186 | `xpmodules` | `hashSet` |
| 13 | 187 | `appmd5` | `a00.m.b(Build.VERSION.SDK_INT >= 24 ? (String) setE.stream().collect(Collectors.joining(",")) : "")` |
| 14 | 244 | `bluetoothmac` | `address` |
| 15 | 245 | `bluetoothname` | `name` |
| 16 | 246 | `bondedDevicesSize` | `size` |
| 17 | 261 | `version` | `a00.e.b("/proc/version")` |
| 18 | 262 | `cpuinfo_max_freq` | `a00.e.b("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq")` |
| 19 | 263 | `misc` | `a00.e.b("/proc/misc")` |
| 20 | 264 | `uevent` | `a00.e.b("/sys/devices/virtual/misc/cpu_dma_latency/uevent")` |
| 21 | 266 | `wlanmac` | `""` |
| 22 | 268 | `wlanmac` | `a00.e.b("/sys/class/net/wlan0/address")` |
| 23 | 270 | `boid` | `a00.e.b("/proc/sys/kernel/random/boot_id")` |
| 24 | 271 | `hastemp` | `new File("/sys/class/power_supply/battery/temp").exists()` |
| 25 | 272 | `hasThermelTemp` | `new File("/sys/class/thermal/thermal_zone0/temp").exists()` |
| 26 | 273 | `hasvol` | `new File("/sys/class/power_supply/battery/voltage_now").exists()` |
| 27 | 274 | `hassu` | `new File("/sbin/su").exists()` |
| 28 | 276 | `alica` | `p.b(context.getApplicationContext().getClass())` |
| 29 | 278 | `display` | `m(context)` |
| 30 | 279 | `systs` | `System.currentTimeMillis() - SystemClock.elapsedRealtime()` |
| 31 | 285 | `android_id` | `a00.k.a(context)` |
| 32 | 286 | `volume` | `l.i(context)` |
| 33 | 324 | `insts` | `packageManager.getPackageInfo(context.getPackageName(), 0).firstInstallTime` |
| 34 | 326 | `insts_filetime` | `Files.readAttributes(databasePath.toPath(), BasicFileAttributes.class, new LinkOption[0]).creationTime().toMillis()` |
| 35 | 330 | `insts_lastm` | `file.lastModified()` |
| 36 | 331 | `inspath` | `applicationInfo.sourceDir` |
| 37 | 333 | `inssign` | `mapC.get("sign")` |
| 38 | 334 | `signsubj` | `mapC.get("subject")` |
| 39 | 335 | `signlen` | `l.m(context)` |
| 40 | 337 | `insts` | `""` |
| 41 | 340 | `insts` | `""` |
| 42 | 343 | `insts` | `""` |
| 43 | 346 | `insts` | `""` |
| 44 | 352 | `insts` | `""` |
| 45 | 355 | `insts` | `""` |
| 46 | 358 | `insts` | `""` |
| 47 | 361 | `insts` | `""` |
| 48 | 367 | `insts` | `""` |
| 49 | 370 | `insts` | `""` |
| 50 | 373 | `insts` | `""` |
| 51 | 376 | `insts` | `""` |
| 52 | 395 | `type` | `activeNetworkInfo.getType()` |
| 53 | 396 | `typeName` | `activeNetworkInfo.getTypeName()` |
| 54 | 397 | `subType` | `activeNetworkInfo.getSubtype()` |
| 55 | 398 | `subTypeName` | `activeNetworkInfo.getSubtypeName()` |
| 56 | 399 | `reason` | `activeNetworkInfo.getReason()` |
| 57 | 400 | `extraInfo` | `activeNetworkInfo.getExtraInfo()` |
| 58 | 406 | `networkInfo` | `jSONObject2` |
| 59 | 448 | `btn` | `i11` |
| 60 | 449 | `btnm` | `i12` |
| 61 | 467 | `heightPixels` | `displayMetrics.heightPixels` |
| 62 | 468 | `widthPixels` | `displayMetrics.widthPixels` |
| 63 | 469 | `densityDpi` | `displayMetrics.densityDpi` |
| 64 | 470 | `density` | `displayMetrics.density` |
| 65 | 471 | `orientation` | `l.j(context)` |
| 66 | 472 | `fold` | `f.a(context)` |
| 67 | 473 | `refreshRate` | `i.b(context)` |
| 68 | 474 | `scaledDensity` | `displayMetrics.scaledDensity` |
| 69 | 475 | `xdpi` | `displayMetrics.xdpi` |
| 70 | 476 | `ydpi` | `displayMetrics.ydpi` |
| 71 | 477 | `brightness` | `l(context)` |
| 72 | 494 | `btime` | `""` |
| 73 | 523 | `btime` | `str` |
| 74 | 542 | `netype` | `h.a(context)` |
| 75 | 543 | `simstate` | `telephonyManager.getSimState()` |
| 76 | 544 | `phonetype` | `telephonyManager.getPhoneType()` |
| 77 | 545 | `simopertor` | `telephonyManager.getSimOperator()` |
| 78 | 546 | `simname` | `telephonyManager.getSimOperatorName()` |
| 79 | 547 | `netoperator` | `telephonyManager.getNetworkOperator()` |
| 80 | 548 | `netname` | `telephonyManager.getNetworkOperatorName()` |
| 81 | 568 | `uptime` | `str2` |
| 82 | 590 | `ssid` | `""` |
| 83 | 591 | `bssid` | `""` |
| 84 | 592 | `mac_address` | `Identify.a(context).b()` |
| 85 | 593 | `ip_address` | `""` |
| 86 | 594 | `is_wifi_enable` | `wifiState == 3` |
| 87 | 595 | `wifi_state` | `wifiState` |
| 88 | 596 | `configuredNetworks` | `new JSONArray()` |
| 89 | 597 | `configuredNetworkSize` | `-1` |
| 90 | 603 | `wifiInfo` | `jSONObject2` |
| 91 | 615 | `str` | `exc.getMessage()` |

## a00/k.java（6.44.0）— 标识（13 条）

> 6.44.5 无 a00/k.java；同一份 13 键标识现位于 pz/k.java:151-163（i() 内），键名 e1/e2/m1/m2/d1/d2/c1/o1/s1/s2/a1/a2/bc 与顺序一致，见 docs/02 §2.3。

| # | 行 | key | 取值表达式 |
|---|---|---|---|
| 1 | 151 | `e1` | `g(context)` |
| 2 | 152 | `e2` | `h(context)` |
| 3 | 153 | `m1` | `k(context, 0)` |
| 4 | 154 | `m2` | `k(context, 1)` |
| 5 | 155 | `d1` | `c(context, 0)` |
| 6 | 156 | `d2` | `c(context, 1)` |
| 7 | 157 | `c1` | `f(context)` |
| 8 | 158 | `o1` | `Utility.w(context).z()` |
| 9 | 159 | `s1` | `l(context, 0)` |
| 10 | 160 | `s2` | `l(context, 1)` |
| 11 | 161 | `a1` | `a(context)` |
| 12 | 162 | `a2` | `Utility.v().p()` |
| 13 | 163 | `bc` | `b(context)` |

## a00/s.java（6.44.0）— 硬件（6 条）

> 6.44.5 无 a00/s.java；硬件相关字段并入 
z/c.java 的 frigerprint（has_camera/camera_count/has_flash 等），见 docs/02 §2.3。

| # | 行 | key | 取值表达式 |
|---|---|---|---|
| 1 | 29 | `has_camera` | `zHasSystemFeature` |
| 2 | 30 | `camera_count` | `0` |
| 3 | 31 | `has_flash` | `zHasSystemFeature2` |
| 4 | 48 | `totalMem` | `memoryInfo.totalMem` |
| 5 | 49 | `availMem` | `memoryInfo.availMem` |
| 6 | 50 | `usedMem` | `memoryInfo.totalMem - memoryInfo.availMem` |

## FingerService.java — 指纹体（15 条）

> 下表行号 320–360 为 6.44.0 位置；6.44.5 同一 15 个字段位于 FingerService.java:241/244/247/250/252/255/258/261/264/267/271/272/276/280/281（g() 内，总计 296 行），对照见 docs/02 §2.6。

| # | 行 | key | 取值表达式 |
|---|---|---|---|
| 1 | 320 | `brand` | `str3` |
| 2 | 323 | `deviceId` | `strT` |
| 3 | 326 | `oaid` | `strZ` |
| 4 | 329 | `model` | `str4` |
| 5 | 331 | `utdid` | `""` |
| 6 | 334 | `smid` | `strD` |
| 7 | 337 | `imei` | `strU` |
| 8 | 340 | `androidid` | `strP` |
| 9 | 343 | `sn` | `strC` |
| 10 | 346 | `sourceDir` | `strE` |
| 11 | 350 | `systemVersion` | `str5` |
| 12 | 351 | `systemVersionInt` | `deviceBean.systemVersionInt` |
| 13 | 355 | `mac` | `strB` |
| 14 | 359 | `wua` | `strG` |
| 15 | 360 | `sign` | `SoulPowerful.l(context, (int) j11, (str + "/fingerprint/androidUpload") + "?pv=2.0.26.81.18&model=" + deviceBean.model.replaceAll(" ", "").replaceAll("\n", "").trim(), "deviceId=…&systemVersionInt=…")`（6.44.5 为 `:281`，H 原文见 docs/02 §2.6） |

## xz/b.java（6.44.0）— 信封（34 条）

> 6.44.5 的 xz/b.java 已不是采集信封类；信封组装现在 soulpower/b.java（161 行，c() 12 键：p/type/uid/aid/sv/appv/dm/sdkv/ts/uuid/did/sdi + d() 9 键），因此本节 34 条与 6.44.5 对不上，见 docs/01 §1.6/§1.7。

| # | 行 | key | 取值表达式 |
|---|---|---|---|
| 1 | 79 | `p` | `g() ? "android-harmony" : "android"` |
| 2 | 80 | `type` | `str` |
| 3 | 81 | `uid` | `GatherSession.b().getString("userid", "")` |
| 4 | 86 | `aid` | `str2` |
| 5 | 87 | `com.alipay.sdk.m.w.a.f185862v` | `Build.VERSION.RELEASE` |
| 6 | 88 | `appv` | `GatherSession.f120790b != null ? yz.l.p(GatherSession.f120790b) : ""` |
| 7 | 89 | `dm` | `Build.MODEL` |
| 8 | 90 | `sdkv` | `"2.2.46.024"` |
| 9 | 91 | `ts` | `System.currentTimeMillis()` |
| 10 | 92 | `uuid` | `f()` |
| 11 | 107 | `did` | `strT` |
| 12 | 108 | `sdi` | `strT` |
| 13 | 126 | `extra_data` | `jSONObject` |
| 14 | 127 | `display` | `yz.c.m(GatherSession.f120790b)` |
| 15 | 128 | `info` | `yz.c.h(GatherSession.f120790b)` |
| 16 | 129 | `phone` | `a00.s.g(GatherSession.f120790b)` |
| 17 | 133 | `svcs` | `str` |
| 18 | 134 | `tv` | `a00.s.h(GatherSession.f120790b)` |
| 19 | 135 | `appvc` | `yz.l.o(GatherSession.f120790b)` |
| 20 | 136 | `srfbt` | `yz.l.k()` |
| 21 | 137 | `isForgroud` | `yz.l.s(GatherSession.f120790b)` |
| 22 | 138 | `identifier` | `a00.k.i(GatherSession.f120790b)` |
| 23 | 152 | `p` | `g() ? "android-harmony" : "android"` |
| 24 | 153 | `did` | `Utility.v().z()` |
| 25 | 154 | `uid` | `GatherSession.b().getString("userid", "")` |
| 26 | 159 | `aid` | `str2` |
| 27 | 160 | `com.alipay.sdk.m.w.a.f185862v` | `Build.VERSION.RELEASE` |
| 28 | 161 | `appv` | `GatherSession.f120790b != null ? yz.l.p(GatherSession.f120790b) : ""` |
| 29 | 162 | `appvc` | `GatherSession.f120790b != null ? yz.l.o(GatherSession.f120790b) : 0` |
| 30 | 167 | `dm` | `strN` |
| 31 | 168 | `sdkv` | `"2.2.46.024"` |
| 32 | 169 | `uuid` | `f()` |
| 33 | 173 | `token` | `str` |
| 34 | 174 | `sdi` | `Utility.v().t()` |

## uy/f.java（6.44.0 旧称；6.44.5 为 jy/f.java:129）— REST 头（2 条）

| # | 行 | key | 取值表达式 |
|---|---|---|---|
| 1 | 162 | `strC` | `strE2` |
| 2 | 174 | `strA` | `URLDecoder.decode(strB, "UTF-8")` |
## 修订记录（2026-12-10）

1. 文首加"版本与效力声明"：本附录为 **6.44.0 基线历史产物，非 6.44.5 证据**；`tools/gen_fields.py` 的源码根与输出路径均失效，生成链不可用（由 tools 维护者修复，失效路径见文首声明）。
2. `a.java` 节加注：6.44.5 对应 `soulpower/c.java`，而 6.44.5 的 `soulpower/a.java` 是 AppListCollector（268 行、0 put），本节 132 条/行号只对 6.44.0 有效。
3. `yz/a.java` 节加注：该文件在 6.44.5 反编译失败，无法对照，不构成 6.44.5 证据。
4. `yz/c.java` 节加注：6.44.5 无此类，frigerprint 改由 `nz/c.java` 生成且共 43 键（旧计数 91 条）。
5. `a00/k.java`、`a00/s.java` 节加注：6.44.5 无此类，标识 13 键移至 `pz/k.java:151-163`、硬件字段并入 `nz/c.java`。
6. `FingerService.java` 节加注：6.44.0 行号 320–360 → 6.44.5 为 241–281；`xz/b.java` 节加注：6.44.5 信封在 `soulpower/b.java`，34 条旧口径失效；`uy/f.java` 标题标注 6.44.5 为 `jy/f.java:129`。
7. 修正 FingerService `sign` 行被截断的取值表达式（原以 `"d` 结尾），补完整调用形态并指向 docs/02 §2.6。


