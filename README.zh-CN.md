# 群星（Stellaris）多线程性能优化插件（`stellaris_mt`）

[![Build & Test](https://github.com/tom63001/TrueMultiThreadingStellaris/actions/workflows/ci.yml/badge.svg)](https://github.com/tom63001/TrueMultiThreadingStellaris/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tom63001/TrueMultiThreadingStellaris?label=Release&color=brightgreen)](https://github.com/tom63001/TrueMultiThreadingStellaris/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

面向 **Windows x64** 下 **Stellaris《群星》v4.6.2 "Corona Borealis"（校验和 `9281`）** 与 **v3.14.1592653 "Circinus"（校验和 `b9c5`）** 的即插即用、单文件双版本通用原生 C++20 运行时性能与多线程优化插件（`version.dll` + `stellaris_mt.ini`），同时提供原生 **macOS Apple Silicon（`arm64`）** 移植支持（`libstellaris_mt.dylib`，**仅针对 Stellaris v4.6.2 `9281`**）——**不阉割人口、不砍 AI、不改动任何游戏规则与校验和（`9281` / `b9c5` 不变）**，全算子经 **1.5 亿+ 次实时影测 0 偏差、30 天短窗 SHA-256 存档逐字节一致性与跨系统/跨架构 `-deepsyncscan` 实机联机零 OOS 验证**。

> [!IMPORTANT]
> **平台与游戏版本适配范围（`v1.2.0`）**：
> - **Windows x64（`stellaris_mt_universal_win64.zip` -> `version.dll` + `stellaris_mt.ini`）**：单文件通用支持 **Stellaris v4.6.2（`9281`）**（**16 个顶层模块**，含 3 个聚合模块下辖子模块共 **25 个优化子模块**、**205 个经过签名验证的位点**）与 **Stellaris v3.14.1592653（`b9c5`）**（**9 个模块**、**102 个验证位点**）。
> - **macOS Apple Silicon `arm64`（`stellaris_mt_v462_macos_arm64.zip` -> `libstellaris_mt.dylib`）**：**仅针对并支持 Stellaris v4.6.2（`9281`）**（校验 Mach-O `LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2`，**6 个模块**、**75 个验证位点**）。**macOS 端不支持 v3.14 及 Intel Mac**（遇到未适配二进制自动 0 Hook 安全直通）。

> [!NOTE]
> **免责声明**：本项目为**非官方、免费、非商业、开源**的性能研究与底层优化项目，**与 Paradox Interactive 无任何隶属、背书或官方支持关系**。项目**不包含任何** Paradox 游戏资源，不解锁 DLC，不绕过 DRM，也不修改磁盘上的任何游戏原始文件。所有 Hook 与补丁在安装前均执行严格的 x64 机器码特征校验，在不支持的游戏版本上会自动安全跳过，不会强行写入内存。

---

## 实测 A/B 基准数据亮点（`原版` vs `v1.0.0` vs `v1.2.0`）

以下 v4.6.2 核心对比均在 **AMD Ryzen 7 5800X3D（8 核 16 线程，96 MB 3D V-Cache）** + **RTX 4080** 上顺序连续实测，统一开启 **`1920×1080` 前台可见 D3D11 渲染（`ticks_per_turn=1`）** 并使用各版本**未经修改的开箱默认 `stellaris_mt.ini`**（除单独标注外均为原生不锁帧 FPS）。为同时呈现**常规玩家默认设置局**与**极端后期高压瓶颈局**的真实表现，以下按 **场景 A（标准 `1.0×` 超空间航道常规存档）** 与 **场景 B（`2.5×` 高密度航道 + `695–1,257` 传送节点及 `6,302` 舰单星系决战极端高压环境）** 分类展示：

### 场景 A — 标准航道密度常规游玩环境（`1.0×` 超空间航道：真实玩家后期档与 `< 512` 传送门标准银河）

#### A1. 真实玩家 800 星 `Large` 后期存档（`1.0×` 标准航道、`9,624` 个高密度 `CPopGroup` 与 `8,365` 支分散舰队，v4.6.2 `9281`）

真实玩家 `2380` 年后期存档（`801` 个恒星系［`799` 个激活］，**`1.0×` 标准超空间航道 = `2,296` 条有向边 / 平均度 `2.87`**，`608` 个激活传送节点，`82` 个国家实体、`564` 颗多物种殖民地、**`9,624` 个 `CPopGroup` 人口组**、**`8,365` 支全图分散舰队**、`15,090` 艘舰船、`1,228` 处零星交战），实测 `2380.07.09 -> 2380.10.10`（`90 天` / 完整跨越 3 个月末结算）：

| 指标（`1920×1080` 前台渲染，`tpt=1`，`90 天`） | 原版 v4.6.2 | `stellaris_mt` v1.0.0 | `stellaris_mt` v1.2.0 | 提速对比（`v1.0.0` / `v1.2.0` 对比原版） |
|---|---:|---:|---:|---:|
| **`RecalcCachedData`（读档缓存重算）** | `7.68 秒` | `14.11 秒` *（临界越过 `G=512`）* | **`3.03 秒`** | `0.54×` / **较原版快 `2.53×`（较 `v1.0.0` 快 `4.66×`）** |
| **纯读档耗时（`启动 -> 可玩` 总耗时）** | `16.31 秒`（`38.81 秒`） | `20.08 秒`（`41.66 秒`） | **`8.86 秒`（`29.18 秒`）** | `0.81×` / **较原版快 `1.84×`（较 `v1.0.0` 快 `2.27×`）** |
| **90 天实机 `1080p` 模拟耗时** | `78.34 秒` | **`60.99 秒`** | **`51.25 秒`** | **`v1.0.0` 快 `1.28×`** / **`v1.2.0` 快 `1.53×`** |
| **平均每天耗时 / 推进速率** | `870.4 ms/天`（`1.15 天/秒`） | `677.6 ms/天`（`1.48 天/秒`） | **`569.4 ms/天`（`1.76 天/秒`）** | **`v1.0.0` `+28.5%`** / **`v1.2.0` `+52.9%`** |
| **物理内存峰值（`PeakWS`）** | `5,660 MB` | `5,790 MB` | **`5,133 MB`** | **较原版降 `527 MB` / 较 `v1.0.0` 降 `657 MB`** |
| **虚拟内存提交峰值（`PeakPagefileUsage`）** | `7,914 MB` | `12,314 MB` | **`8,102 MB`** | **较 `v1.0.0` 节省 `4.11 GB`（`-34.2%`）** |

#### A2. 标准 5,000 星超大银河（`1.0×` 标准航道、`25` 个传送节点 `< 512` 上限、`15,139` 支分散舰队，v4.6.2 `9281`）

标准 `1.0×` 航道密度 5,000 星银河（`4,971` 个恒星系［`4,970` 个激活］，**`1.0×` 标准超空间航道 = `17,764` 条有向边 / 平均度 `3.57`**，**`25` 个激活传送节点 `< 512` 上限**，`35` 个主要帝国 / `176` 个国家、`596` 颗殖民地、`1,733` 个 `CPopGroup`、**`15,139` 支全图分散舰队**、`21,547` 艘舰船），实测 `2300.01.01 -> 2300.03.02`（`60 天` / 完整跨越 2 个月末结算）：

| 指标（`1920×1080` 前台渲染，`tpt=1`，`60 天`） | 原版 v4.6.2 | `stellaris_mt` v1.0.0 | `stellaris_mt` v1.2.0 默认 *（+`Fast 30Hz`）* | 提速对比（`v1.0.0` / `v1.2.0` 对比原版） |
|---|---:|---:|---:|---:|
| **`RecalcCachedData`（读档缓存重算）** | `162.80 秒`（`2 分 43 秒`） | **`3.84 秒`** | **`3.68 秒`** *（`3.10 秒`）* | **`v1.0.0` 快 `42.40×`** / **`v1.2.0` 快 `44.29×`–`52.52×`** |
| **纯读档耗时（`启动 -> 可玩` 总耗时）** | `456.10 秒`（`477.98 秒`） | **`18.68 秒`（`41.15 秒`）** | **`20.88 秒`（`45.76 秒`）** | **`v1.0.0` 快 `24.42×`** / **`v1.2.0` 快 `21.84×`** |
| **60 天实机 `1080p` 模拟耗时** | `72.26 秒` | **`34.83 秒`** *（无 `S5A8` 日内 UI 帧）* | **`53.38 秒`** *（`Fast 30Hz`：**`17.64 秒`**）* | **`v1.0.0` 快 `2.07×`** / **`v1.2.0` 快 `1.35×`（`30Hz` 快 `4.10×`）** |
| **平均每天耗时 / 推进速率** | `1,204.4 ms/天`（`0.83 天/秒`） | `580.5 ms/天`（`1.72 天/秒`） | **`889.8 ms/天`** *（`30Hz`：**`294.1 ms/天`**）* | **模拟期缺页中断较原版降 `36.9×`–`50.6×`** |
| **物理内存峰值（`PeakWS`）** | `4,462 MB` | `6,569 MB` | **`6,361 MB`** *（`5,702 MB`）* | **较 `v1.0.0` 降低 `208`–`867 MB`** |
| **虚拟内存提交峰值（`PeakPagefileUsage`）** | `8,166 MB` | `12,719 MB` | **`8,727 MB`** *（`8,680 MB`）* | **较 `v1.0.0` 节省 `3.90 GB`（`-31.4%`）** |

> **5,000 星标准 `1.0×` 银河下 `v1.0.0` 与 `v1.2.0` 的交互帧率差异说明**：在原版默认 `1.0×` 航道且传送门 `< 512`、舰队分散全图（`15,139` 支舰队）的初代设计目标区间内，**`v1.0.0` 已经实现了较原版快 `24.4×` 的读档速度与快 `2.07×` 的纯推演速度**；但 `v1.0.0` 在 `15,139` 支舰队串行 `CFleet::DailyUpdateSerial` 期间完全不插入日内渲染帧（镜头拖拽在每日结算期间会卡顿冻结）。`v1.2.0` 默认开启 **`S5A8` 每 64 支舰队一次 `TryMidTickRender` 交互检查点**（每天提供 `236` 次 `60+ FPS` 丝滑镜头响应窗口，仍比原版快 `1.35×`）；若追求看海极限推演速度，在 `stellaris_mt.ini` 中取消注释 `MTS_RENDER_FAST_HZ = 30` 后，`v1.2.0` 耗时仅 **`17.64 秒`（较原版快 `4.10×`、较 `v1.0.0` 快 `1.97×`）**，且一旦移动鼠标或缩放镜头仍会瞬间恢复原生满帧。

---

### 场景 B — 极端后期高压基准环境（`2.5×` 高密度航道 + `695–1,257` 传送节点突破 `512` 上限，及 `6,302` 舰单星系集中决战）

#### B1. 1,000 星 `Huge` 2.5× 高密度航道 + 满 695 节点超空间中继器后期（v4.6.2 `9281`）

纯原版无 Mod Stellaris **v4.6.2（`9281`）**，`huge` 银河（`975` 个星系，**`2.5×` 超空间航道密度 = `3,822` 条有向航道 / 平均度 `3.92`**，**`695` 个激活传送节点**：`606` 座 `100%` 连通超空间中继器构成 `2,200` 条中继高速路网 + `65` 座激活星门 + `24` 个虫洞；`25` 个主要帝国 / `87` 个国家实体、`247` 颗多物种殖民地、`1,791` 个 `CPopGroup`、`2,317` 支舰队、`29,393` 艘舰船、`26` 场多线活跃战争），实测 `2450.01.12 -> 2450.04.12`（`90 天` / 完整跨越 3 个月末结算）：

| 指标（`1920×1080` 前台渲染，`tpt=1`，`90 天`） | 原版 v4.6.2 | `stellaris_mt` v1.0.0 | `stellaris_mt` v1.2.0 | `v1.2.0` 提升幅度 |
|---|---:|---:|---:|---:|
| **`RecalcCachedData`（读档缓存重算）** | `6.12 秒` | `31.70 秒` *（触及 `G=512` 上限）* | **`2.18 秒`** | **较原版快 `2.81×` / 较 `v1.0.0` 快 `14.54×`** |
| **纯读档耗时（`启动 -> 可玩` 总耗时）** | `12.77 秒`（`35.95 秒`） | `36.25 秒`（`58.87 秒`） | **`6.97 秒`（`29.48 秒`）** | **纯读档较原版快 `1.83×` / 较 `v1.0.0` 快 `5.20×`** |
| **90 天实机 `1080p` 模拟耗时** | `43.66 秒` | `58.47 秒` | **`29.58 秒`** | **较原版快 `1.48×` / 较 `v1.0.0` 快 `1.98×`** |
| **平均每天耗时 / 推进速率** | `485.1 ms/天`（`2.06 天/秒`） | `649.7 ms/天`（`1.54 天/秒`） | **`328.7 ms/天`（`3.04 天/秒`）** | **较原版 `+47.6%` / 较 `v1.0.0` `+97.7%`** |
| **物理内存峰值（`PeakWS`）** | `4,890 MB` | `5,319 MB` | **`5,084 MB`** | **较 `v1.0.0` 降低 `235 MB`** |
| **虚拟内存提交峰值（`PeakPagefileUsage`）** | `6,644 MB` | `10,983 MB` | **`7,172 MB`** | **较 `v1.0.0` 节省 `3.81 GB`（`-34.7%`）** |

#### B2. 5,000 星 2.5× 高密度航道 + 1,257 传送节点超大银河后期（v4.6.2 `9281`）

Stellaris **v4.6.2（`9281`）**，5,000 星大后期银河（`4,969` 个星系、`52,443` 颗行星、`4,976` 座恒星基地，**`2.5×` 高密度超空间航道 = `25,644` 条有向航道 / 平均度 `5.16`**，**`1,257` 个激活传送节点**：`1,123` 座 `100%` 连通超空间中继器构成 `4,834` 条中继高速路网 + `110` 座激活星门 + `24` 个虫洞；`35` 个主要帝国 / `177` 个国家、`717` 颗多物种殖民地、`5,140` 个 `CPopGroup`、`7,592` 支舰队、`56,669` 艘舰船、`38` 场活跃战争），实测 `2450.01.12 -> 2450.03.12`（`60 天` / 完整跨越 2 个月末结算）：

| 指标（`1920×1080` 前台渲染，`tpt=1`，`60 天`） | 原版 v4.6.2 | `stellaris_mt` v1.0.0 | `stellaris_mt` v1.2.0 | `v1.2.0` 提升幅度 |
|---|---:|---:|---:|---:|
| **`RecalcCachedData`（读档缓存重算）** | `219.34 秒`（`3 分 39 秒`） | `1,123.36 秒`（`18 分 43 秒`） | **`5.47 秒`** | **较原版快 `40.10×` / 较 `v1.0.0` 快 `205.37×`** |
| **纯读档耗时（`启动 -> 可玩` 总耗时）** | `376.00 秒`（`400.49 秒`） | `1,141.65 秒`（`1,164.11 秒`） | **`23.33 秒`（`47.15 秒`）** | **纯读档较原版快 `16.12×`（总启动快 `8.49×`）** |
| **60 天实机 `1080p` 模拟耗时** | `169.20 秒` | `> 279.14 秒` *（触发 25m 总超时）* | **`83.39 秒`** | **较原版提速 `2.03×`** *（前台不锁帧 FPS）* |
| **平均每天耗时 / 推进速率** | `2,819.9 ms/天`（`0.355 天/秒`） | `> 4,652 ms/天` | **`1,389.8 ms/天`（`0.720 天/秒`）** | **`2.03×` 吞吐（模拟期缺页中断降 `85.6×`）** |
| **物理内存峰值（`PeakWS`）** | `5,369 MB` | `7,142 MB` | **`6,528 MB`** | **较 `v1.0.0` 降低 `614 MB`** |
| **虚拟内存提交峰值（`PeakPagefileUsage`）** | `8,613 MB` | `13,057 MB` | **`9,111 MB`** | **较 `v1.0.0` 节省 `3.95 GB`（`-30.2%`）** |

- **5,000 星稀疏 CSR 扩展性与长时稳定性**：`v1.2.0` 仅用 **`1.310 ms`** 与 **`320.1 KB`**（完全驻留 L2 缓存）即可构建完整 `N=4,969, E=25,644, G=1,234` 航道+中继器/星门图，并将模拟阶段操作系统缺页中断从原版 `4,387,936` 次压降至 **`51,279` 次（下降 `85.6×`）**。*（若在 `stellaris_mt.ini` 中进一步开启可选 `MTS_RENDER_FAST_HZ=30` 智能快进节流，5,000 星 `tpt=1` 看海速度可进一步达原版 **`3.3×–4.3×`**；连续 80 年演化 `2220 -> 2300` 累计 `50.5 亿` 次 `mimalloc` 分配 **`0` 崩溃**。）*

#### B3. 6,302 舰单星系大规模舰队决战（`1920×1080` 前台渲染，`tpt=1`，10 天，v4.6.2 `9281`）

单个恒星系（`sys=125`）内 `6,302` 艘后期主力战舰（`96` 支舰队）+ `~6,400` 枚飞行导弹同场激战（`2400.01.02 -> 2400.01.12`，`10 天`）：

| 观战视角与指标（`1080p` 前台，`tpt=1`，`10 天`） | 原版 v4.6.2 | `stellaris_mt` v1.0.0 | `stellaris_mt` v1.2.0 | `v1.2.0` 提升幅度 |
|---|---:|---:|---:|---:|
| **银河全图视角（`sys=-1`）— 10 天模拟耗时** | `73.53 秒`（`7.35 秒/天`） | `222.70 秒`（`22.27 秒/天`） | **`16.30 秒`（`1.63 秒/天`）** | **较原版快 `4.51×` / 较 `v1.0.0` 快 `13.66×`** |
| **银河全图视角（`sys=-1`）— 物理 / 提交内存峰值** | `3,432` / `6,252 MB` | `4,799` / `10,607 MB` | **`3,651` / `6,794 MB`** | **较 `v1.0.0` 省 `1.15 GB` 物理 / `3.81 GB` 提交** |
| **星系内 3D 决战视角（`sys=125`）— 10 天模拟耗时** | `142.67 秒`（`14.27 秒/天`） | `276.02 秒`（`27.60 秒/天`） | **`71.00 秒`（`7.10 秒/天`）** | **较原版快 `2.01×` / 较 `v1.0.0` 快 `3.89×`** |
| **星系内 3D 决战视角（`sys=125`）— 物理 / 提交内存峰值** | `5,699` / `8,549 MB` | `7,689` / `13,465 MB` | **`5,783` / `9,548 MB`** | **较 `v1.0.0` 省 `1.91 GB` 物理 / `3.92 GB` 提交** |

> **为什么 `v1.0.0` 在常规 `1.0×` 银河（场景 A）显著快于原版，却在极端高压局（场景 B）出现回退——以及 `v1.2.0` 如何彻底解决**：
> 1. **`G=512` 稠密传送门表上限 $\rightarrow$ `<320 KB` 无上限稀疏 CSR 图（`opt_ai`）**：`v1.0.0` 的稠密 `GalaxyPortalGraph` 在传送门 `< 512` 的常规银河（A2）中可实现 `24.4×` 读档提速，但一旦 `2.5×` 高密度航道叠加后期 AI 铺满超空间中继器使节点数升至 `695–1,257`（B1–B2），就会撞上硬编码 `G=512` 上限并引发 L3 缓存与锁回退抖动；`v1.2.0` 改用 `<49–320 KB` L1/L2 常驻正/反向稀疏 CSR + 双向/可续跑 4 叉堆 Dijkstra（构建仅 `0.20–1.31 ms`），彻底消除节点上限。
> 2. **`舰队数 < 128` 单核退化悬崖 $\rightarrow$ 按船数加权动态窃取与 Stage 9 海战引擎（`opt_s4_micro` + `opt_s9_combat`）**：`v1.0.0` 仅在 `fleet_count >= 128` 时启用并行批处理——在舰队分散全图的常规局（A1/A2：`8,365–15,139` 支舰队）可跑满 `4.64` 有效核并大幅快于原版；**但**当 `6,302` 艘主力舰合并为 `96 < 128` 支主力舰队挤进**同一个星系（B3）**决战时，`v1.0.0` 直接退化回单线程串行（有效核仅 `1.13` 核 vs 原版任务池 `6.40` 核，导致 `222.70 秒` vs 原版 `73.53 秒`）。`v1.2.0` 废除了 `128` 舰队硬门槛（改为按舰船数动态工作窃取），并新增专门针对巨型海战的 **Stage 9（`S9A`–`S9D`）** 同阵营索敌去重、`<512 KB` 64B 武器热表、`_mul128` 定点伤害核与冻结 sub-tick 重复渲染去重（`222.70 秒 -> 16.30 秒`，**提速 `13.66×`**）。
> 3. **预提交 `32 MiB` 内存段 $\rightarrow$ `64 KiB` 按需提交切片（`opt_allocator`）**：`v1.0.0` 开启了 `mimalloc` `eager_commit=1`（导致所有场景虚拟提交内存普遍多占 `+3.9–4.4 GB` 并触发系统 `Memory Compression` 压缩争用）；`v1.2.0` 改为 64 KiB 按需提交 + `MEM_DECOMMIT` + `<5 KB` 静态 `.tls`，在保留低缺页优势的同时直降 `3.8–4.1 GB` 提交内存。

---

### 场景 C — 重度 Mod 100 年长跑与 Stellaris v3.14（`b9c5`）实测基准

#### C1. 历史版本 100 年重度 Mod 长跑基准 — Stellaris v4.6.1（`25d2` 历史基准，10 个大型 Mod 同开）

Stellaris **v4.6.1（`25d2`）**，`-rng_seed=42`，`2200 -> 2300` 年，1080p 可见窗口实机渲染（`tpt=1`），同时开启 10 个重度 v4.6+ 创意工坊 Mod（**Gigastructural Engineering 4.6**、**NSC3**、**UI Overhaul Dynamic**、**Dark Blue UI Remake + Patch**、**Core Framework of Kasako**、**Better Performance & Utilities**、**31 Tradition + 32 AP Slots**、**Universal Game Rules Patch**、**Beautiful Universe v2.0**；`medium` 600 星银河，12 个帝国）：

| 指标（`2200.01.01 -> 2300.01.02`，36,000 天） | 原版 + 10 个 Mod | 全量 MT（Stage 3A–6.5，30Hz）+ 10 个 Mod | 提升幅度 |
|---|---:|---:|---:|
| **100 年模拟总耗时** | `49.03 分钟`（`2,941.8 s`） | **`30.75 分钟`（`1,845.1 s`）** | **`1.59×`（节省 `18.3 分钟`）** |
| **平均推进速度** | `81.72 ms/天`（`2.04 年/分钟`） | **`51.25 ms/天`（`3.25 年/分钟`）** | **`+59.4%`** |
| **模拟有效 CPU 核数** | `2.93 核` | **`4.55 核`** | **`+55.1%` 多核扩展** |
| **物理内存峰值（`PeakWS`）** | `8,384 MB` | **`6,195 MB`** | **`-2.19 GB`（`-26.1%`）** |
| **操作系统缺页中断次数** | `4,542,792` | **`2,579,394`** | **`-43.2%`** |
| **稳定性与错误统计** | `0` 崩溃（`12,267` 条 Mod 日志） | **`0` 崩溃**（18.3 亿次内存分配，112 亿次触发器） | **100% 零崩溃** |

#### C2. Stellaris v3.14.1592653 "Circinus"（`b9c5`）— 2,500 星与 1,000 星后期大银河 A/B 实测

原生 Stellaris **v3.14.1592653（`b9c5`）**（通用版 `version.dll`，9 个 v3.14 优化模块，`2450 -> 2451` 年后期银河存档实测）：

| 实测场景（`360 天` / 读档） | 原版 v3.14 | 全量 MT（9 个 v3.14 模块） | 提升幅度 |
|---|---:|---:|---:|
| **2,500 星纯读档**（`2,473` 星系、`2.58 万` 人口、`4.72 万` 舰船、`417` 贸易路线） | `77.61 秒` | **`37.80 秒`**（`DistMatrix 41.60 ms`） | **`2.05×` 读档提速** |
| **2,500 星 1 年实机模拟（`tpt=1`，智能 30Hz）** | `265.44 秒`（`737.3 ms/天`） | **`165.03 秒`（`458.4 ms/天`）** | **`1.61×` 提速**（**内存降 `930 MB`**、**内核 CPU 降 `3.90×`**） |
| **2,500 星 1 年纯模拟（`tpt=10`）** | `216.95 秒`（`602.6 ms/天`） | **`119.15 秒`（`331.0 ms/天`）** | **`1.82×` 提速**（**内核 CPU 降 `4.54×`**、**缺页中断降 `11.1×`**） |
| **1,000 星纯读档**（`980` 星系、`1.82 万` 人口、`4.17 万` 舰船） | `27.49 秒`（`DistMtx 602.4 ms`） | **`20.38 秒`**（`DistMtx` **`6.82 ms`**） | **`1.35×` 读档**（**距离矩阵提速 `88.3×`**） |
| **1,000 星 1 年模拟（`tpt=1`，最小化）** | `145.94 秒`（`405.4 ms/天`） | **`113.76 秒`（`316.0 ms/天`）** | **`1.28×` 提速**（内核 CPU 降 `1.79×`，内存降 `244 MB`） |

- **200 Hz 采样 X 光热点消除（v3.14 1,000 星）**：`CModifierNode` 工作线程互斥锁阻塞骤降 **`26.5×`**（`25,273 -> 953`，`MergeParent` 锁争用 `15,404 -> 0` **100% 消除**），`WaitGroup::Wait_SpinTail` 与粒度 1 任务风暴 **100% 消除**，`UpdateAI` 采样热点下降 **`3.44×`**，`CShipSection::MicroUpdate` 下降 **`39.6×`**，`DailyUpdate` 平均有效并行工作线程数提升 **`2.74×`**（`1.22 -> 3.34`）。

*（有关上述加速背后的底层拦截原理、缓存/多核瓶颈拆解，以及 1.5 亿+ 次实时影测与 30 天 SHA-256 逐字节一致性验证，详见下方 [工作原理、为什么有效与正确性保障](#工作原理为什么有效与正确性保障how-it-works--why-it-works--correctness)。）*

---

## 下载与使用教程（即插即用，无需勾选 Mod / 无需启动项）

### 第一步：打开群星游戏根目录
在 **Steam 库** 中右键点击 **《Stellaris（群星）》** → **管理** → **浏览本地文件**，打开包含 `stellaris.exe` 的游戏安装根目录（例如 `...\SteamLibrary\steamapps\common\Stellaris\`）。

### 第二步：下载并解压到 `stellaris.exe` 同级目录
前往 [**GitHub Releases**](https://github.com/tom63001/TrueMultiThreadingStellaris/releases/latest) 下载最新的 **`stellaris_mt_universal_win64.zip`**，将压缩包内的文件**直接解压到 `stellaris.exe` 所在的同一层文件夹内**（注意**不要**多套一层 `stellaris_mt_universal_win64` 子文件夹）。同一份 `version.dll` + `stellaris_mt.ini` 即可自动识别并适配 **Stellaris v4.6.2（`9281`）与 v3.14.1592653（`b9c5`）**：

```text
Stellaris/
├── stellaris.exe              <-- 游戏主程序（原文件不动）
├── version.dll                <-- 通用版多线程优化核心（自动识别 v4.6.2 与 v3.14）
├── stellaris_mt.ini           <-- 插件配置文件（开箱即用，可用记事本打开微调）
└── stellaris_mt.ini.example   <-- 默认配置备份模板
```

> *(注：如果你是从旧版或源码手动复制，没有 `stellaris_mt.ini`，只需把 `stellaris_mt.ini.example` 复制/重命名为 `stellaris_mt.ini` 即可；注意 Windows 资源管理器若开启了“隐藏已知文件类型的扩展名”，请确认最终文件名不是 `stellaris_mt.ini.txt` 或 `stellaris_mt.ini.example`。)*

### 第三步：（可选）按你的 CPU 用记事本微调 `stellaris_mt.ini`
压缩包自带的 `stellaris_mt.ini` **开箱即用**，你也可以用记事本打开它，根据自己的 CPU 选择预设：
- **全架构 CPU 开箱即用自动调优（`MTS_SMT_THREADS = 0`）**：自动检测并适配单 CCD AMD X3D（`5800X3D` / `7800X3D` / `9800X3D`）、双 CCD 非对称 X3D（`7950X3D` / `9950X3D`）、对称双 CCD 锐龙 9（`5900X`–`9950X`）、Intel 12–15 代大小核 / 酷睿 Ultra（P/E `CpuSets` 分流并自动关闭非 AMD Zen 自旋膨胀）以及常规同构多核 CPU，无需手动改配置。文件下方仍保留手动覆盖预设（`[preset_dual_ccd_x3d]`、`[preset_dual_ccd_non_x3d]`、`[preset_intel_hybrid]`、`[preset_low_memory_16gb]`）供按需启用。
- **（推荐进阶）后期看海 / 极速快进额外提速**：把 `[render_stage6]` 小节里 `# MTS_RENDER_FAST_HZ = 30` 开头的 `# ` 删掉并保存——在银河全图静置开 5 速时进一步大幅加速，一旦移动鼠标、滚轮缩放、点击、暂停或进入恒星系看海战，会瞬间无感恢复 60–240 FPS 原生满帧。

### 第四步：正常启动游戏 & 确认插件已生效
1. **直接正常开始游戏**：像平时一样通过 Steam 或 Paradox 启动器点击「开始游戏」即可——**不需要在启动器里添加或勾选任何 Mod，也不需要填写任何 Steam 启动项**（铁人模式与原版校验和 `9281` / `b9c5` 均不受影响，旧档/新档/Mod 档均直接生效）。
2. **确认加速已生效**：游戏启动后，`stellaris.exe` 同级目录下会自动生成日志文件 **`stellaris_mt.log`**。用记事本打开它，看到如下内容即代表挂载成功：
   - 第 1 行显示 `stellaris_mt v1.2.0 initialized (...)` 且 `TARGET:` 显示当前版本（`v4.6.2-9281` 或 `v3.14.1592653-b9c5`）
   - `CONFIG: loaded ... keys from ...\stellaris_mt.ini`
   - 所有已启用模块均显示 `OPT MODULE ... enabled=1 installed=1 ... hooks_failed=0`

> **常见问题**：如果启动游戏后**没有生成 `stellaris_mt.log`**，99% 是因为解压时多套了一层子文件夹，请确认 `version.dll` 和 `stellaris_mt.ini` 就躺在 `stellaris.exe` 旁边。
>
> **多人联机说明（已通过跨系统 / 跨指令集架构实机验证）**：本插件**完全支持多人联机**。由于插件零删减游戏规则、不修改存档结构与原版联机校验和（`9281` / `b9c5`），且并行归约保持位精确确定性（已通过 **Windows `x64` AVX2 <-> macOS Apple Silicon `arm64` NEON** 开启引擎最严格 `-deepsyncscan` 深度同步扫描的多月实机联机测试，**`0` OOS 零失步**）：
> - **支持单边/混装进房**：你自己装插件、房主或队友不装也能正常进房联机且不失步（注：群星锁步联机的整体推进速度受房间内最慢那台机器的木桶效应限制）；
> - **全员加速最佳实践**：推荐房间内所有玩家都安装本插件（Windows 装 `version.dll`，Apple Silicon Mac 装 `libstellaris_mt.dylib`），全员共同获得最高后期推演速度。
>
> **16 GB 内存 + 重度 Mod（`40+ Mod / 4+ GB 贴图包 + 600+ 星`）与虚拟内存诊断（`MTS_MEM_DIAG`）**：现版 `opt_allocator` 默认采用 64 KiB 按需提交（`eager_commit=0`）+ 真实反提交（`MEM_DECOMMIT`）+ 退出线程孤儿段即时回收——其中“节省 `4–6 GB` 提交量”为**相对 `v1.1.x` 预提交 32 MiB 段策略及存档前中期提交量的实测节省**，并在系统总提交率超过 `85%` 时自动触发紧急回收与回收前/后精确差值日志。**重要物理边界说明**：在超重度 Mod 组合（如 **`40+ Mod / 4+ GB 贴图包 + 600+ 星`**）下，**即便纯原版无插件**也会在开局 10 分钟内达到 **`20–22 GB` 系统提交量（Commit Charge）**；因此 **16 GB 物理内存**机器**必须**：(1) 配置 **`>= 24–32 GB` Windows 系统页面文件**；(2) 在启动游戏前关闭 `WSL2`（执行 `wsl --shutdown` 释放 `vmmemWSL`）及浏览器等后台大内存进程；(3) 在 `stellaris_mt.ini` 中取消注释 **`[preset_low_memory_16gb]`（`MTS_LOW_MEM_MODE = 1`）**。排查提交占用时可开启 **`MTS_MEM_DIAG = 1`**，直接在 `stellaris_mt.log` 中输出精确 `mi_arenas`（`mi_is_in_heap_region` 位图归因）、`gpu_wc` 显卡驱动写合并缓冲拆分、Top-4 大块与 `large16m_by_dll`（`>= 16 MiB` `VirtualAlloc` 调用方 DLL 归因）。
>
> **下载文件构建来源与安全报告核验**：每次正式版 Release 均附带 CycloneDX 1.5 SBOM、Microsoft Defender + ClamAV 双引擎扫描报告，并为压缩包及解压后的独立 `version.dll` / `libstellaris_mt.dylib` 签发 GitHub 构建来源证明，详见下方[供应链安全与二进制来源校验](#供应链安全与二进制来源校验)；也支持自行[从源码编译](#从源码编译-windows-x64)。

### 卸载方法
关闭游戏后，直接删除游戏根目录下的 `version.dll`、`stellaris_mt.ini`（以及 `stellaris_mt.log`、`stellaris_mt.ini.example`）即可**完全无痕还原**，本插件不会修改任何游戏本体文件或存档格式。

*（全部细粒度模块开关与排障说明，详见 [mt/dist/README.md](mt/dist/README.md) 与 [mt/dist/stellaris_mt.ini.example](mt/dist/stellaris_mt.ini.example)。）*

---

## 架构总览

### Stellaris v4.6.2 "Corona Borealis"（`9281`）— 16 个顶层模块（含 25 个优化子模块 · 205 个经过签名验证的位点，Windows x64）

| 优化阶段 | 包含模块 | 核心优化技术 |
|---|---|---|
| **Stage 3A — 核心运行时** | `opt_distmatrix`、`opt_allocator`、`opt_scheduler` | 16 线程并行 CSR Dijkstra 银河距离矩阵（读档提速 `11.6×`）；Microsoft `mimalloc` v2.2.7 按需提交 + `MEM_DECOMMIT` 内存分配器（相对 `v1.1.x` 预提交策略及前中期存档节省 `4–6 GB` 虚拟内存提交量、物理峰值降 `2.2 GB`）；Clausewitz `WakeFix` + 无锁 `TaskSlab` + 5 处 TTAS 自旋锁补丁 + Zen `PAUSE` 调优 + X3D / 双 CCD / Intel 大小核自动拓扑分流。 |
| **Stage 3B — 核心模拟重构** | `opt_ai`、`opt_daily`、`opt_micro` | `<220 KB` L2 驻留正/反向稀疏 CSR + 双向 4 叉堆 Dijkstra / 层次 BFS + 8 槽位可续跑源/汇缓存（彻底取消 `512` 传送门上限）、LPT 国家负载调度 + `tpt=1` 主线程防卡死保护 + 外交 TLS 竞争修复；星区 BFS 与并行舰船重算 + AVX2 修正项扫描 + 星系通行缓存 + 并行 `CountryFocus`；并行 `ShipMicroSerial` + 精确 157,081 项 `Sin` 查找表 + 零拷贝舰船批处理。 |
| **Stage 4 — 深度多线程并行** | `opt_s4_daily`、`opt_s4_micro`、`opt_s4_ai` | 并行 `any_relation`、空桶修正项跳过、传感器/视野与星区缓存、AVX2 舰船回复计算；8 线程 `FleetMove`（静止舰队零写入跳过）、并行 `Aura` 光环 + Murmur3 差分、O(1) 计数器 PRNG、战斗与舰载机快速路径；工作线程哨兵自旋风暴修复、可续跑寻路、舰队排序去重、`NPlanetJobs` 哈希缓存、迭代式 `CTrigger` 语法树求值器 + `.rdata` `CCompositeTrigger::CheckSynchronized` 悬垂子触发器自愈保护。 |
| **Stage 5 — 日结算融合与零缓存抖动** | `opt_s5_daily` | 空 `DelayedEvents` O(1) 跳过与死代码消除；`S5A7` `double` ABI 精度 `MidTickRender` 预门控与 `S5A8` 每 64 支舰队 `DailyUpdateSerial` 日内渲染检查点；三合一融合 `CalcRegenAll` / `CalcPower` + HSA 继承缓存（`16384` 槽位 TLS 查找表）；`FleetPar` LPT 调度 + `ShipRecalc` 纪元去重；零 RFO 缓存行争用的 `CModifier` 合并/克隆 + 叶节点 `MarkDirty` 跳过；稀疏增量 `CloakDetect` 与 Pass2/Pass4 重构。 |
| **Stage 6 & 6.5 — 2D GUI 与交互流畅度** | `opt_s6_render` | `S6R1v4` 自适应父容器巨型列表镜像（8 线程并行可见性预扫描，命中率 99.6–99.99%，免疫 HUD 抖动）；零分配 `CullIcons`；`S6R3` 8 线程并行 17.6 万控件 `HandleInput` 预过滤（完整保留快进与日内悬停 Tooltip / 聚焦状态）；`S6R6` `O(N)` 切入星系图标压缩（`~80 ms -> ~15 µs`）+ 67% 屏外视口剔除；`S6R4` 缓存 `GetDoubleClickTime`；`S6R7` 平滑缩放/平移/进星系 `16 ms` 帧预算；`S6R5` 智能 30Hz 银河极速推演节流 + 零系统调用最小化渲染跳过。 |
| **Stage 7 — 月结算、内政 AI 与人口修正** | `opt_s7_monthly`（+4 子模块）、`opt_s7_interior`、`opt_s7_popmod` | O(1) 物种去重、`CPopGroup` 平坦哈希、128 位思潮驻留、防御部队快速跳过 + 1024 位位集、两阶段 OCC 并行殖民地预计算、多源 CSR 边境距离表；O(N+E) 民用船可达性 BFS + 免 Tooltip 建筑预检；AVX2 256B `CModifier` 克隆与子节点快速释放。 |
| **Stage 8 — 惰性人口修正树与日结算门控** | `opt_s8_daily`（+4 子模块） | 按需惰性构建 `CPopGroup` Tooltip `m_Children` 子节点与叶节点跳过；`CFleet::DailyUpdateSerial` / `CAutoFleetOrder` 快速门控；`CPopGroup::DailyUpdateSerial` & `PrePass2` 快速路径；`CCosmicStormManager` 与视野 Pass 6 加速。 |
| **Stage 9 — 大规模舰队决战与 3D 海战渲染** | `opt_s9_combat`（`S9A`–`S9D`） | Phase-4 同阵营 `SCombatTargetCache` 原型去重（`93.75%` 命中）+ `98.78%` 射程记忆化 + `8T` 并行主目标评分；`<512 KB` L2 驻留 64B `ShipTargetHotEntry` 热表 + `99.96%` 武器画像缓存；`_mul128` 128 位定点伤害核 + 单遍 AVX2 8 路多 ID 修正扫描；同 sub-tick 冻结坐标重复 `MidTickRender` 去重 + `O(N)` 尾迹与护盾受击特效紧缩（6,302 船决战 **银河视角提速 `4.51×` / 星系内 3D 视角提速 `2.01×`**）。 |

### Stellaris v3.14.1592653 "Circinus"（`b9c5`）— 9 个优化模块 · 102 个已验证位点（`mt/src/v314/`，Windows x64）

| 包含模块（`mt/src/v314/`） | 4.0 前引擎专属核心优化 |
|---|---|
| `opt_v314_allocator`、`opt_v314_distmatrix`、`opt_v314_scheduler`、`opt_v314_fastmath` | `mimalloc` v2.2.7 静态 UCRT 内存接管；16 线程 CSR 银河距离矩阵（`79–88×` 提速）；无锁 Vyukov MPMC `ShortTask` 队列替代 4.0 前双全局互斥锁池 + 无锁 `CTask` 回收池 + 7 处 TTAS 补丁 + 对称双 CCD 跨核调度；精确 `Sin`/`Cos` 查找表与 O(1) 计数器 PRNG。 |
| `opt_v314_ai`、`opt_v314_daily`、`opt_v314_micro` | L2 稀疏 CSR + 双向/可续跑 Dijkstra（覆盖包括 `NoRelayHops` 在内的全部 4 个传送门距离查询）、`/GA` 槽位 0 PE `.tls` 外交缓存传播、990 虚表迭代式 `CTrigger` AST + UAF 清洗器；消除 `CModifierNode` 4 万次互斥锁争用（阻塞降 `26.5×`，`MergeParent` 100% 消除）、稀疏句柄安全 `SectorHopBFS`、并行 `CShip::RecalculateStats`、持久 8 线程 5 阶段 `FleetMove` / `Aura` / `CShipSection`。 |
| `opt_v314_pops_trade`、`opt_v314_render` | **v3.14 独占优化**：加速 4.0 前独立 `CPop` / `CJobType` 岗位空位与权重去重 + AVX2 住房与政治权力计算，物理恒星基地 `CTradeRouteManager` 有界保护范围 BFS（80%+ 零范围快速跳过）与贸易路径寻路；Stage 6/6.5 巨型列表镜像、8 线程悬停不闪烁输入预过滤、`O(N)` `GalIcons` 与智能快进渲染节流全套移植。 |

---

## 工作原理、为什么有效与正确性保障（How It Works & Why It Works & Correctness）

### 1. 工作原理（How It Works —— 零文件修改的运行时透明挂载）

- **零侵入动态加载与二进制指纹门控**：在 Windows x64 下利用系统标准 DLL 搜索顺序自动加载 `version.dll`，并将全部 `17/17` 个导出函数与序号无损转发至 `C:\Windows\System32\version.dll`（macOS Apple Silicon `arm64` 下通过 `DYLD_INSERT_LIBRARIES` 挂载 `libstellaris_mt.dylib`，仅针对 `v4.6.2`）。在分配近址可执行跳板页或触碰任何 `.text` 代码前，`mts::detect_stellaris_target` 会首先校验主程序精确指纹（Windows PE `TimeDateStamp` + `SizeOfImage`；macOS Mach-O `LC_UUID`），遇到未适配版本或外部工具直接 **`0` Hook 安全直通**。
- **`.pdata` 边界对齐的 12 字节特征校验与自定义 ABI 跳板**：每一处 Hook（`mts::mts_install_detour`）与机器码补丁（`mts::mts_apply_code_patch`）在写入前均强制比对至少 **12 字节**的预期机器码，自动拒绝被盗指令中含有短相对跳转（`70..7F`、`EB`、`E0..E3`）或 `ret` 的不安全位点，并通过定制 MASM64 / ARM64 裸函数跳板完整保护非标寄存器与 `XMM` 向量现场。
- **按需提交内存分配器与动态 TLS**：底层接管 UCRT 堆函数至定制版 Microsoft `mimalloc` v2.2.7（64 KiB 按需提交切片 + 真实 `MEM_DECOMMIT` + FLS 线程退出孤儿段即时回收，相对 `v1.1.x` 预提交 32 MiB 段策略及存档前中期/后期实测节省 `3.8–6.0 GB` 虚拟内存提交量）；工作线程临时缓冲统一采用动态 TLS（`TlsAlloc` / `pthread_key_t`），将静态 PE `.tls` 严格压在 `5 KB` 以内（彻底规避 Windows 64 槽位静态 TLS 上限），并显式将 Clausewitz 引擎的 `/GA` 槽位 0 TLS 指针传播至自定义工作线程池。

### 2. 为什么有效（Why It Works —— 直击 Clausewitz 引擎后期三大根源瓶颈）

1. **指针追逐式航道/传送门图与 $O(G^3)$ 复杂度爆炸 $\rightarrow$ L1/L2 缓存驻留稀疏 CSR 图（`<50–320 KB`）**：
   - 在 `2.5×` 高密度航道（`25,644` 条有向边）叠加 `1,200+` 座超空间中继器与星门的真实大后期银河中，原版 `RecalcCachedData` 与 AI 舰队寻路需要反复在主存中随机追逐离散的 `CGalacticObject` / `CBypass` 堆指针（而 `v1.0.0` 早期的稠密 $O(N \cdot G)$ 传送门表在节点数突破 `512` 后会触发回退并产生数 GB 提交内存抖动）。
   - `v1.2.0` 将全图航道与激活传送节点压缩进 **`48.8 KB`（1,000 星）至 `320.1 KB`（5,000 星）的正/反向稀疏 CSR 图**（构建仅需 `0.20–1.31 ms`，完整常驻 CPU L1/L2 缓存），配合双向 4 叉堆 Dijkstra / 层次 BFS 与 8 槽位可续跑源/汇缓存，使 5,000 星读档 `RecalcCachedData` **相比原版提速 `40.1×`**（`219.34 秒 -> 5.47 秒`）、**相比 `v1.0.0` 提速 `205.4×`**，且彻底无传送门数量上限。
2. **主线程串行单核瓶颈、全局互斥锁风暴与跨核缓存行争用（RFO） $\rightarrow$ 拓扑感知 LPT 无锁并行与零写入热表**：
   - 原版将 `DailyUpdateSerial`、`CPopGroup` 修正树、`UpdateAI` 及 `CCombat` 第四阶段武器索敌的大量核心循环串行压在单核上，而并行任务又频繁阻塞在 `CModifierNode` 互斥锁、粒度 1 的 `CPdxTaskPool` 唤醒风暴以及跨核缓存行独占写失效（Read-For-Ownership）上。
   - `stellaris_mt` 用无锁任务板 / Vyukov MPMC 队列与 Zen 调优 TTAS `PAUSE` 退避替换热点锁，按 **最长处理时间优先（LPT）** 将国家、舰队与殖民地分发到硬件拓扑感知线程池（自动适配 AMD 3D V-Cache 单/双 CCD、对称双 CCD、Intel 大小核 `CpuSets` 与 Apple Silicon P/E QoS），并将高频查询转为只读纪元快照表（如 `<512 KB` 64B 对齐的 `ShipTargetHotEntry` 海战索敌表、按需惰性构建的 `CPopGroup` Tooltip 子树、迭代式 `CTrigger` 语法树），实现**跨核零共享写争用**。
3. **同 sub-tick 冻结坐标重复渲染与 $O(N^2)$ UI/特效数组搬移 $\rightarrow$ 日内帧去重与 $O(N)$ 单遍紧缩**：
   - Clausewitz 引擎按 `1 天 = 10 个 sub-tick` 推进模拟；在 `ticks_per_turn=1` 下，同个 sub-tick 内舰船三维坐标尚未步进时仍会重复触发 `MidTickRender` 与 17.6 万控件的 `CGui::HandleInput` 遍历，且 6,300 船混战的尾迹、护盾受击特效与进星系图标采用 $O(N^2)$ 的 `RemoveAt(0)` 头部移位删除。
   - `stellaris_mt` 自动消除同 sub-tick 冻结坐标下的冗余 `MidTickRender`（一旦检测到任何鼠标移动、滚轮缩放、按键或镜头变化，瞬间零延迟恢复 60–240 FPS 原生满帧），以 8 线程并行镜像巨型 2D UI 容器（命中率 `99.6%+`），并用单遍双指针 $O(N)$ 紧缩替换所有 $O(N^2)$ 特效与图标移位。

### 3. 正确性与位级确定性保障（Correctness —— 零规则阉割与四层验证门禁）

- **100% 算子数学等价（不删人口、不降 AI 智商、不改校验和）**：所有优化均严格保持与原版一致的定点运算（`_mul128` 128 位 `CPdxFixedPoint` 64.64 精确乘除）、最短路图语义、触发器求值与伪随机数序列；联机/铁人校验和（`9281` / `b9c5`）及磁盘存档格式 **100% 原封不动**。
- **确定性并行归约**：多线程工作阶段仅读取不可变快照并写入线程私有或实体独立槽位，所有有状态副作用（随机数抽取、伤害结算、舰队排序、殖民地修正）均按规范实体 ID 顺序确定性提交，杜绝线程调度顺序改变游戏结果。
- **跨系统、跨架构实机联机验证**：**已通过 Windows `x64`（AVX2）<-> macOS Apple Silicon `arm64`（NEON）跨操作系统、跨指令集架构开启 `-deepsyncscan` 的双端实机联机多月零 OOS 验证**。
- **四层硬核验证体系**：
  1. **静态反汇编与二进制契约审计**：`mt/verify_all.py` 与 `mt/verify_macos.py` 基于 Capstone 对全部 **205 个** v4.6.2 x64 验证位点（16 个顶层模块 / 25 个优化子模块）、**102 个** v3.14 x64 验证位点（9 个模块）和 **75 个** macOS ARM64 验证位点（6 个模块）做指令级审计——强制 **`0` 地址重叠**、静态 PE `.tls` `< 5 KB`、Windows 导入表严格限定于 `KERNEL32 / USER32 / ADVAPI32` 且完整转发 `17/17` 个 `version.dll` 导出符号。
  2. **35 套 Windows + 6 套 macOS C++20 自动化单元测试**：通过 CTest 与隔离测试矩阵逐模块覆盖 Win64/ARM64 寄存器保护、`.rdata` 虚表悬垂触发器自愈、内存精确归因诊断、数值溢出边界与随机差分模糊测试。
  3. **1.5 亿+ 次实机运行时影子对拍（`MTS_*_VERIFY=1`）**：在真实游戏进程内同时执行优化快路径与原版函数并逐位比对返回值——在 10 个大型 Mod 同开的 100 年实机演化中累计通过 **`149,704,259` 次检查**，v4.6.2 实机与 6,302 舰大会战通过 **`3,846,550 + 15,011+` 次检查**，v3.14 全部 9 模块通过 **`4,812,611` 次检查**，全程 **`0` 偏差**。
  4. **30 天固定种子 `debug_dumpgamestate` 逐字节 SHA-256 一致性**：两大适配引擎在 `-rng_seed=42` 下的 30 天短窗未压缩全量游戏状态转储均与原版**逐字节 100% 一致**（**v4.6.2**：`9,529,518 字节`，`0` 差异；**v4.6.1**：`9,660,596 字节`，`674,562 / 674,562` 行，`0` 差异；**v3.14.1592653**：`11,859,109 字节`，`random_count` 差值 `0`，SHA-256 完全相同）。*（注：跨多年的超长周期或不同帧率节奏下，群星原版基于真实挂钟时间的 AI 预算计时器在两次连续纯原版运行间本身也会产生自然分叉。）*

---

## 从源码编译 (Windows x64)

编译环境要求：**Visual Studio 2022**（使用 C++ 的桌面开发 / MSVC x64 + MASM64 `ml64.exe`；Visual Studio 已内置 **CMake 3.21+ 与 Ninja**）。

### 方式一：CMake + Ninja + CTest（推荐：支持增量构建与单套测试目标）

在仓库根目录使用 **VS 2022 x64 Native Tools 命令提示符 / Developer PowerShell** 执行：

```powershell
cmake --preset windows-release
cmake --build --preset windows-release --parallel
ctest --preset windows-release --output-on-failure --no-tests=error
cmake --install build/cmake/windows-release --prefix build/cmake/windows-release/stage
```

安装目录 `build\cmake\windows-release\stage\` 下即生成可直接放入游戏根目录的 `version.dll` 与 `stellaris_mt.ini`（同时生成 `build\cmake\windows-release\tools\rip_profiler.exe` 与 35 套 `tests\test_*.exe`）。

### 方式二：传统一键脚本 `build.bat`

```bat
build.bat
```

生成 `build\version.dll` 与 `build\stellaris_mt.ini`、`mt\build\stellaris_mt.dll`、`mt\build\rip_profiler.exe` 以及 `mt\build\test_*.exe`（35 组 C++20 单元测试套件）。

运行全部 35 套带超时保护的 Windows 单元测试矩阵与双版本静态二进制审计：

```powershell
powershell -ExecutionPolicy Bypass -File .github\Scripts\run_windows_test_matrix.ps1 -VerifyRootBuildOutput
powershell -ExecutionPolicy Bypass -File .github\Scripts\verify_static.ps1
```

### 安装或从源码编译（macOS Apple Silicon `arm64` —— 仅针对 Stellaris v4.6.2 `9281`）

> **版本范围说明**：macOS Apple Silicon（`arm64`）预编译包（`stellaris_mt_v462_macos_arm64.zip` / `libstellaris_mt.dylib`）**仅针对并支持 Stellaris v4.6.2（校验和 `9281`，Mach-O `LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2`）**，不支持 v3.14 及 Intel Mac。

- **预编译包直接安装（无需安装 Xcode）**：从 [**GitHub Releases**](https://github.com/tom63001/TrueMultiThreadingStellaris/releases/latest) 下载 **`stellaris_mt_v462_macos_arm64.zip`** 并解压，在解压目录打开终端执行：
  ```bash
  xattr -cr . && bash ./install_macos.sh
  ```
- **从源码编译**（Apple Silicon Mac + Xcode Command Line Tools `clang++`，支持 CMake+Ninja 或独立脚本）：
  ```bash
  # 方式一：CMake + Ninja + CTest
  cmake --preset macos-arm64-release
  cmake --build --preset macos-arm64-release --parallel
  ctest --preset macos-arm64-release --output-on-failure --no-tests=error

  # 方式二：独立构建与一键部署脚本
  bash mt/build_macos.sh --test     # 编译 mt/build_macos/libstellaris_mt.dylib 并运行全部 6 套 arm64 测试
  bash mt/dist/install_macos.sh     # 一键部署 libstellaris_mt.dylib + stellaris_mt.ini 并生成免重签启动脚本
  ```

---

## 供应链安全与二进制来源校验

每个正式候选发布包在上线前均经过自动化供应链安全门禁校验（`.github/workflows/ci.yml` 与 `.github/workflows/release.yml`）：

1. **第三方源码哈希锁定**：`security/dependencies.lock.json` 对静态编译进 `version.dll` 的 `microsoft/mimalloc`（`v2.2.7`，上游提交 `6a53d72d46a1`）全部 63 个跟踪文件锁定 LF 归一化 SHA-256 与 Git Blob OID，任何未授权字节改动在构建前即被拦截。
2. **双引擎恶意软件扫描**：对候选 `.zip` 压缩包与经路径安全提取的二进制/脚本同时执行 **Microsoft Defender**（`scan_defender.ps1`，核查病毒库时效、时间窗威胁记录与扫描前后 SHA-256 一致性）与 **ClamAV**（`verify_security_scans.py`）扫描。
3. **分平台 CycloneDX 1.5 SBOM 与已知漏洞门禁**：每次发布均独立附带 `sbom-win64.cdx.json`、`sbom-macos-arm64.cdx.json`（显式包含静态链接的 `mimalloc` PURL/CPE 与根二进制哈希）及脱敏安全报告 `security-report-win64.json`、`security-report-macos-arm64.json`，经 **Grype** + **`pip-audit`** 阻断高危漏洞并由 `security-rescan.yml` 每周用新漏洞库复扫。
4. **单文件与压缩包双重构建来源证明（Attestation）**：Release 同时为 `.zip` 压缩包**以及解压后的独立 `version.dll` 与 `libstellaris_mt.dylib`** 签发 GitHub 构建来源证明，你可随时在游戏目录下通过 [GitHub CLI](https://cli.github.com/) 一键核验文件是否由官方受保护流水线构建且未被篡改：

```powershell
# 既可校验下载的压缩包，也可随时直接校验游戏根目录里已解压保留的二进制文件：
gh attestation verify stellaris_mt_universal_win64.zip --repo tom63001/TrueMultiThreadingStellaris
gh attestation verify version.dll --repo tom63001/TrueMultiThreadingStellaris
gh attestation verify libstellaris_mt.dylib --repo tom63001/TrueMultiThreadingStellaris
```

5. **代码签名与隐私策略（Code Signing & Privacy Policy）**：详见 [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md)，说明 Windows Authenticode 代码签名治理（由 [SignPath.io](https://signpath.io/) 提供免费代码签名服务、由 [SignPath Foundation](https://signpath.org/) 颁发证书，并经 `verify_authenticode_equivalence.py` 强制签名后 PE64 逐字节等价校验）以及纯离线零联网、零遥测的严格隐私承诺。

---

## 开源协议与第三方声明

本项目基于 [MIT License](LICENSE) 开源发布。第三方组件声明（Microsoft `mimalloc`，MIT 协议）详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
