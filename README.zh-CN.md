# 群星（Stellaris）多线程性能优化插件（`stellaris_mt`）

[![Build & Test](https://github.com/tom63001/TrueMultiThreadingStellaris/actions/workflows/ci.yml/badge.svg)](https://github.com/tom63001/TrueMultiThreadingStellaris/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tom63001/TrueMultiThreadingStellaris?label=Release&color=brightgreen)](https://github.com/tom63001/TrueMultiThreadingStellaris/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

面向 **Windows x64** 下 **Stellaris《群星》v4.6.2 "Corona Borealis"（校验和 `9281`）** 与 **v3.14.1592653 "Circinus"（校验和 `b9c5`）** 的即插即用、单文件双版本通用原生 C++20 运行时性能与多线程优化插件（`version.dll` + `stellaris_mt.ini`），同时提供原生 **macOS Apple Silicon（`arm64`）** 源码移植支持（`libstellaris_mt.dylib`，**仅针对 Stellaris v4.6.2 `9281`**）——**不阉割人口、不砍 AI、不改动任何游戏规则与校验和（`9281` / `b9c5` 不变）**，全算子经 **1.5 亿+ 次实时影测 0 偏差与 30 天短窗 SHA-256 存档逐字节一致性验证**。

> [!IMPORTANT]
> **平台与游戏版本适配范围（`v1.2.0`）**：
> - **Windows x64（`stellaris_mt_universal_win64.zip` -> `version.dll` + `stellaris_mt.ini`）**：单文件通用支持 **Stellaris v4.6.2（`9281`）**（20 个模块、205 个已验证位点）与 **Stellaris v3.14.1592653（`b9c5`）**（9 个模块、102 个已验证位点）。
> - **macOS Apple Silicon `arm64`（`stellaris_mt_v462_macos_arm64.zip` -> `libstellaris_mt.dylib`）**：**仅针对并支持 Stellaris v4.6.2（`9281`）**（校验 Mach-O `LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2`，6 个模块、75 个 ARM64 位点）。**macOS 端不支持 v3.14 及 Intel Mac**（遇到未适配二进制自动 0 Hook 安全直通）。

> [!NOTE]
> **免责声明**：本项目为**非官方、免费、非商业、开源**的性能研究与底层优化项目，**与 Paradox Interactive 无任何隶属、背书或官方支持关系**。项目**不包含任何** Paradox 游戏资源，不解锁 DLC，不绕过 DRM，也不修改磁盘上的任何游戏原始文件。所有 Hook 与补丁在安装前均执行严格的 x64 机器码特征校验，在不支持的游戏版本上会自动安全跳过，不会强行写入内存。

---

## 实测 A/B 基准数据亮点

测试平台：**AMD Ryzen 7 5800X3D（8 核 16 线程，96 MB 3D V-Cache）** + **RTX 4080**：

### 1. 5,000 星河实机渲染 A/B 对比 — Stellaris v4.6.2（`9281`，2300 年）

原生 Stellaris **v4.6.2（`9281`）**，5,000 星大银河（`4,971` 个星系、`53,296` 颗行星、`35` 个初始帝国 / `177` 个国家实体、`596` 个殖民地、`15,090` 支舰队、`21,494` 艘舰船、`95` 座巨构建筑），由 `2200 -> 2300` 年自然演化，实测 `2300.01.01 -> 2301.01.02`（`360 天`），`ticks_per_turn=1` 开启真实可见 D3D11 窗口渲染（`1260×1080`）：

| 指标（`2300.01.01 -> 2301.01.02`，`360 天`，`tpt=1`） | 原版 v4.6.2 | 全量 MT（Stage 3A–6.5，智能 30Hz） | 加速比 |
|---|---:|---:|---:|
| **读档耗时** | `483.42 秒`（`8 分 03 秒`） | **`41.61 秒`** | **`11.62×` 提速** |
| **1 年实机模拟（`360 天`，`tpt=1`）** | `371.70 秒`（`6 分 11.7 秒`） | **`111.68 秒`（`1 分 51.7 秒`）** | **`3.33×` 提速** |
| **平均每天耗时** | `1,032.5 ms/天` | **`310.2 ms/天`** | **`3.33×` 吞吐** |

- **长时运行稳定性（v4.6.2）**：5,000 星银河连续 80 年不间断演化（`2220 -> 2300`，耗时 `65 分钟`，`50.5 亿` 次 `mimalloc` 内存分配）全程 **`0` 崩溃**，物理内存占用平稳封顶 **`PeakWS = 5,268 MB`**（含 Stage 6 `S6R5b` 周期性 D3D11/Gfx 资源回收保底修复）。
- **`v1.2.0` Stage 9 6,302 船大规模星系决战实测（v4.6.2 `9281`，`1920×1080` 前台可见渲染，`tpt=1`，10 天）**：
  - **银河全图视角（`sys=-1`，后台 `sys=125` 爆发 6,302 船混战）**：原版 `73.53 秒`（`7.35 秒/天`）-> `v1.1.0` `54.36 秒` -> **`v1.2.0` `16.30 秒`（`1.63 秒/天`）** —— **相比原版提速 `4.51×`**（比 `v1.1.0` 再快 **`3.33×`**）。
  - **星系内 3D 观战视角（`sys=125`，6,302 艘战舰 + ~6,400 枚导弹同屏）**：原版 `142.67 秒`（`14.27 秒/天`）-> `v1.1.0` `107.85 秒` -> **`v1.2.0` `71.00 秒`（`7.10 秒/天`）** —— **相比原版提速 `2.01×`**（比 `v1.1.0` 再快 **`1.52×`**），`15,011+` 次实机影子校验 **`0` 差异**。
- **L2 驻留稀疏 CSR + 双向 / 可续跑 Dijkstra（`opt_ai`）**：彻底淘汰 `O(K^3)` Floyd-Warshall、`O(N^2)` 全局传送门表和 `512` 传送门上限，改用 `<220 KB` L2 缓存驻留的正/反向稀疏 CSR + 双向 4 叉堆 Dijkstra / 层次 BFS + 8 槽位可续跑源/汇缓存——在 920 座超空间中继器后期大银河上相比 `v1.0.0` 实现 **`RecalcCachedData` 读档提速 `10.49×`**、**模拟提速 `+22.4%`**，5,000 星内存再降 **`120 MB`** 且 **`0` 回退**。

### 2. 超大后期 5,000 星银河 — Stellaris v4.6.1（`25d2`，2700 年）

Stellaris **v4.6.1（`25d2`）**，`-rng_seed=42`，5,000 星大后期存档（2700 年，`53,678` 艘舰船、`7,282` 支舰队、`36` 场活跃战争）：

| 配置方案 | 读档耗时 | 1 年模拟（`360 天`） | 相对原版 `tpt=1` 加速比 |
|---|---:|---:|---:|
| 原版（`tpt=1`，实机渲染） | `492.2 s` | `547.11 s` | `1.00×` |
| 原版（`tpt=10`，纯模拟） | `520.5 s` | `394.38 s` | `1.39×` |
| **全量 MT Stage 3A–5（`tpt=10`，纯模拟）** | **`52.4 s`（`9.9×`）** | **`120.65 s`** | **`4.53×`**（相对 `tpt=10` 为 `3.27×`） |
| **全量 MT Stage 3A–6.5（`tpt=1`，实机 D3D11 + 智能 30Hz）** | **`~50 s`（`~10×`）** | **`~126 s`** *（按 40 天速率折算）* | **`~4.34×`**（实机可流畅游玩！） |
| **全量 MT Stage 3A–6.5（`tpt=1`，实机 D3D11 + 智能 15Hz）** | **`~50 s`（`~10×`）** | **`~118 s`** *（按 40 天速率折算）* | **`~4.63×`**（实机可流畅游玩！） |

- **各子阶段加速（5,000 星 2700 年）**：读档银河距离矩阵 **`~10×`**、`UpdateAI` **`10.61×`**、`WaitGroup::Wait` 线程屏障等待 **`4.32×`**、`DailyUpdate` 日结算 **`2.89×`**、操作系统缺页中断 **`-12.7×`**；无锁帧纯 2D/UI 渲染耗时 **`-17.7%`**（`10.19 s -> 8.38 s`），智能 30Hz 渲染耗时 **`-51.7%`**（`10.19 s -> 4.93 s`）。

### 3. 真实 100 年重度 Mod 局实测 — Stellaris v4.6.1（`25d2`，10 个 Mod 同开）

Stellaris **v4.6.1（`25d2`）**，`-rng_seed=42`，`2200 -> 2300` 年，1080p 可见窗口实机渲染（`tpt=1`），同时开启 10 个重度 v4.6+ 创意工坊 Mod（**Gigastructural Engineering 4.6**、**NSC3**、**UI Overhaul Dynamic**、**Dark Blue UI Remake + Patch**、**Core Framework of Kasako**、**Better Performance & Utilities**、**31 Tradition + 32 AP Slots**、**Universal Game Rules Patch**、**Beautiful Universe v2.0**；`medium` 600 星银河，12 个帝国）：

| 指标（`2200.01.01 -> 2300.01.02`，36,000 天） | 原版 + 10 个 Mod | 全量 MT（Stage 3A–6.5，30Hz）+ 10 个 Mod | 提升幅度 |
|---|---:|---:|---:|
| **100 年模拟总耗时** | `49.03 分钟`（`2,941.8 s`） | **`30.75 分钟`（`1,845.1 s`）** | **`1.59×`（节省 `18.3 分钟`）** |
| **平均推进速度** | `81.72 ms/天`（`2.04 年/分钟`） | **`51.25 ms/天`（`3.25 年/分钟`）** | **`+59.4%`** |
| **模拟有效 CPU 核数** | `2.93 核` | **`4.55 核`** | **`+55.1%` 多核扩展** |
| **物理内存峰值（`PeakWS`）** | `8,384 MB` | **`6,195 MB`** | **`-2.19 GB`（`-26.1%`）** |
| **操作系统缺页中断次数** | `4,542,792` | **`2,579,394`** | **`-43.2%`** |
| **稳定性与错误统计** | `0` 崩溃（`12,267` 条 Mod 日志） | **`0` 崩溃**（18.3 亿次内存分配，112 亿次触发器） | **100% 零崩溃** |

### 4. Stellaris v3.14.1592653 "Circinus"（`b9c5`）— 2,500 星与 1,000 星后期大银河 A/B 实测

原生 Stellaris **v3.14.1592653（`b9c5`）**（`v1.1.0` 通用版 `version.dll`，9 个 v3.14 优化模块，`2450 -> 2451` 年后期银河存档实测）：

| 实测场景（`360 天` / 读档） | 原版 v3.14 | 全量 MT v1.1.0（9 个模块） | 提升幅度 |
|---|---:|---:|---:|
| **2,500 星纯读档**（`2,473` 星系、`2.58 万` 人口、`4.72 万` 舰船、`417` 贸易路线） | `77.61 秒` | **`37.80 秒`**（`DistMatrix 41.60 ms`） | **`2.05×` 读档提速** |
| **2,500 星 1 年实机模拟（`tpt=1`，智能 30Hz）** | `265.44 秒`（`737.3 ms/天`） | **`165.03 秒`（`458.4 ms/天`）** | **`1.61×` 提速**（**内存降 `930 MB`**、**内核 CPU 降 `3.90×`**） |
| **2,500 星 1 年纯模拟（`tpt=10`）** | `216.95 秒`（`602.6 ms/天`） | **`119.15 秒`（`331.0 ms/天`）** | **`1.82×` 提速**（**内核 CPU 降 `4.54×`**、**缺页中断降 `11.1×`**） |
| **1,000 星纯读档**（`980` 星系、`1.82 万` 人口、`4.17 万` 舰船） | `27.49 秒`（`DistMtx 602.4 ms`） | **`20.38 秒`**（`DistMtx` **`6.82 ms`**） | **`1.35×` 读档**（**距离矩阵提速 `88.3×`**） |
| **1,000 星 1 年模拟（`tpt=1`，最小化）** | `145.94 秒`（`405.4 ms/天`） | **`113.76 秒`（`316.0 ms/天`）** | **`1.28×` 提速**（内核 CPU 降 `1.79×`，内存降 `244 MB`） |

- **200 Hz 采样 X 光热点消除（v3.14 1,000 星）**：`CModifierNode` 工作线程互斥锁阻塞骤降 **`26.5×`**（`25,273 -> 953`，`MergeParent` 锁争用 `15,404 -> 0` **100% 消除**），`WaitGroup::Wait_SpinTail` 与粒度 1 任务风暴 **100% 消除**，`UpdateAI` 采样热点下降 **`3.44×`**，`CShipSection::MicroUpdate` 下降 **`39.6×`**，`DailyUpdate` 平均有效并行工作线程数提升 **`2.74×`**（`1.22 -> 3.34`）。

### 5. 严格正确性与确定性验证

- **逐字节 SHA-256 存档一致性**：两大适配版本的 30 天短窗测试存档未压缩 `debug_dumpgamestate` 输出均与原版**逐字节 100% 一致**（v4.6.2：`9,529,518 字节`，`0` 处差异，`3,846,550` 次实时影测 `0` 偏差；v4.6.1：`9,660,596 字节`，`674,562 / 674,562` 行，`0` 处差异；**v3.14.1592653：`11,859,109 字节`，`random_count` 差值 `0`，SHA-256 完全匹配**）。*（注：在跨多年的长周期运行或不同帧率节奏下，群星原版基于真实挂钟时间的 AI 预算机制本身就会在两次连续原版运行间产生自然分叉。）*
- **重度 Mod 与跨版本实时影测验证**：在同时开启全部 10 个 v4.6+ Mod 的情况下，全部 8 个运行时影子验证器（`MTS_*_VERIFY=1`）累计执行 **`149,704,259` 次实时对拍检查** -> **`0` 偏差**；在 v3.14 下全部 **9/9 优化模块**通过新档全开影测（`4,812,611` 次检查）-> **`0` 偏差**。
- **静态反汇编审计与单元测试**：v4.6.2 全部 **205 个已验证位点**（20 个模块）与 v3.14 全部 **102 个已验证位点**（9 个模块）均通过 Capstone x64 反汇编与指令特征审计（`mt/verify_all.py`：`0 error(s)`），**34/34 组 Windows C++20 单元测试**与 **6/6 组 macOS arm64 单元测试全部 PASS**；DLL 静态 `.tls` `< 5 KB/线程`，导入表严格限定在 `KERNEL32 / USER32 / ADVAPI32` 内，完整转发 `17/17` 个 `version.dll` 代理导出函数与序号。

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
> **16 GB 内存 + 重度 Mod（40+ 工坊 Mod）与虚拟内存诊断（`MTS_MEM_DIAG`）**：在挂载 40+ 个大型美化/内容 Mod 时，原版《群星》自身的 Windows 虚拟内存提交量（`Commit Charge` / `PrivateUsage`）就可达 `11–13 GB`（即使物理驻留 `WorkingSet` 仅 `~4–5 GB`）。现版 `opt_allocator` 默认已切换为按需提交（`eager_commit=0`）+ 真实反提交（`MEM_DECOMMIT`）+ 退出线程孤儿段即时回收（相比旧版预提交 32 MiB 段直降 `4–6 GB` 私有提交量），并在系统总提交率超过 `85%` 时自动触发紧急回收与告警。对于 **16 GB 物理内存 + 40+ Mod** 机器，建议同时：(1) 将 Windows 页面文件上限设为 **`>= 24–32 GB`**（若后台运行了 WSL2 / `vmmemWSL`，游戏前可执行 `wsl --shutdown` 释放数 GB 提交额度）；(2) 在 `stellaris_mt.ini` 中取消注释 **`[preset_low_memory_16gb]`（`MTS_LOW_MEM_MODE = 1`）**；(3) 需要排查内存分布时开启 **`MTS_MEM_DIAG = 1`**，即可在 `stellaris_mt.log` 中直接输出 `VirtualQuery` `MEM_COMMIT` 与各模块内存明细。
>
> 也支持自行从源码编译 `version.dll`，详见下方[从源码编译](#从源码编译-windows-x64)。

### 卸载方法
关闭游戏后，直接删除游戏根目录下的 `version.dll`、`stellaris_mt.ini`（以及 `stellaris_mt.log`、`stellaris_mt.ini.example`）即可**完全无痕还原**，本插件不会修改任何游戏本体文件或存档格式。

*（全部细粒度模块开关与排障说明，详见 [mt/dist/README.md](mt/dist/README.md) 与 [mt/dist/stellaris_mt.ini.example](mt/dist/stellaris_mt.ini.example)。）*

---

## 架构总览

### Stellaris v4.6.2 "Corona Borealis"（`9281`）— 20 个优化模块 · 205 个已验证位点（Windows x64）

| 优化阶段 | 包含模块 | 核心优化技术 |
|---|---|---|
| **Stage 3A — 核心运行时** | `opt_distmatrix`、`opt_allocator`、`opt_scheduler` | 16 线程并行 CSR Dijkstra 银河距离矩阵（读档提速 `11.6×`）；Microsoft `mimalloc` v2.2.7 按需提交 + `MEM_DECOMMIT` 内存分配器（直降 `4–6 GB` 虚拟内存提交量、物理峰值降 `2.2 GB`）；Clausewitz `WakeFix` + 无锁 `TaskSlab` + 5 处 TTAS 自旋锁补丁 + Zen `PAUSE` 调优 + X3D / 双 CCD / Intel 大小核自动拓扑分流。 |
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

## 从源码编译 (Windows x64)

编译环境要求：**Visual Studio 2022**（使用 C++ 的桌面开发 / MSVC x64 + MASM64 `ml64.exe`）。

直接在仓库根目录运行 `build.bat`：

```bat
build.bat
```

编译产物：
- `build\version.dll` 与 `build\stellaris_mt.ini`（已自动改好名，直接复制到 `stellaris.exe` 同级目录即可使用）
- `mt\build\stellaris_mt.dll` 与 `mt\build\version.dll`
- `mt\build\rip_profiler.exe`（支持 v4.6.2 与 v3.14 的多线程 x64 栈回溯采样性能分析器）
- `mt\build\test_*.exe`（34 组 C++20 单元测试套件，完整覆盖核心引擎、v4.6.2 Stage 3A–9 与 v3.14）

运行全部 34 套 Windows 单元测试与双版本静态二进制审计：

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
- **从源码编译**（Apple Silicon Mac + Xcode Command Line Tools `clang++`）：
  ```bash
  bash mt/build_macos.sh --test     # 编译 mt/build_macos/libstellaris_mt.dylib 并运行全部 6 套 arm64 测试
  bash mt/dist/install_macos.sh     # 一键部署 libstellaris_mt.dylib + stellaris_mt.ini 并生成免重签启动脚本
  ```

---

## 开源协议与第三方声明

本项目基于 [MIT License](LICENSE) 开源发布。第三方组件声明（Microsoft `mimalloc`，MIT 协议）详见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
