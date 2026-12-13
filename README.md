# Stellaris Multi-Thread Optimizer (`stellaris_mt`)

[![Build & Test](https://github.com/tom63001/TrueMultiThreadingStellaris/actions/workflows/ci.yml/badge.svg)](https://github.com/tom63001/TrueMultiThreadingStellaris/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tom63001/TrueMultiThreadingStellaris?label=Release&color=brightgreen)](https://github.com/tom63001/TrueMultiThreadingStellaris/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

Plug-and-play universal single-binary C++20 runtime performance & multi-threading optimizer for **Stellaris v4.6.2 "Corona Borealis" (checksum `9281`)** and **Stellaris v3.14.1592653 "Circinus" (checksum `b9c5`)** on **Windows x64** (`version.dll` + `stellaris_mt.ini`), plus a native **macOS Apple Silicon (`arm64`)** Mach-O source port (`libstellaris_mt.dylib`, **exclusively for Stellaris v4.6.2 `9281`**) — zero gameplay rule cuts, unchanged vanilla checksums (`9281` / `b9c5`), and **100% bit-exact operator equivalence verified by 150M+ live shadow checks & 30-day SHA-256 gamestate parity**.

> [!IMPORTANT]
> **Platform & Game-Version Support Matrix (`v1.2.0`)**:
> - **Windows x64 (`stellaris_mt_universal_win64.zip` -> `version.dll` + `stellaris_mt.ini`)**: Universal single binary supporting **both Stellaris v4.6.2 (`9281`)** (20 modules, 205 verified sites) **and Stellaris v3.14.1592653 (`b9c5`)** (9 modules, 102 verified sites).
> - **macOS Apple Silicon `arm64` (`stellaris_mt_v462_macos_arm64.zip` -> `libstellaris_mt.dylib`)**: **Exclusively targets Stellaris v4.6.2 (`9281`)** (`LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2`, 6 Apple Silicon modules, 75 ARM64 hooks). **Stellaris v3.14 and Intel x86_64 Macs are NOT supported on macOS** (unrecognized binaries pass through cleanly with `0` hooks).

> [!NOTE]
> **Disclaimer**: This is an **unofficial, free, non-commercial, open-source** research & performance optimization project. It is **not affiliated with, endorsed by, or supported by Paradox Interactive**. It contains **zero** Paradox game assets, does not unlock DLCs, does not bypass DRM, and modifies no game files on disk. Every hook enforces strict x64 machine-code signature checks and safely refuses to patch on unsupported game versions.

---

## Verified A/B Benchmark Highlights

Measured on **AMD Ryzen 7 5800X3D (8C/16T, 96 MB 3D V-Cache)** + **RTX 4080**:

### 1. Live 5,000-Star Galaxy A/B — Stellaris v4.6.2 (`9281`, Year 2300)

Native Stellaris **v4.6.2 (`9281`)**, 5,000-star galaxy (`4,971` star systems, `53,296` planets, `35` starting empires / `177` countries, `596` colonies, `15,090` fleets, `21,494` ships, `95` megastructures), naturally evolved `2200 -> 2300`, tested `2300.01.01 -> 2301.01.02` (`360d`) with `ticks_per_turn=1` and real visible D3D11 rendering (`1260×1080`):

| Metric (`2300.01.01 -> 2301.01.02`, `360d`, `tpt=1`) | Vanilla v4.6.2 | Full MT (Stage 3A–6.5, Smart 30Hz) | Speedup |
|---|---:|---:|---:|
| **Save Load** | `483.42 s` (`8m 03s`) | **`41.61 s`** | **`11.62×` faster** |
| **1-Year Live Sim (`360d`, `tpt=1`)** | `371.70 s` (`6m 11.7s`) | **`111.68 s` (`1m 51.7s`)** | **`3.33×` faster** |
| **Average Sim Speed** | `1,032.5 ms/day` | **`310.2 ms/day`** | **`3.33×` throughput** |

- **Long-Run Stability (v4.6.2)**: Continuous 80-year 5,000-star galaxy evolution (`2220 -> 2300`, `65 min`, `5.05B` `mimalloc` allocations) completed with **`0` crashes** and flat physical memory (**`PeakWS = 5,268 MB`**), including the Stage 6 `S6R5b` periodic D3D11/Gfx drain-floor fix.
- **`v1.2.0` Stage 9 Massive 6,302-Ship Fleet Battle A/B (v4.6.2 `9281`, `1920×1080` Foreground Visible, `tpt=1`, 10 Days)**:
  - **Galaxy View (`sys=-1`, 6,302 ships fighting in `sys=125`)**: `73.53 s` (`7.35 s/day` Vanilla) -> `54.36 s` (`v1.1.0`) -> **`16.30 s` (`1.63 s/day` `v1.2.0`)** — **`4.51×` faster than Vanilla** (**`3.33×` faster than `v1.1.0`**).
  - **Inside-System 3D Battle View (`sys=125`, 6,302 ships + ~6,400 missiles)**: `142.67 s` (`14.27 s/day` Vanilla) -> `107.85 s` (`v1.1.0`) -> **`71.00 s` (`7.10 s/day` `v1.2.0`)** — **`2.01×` faster than Vanilla** (**`1.52×` faster than `v1.1.0`**), `0` mismatches across `15,011+` live shadow checks.
- **L2-Resident Sparse CSR & Bidirectional / Resumable Dijkstra (`opt_ai`)**: Eliminates `O(K^3)` Floyd-Warshall, `O(N^2)` portal tables, and the `512`-portal cap in favor of `<220 KB` L2-resident Forward/Reverse Sparse CSR + Bidirectional 4-ary Heap Dijkstra / BFS + 8-slot Resumable Source/Sink Cache (**`10.49×` faster `RecalcCachedData` save-load** and **`+22.4%` faster simulation** vs `v1.0.0` on 920-hyper-relay late-game galaxies, `-120 MB` lower RAM on 5,000-star galaxies, `0` fallbacks).

### 2. Late-Game 5,000-Star Galaxy — Stellaris v4.6.1 (`25d2`, Year 2700)

Stellaris **v4.6.1 (`25d2`)**, `-rng_seed=42`, 5,000-star late-game galaxy (Year 2700, `53,678` ships, `7,282` fleets, `36` active wars):

| Configuration | Save Load | 1-Year Sim (`360d`) | Speedup vs Vanilla `tpt=1` |
|---|---:|---:|---:|
| Vanilla (`tpt=1`, live render) | `492.2 s` | `547.11 s` | `1.00×` |
| Vanilla (`tpt=10`, pure sim) | `520.5 s` | `394.38 s` | `1.39×` |
| **Full MT Stage 3A–5 (`tpt=10`, pure sim)** | **`52.4 s` (`9.9×`)** | **`120.65 s`** | **`4.53×`** (`3.27×` vs `tpt=10`) |
| **Full MT Stage 3A–6.5 (`tpt=1`, live D3D11 + Smart 30Hz)** | **`~50 s` (`~10×`)** | **`~126 s`** *(40d rate)* | **`~4.34×`** (live playable!) |
| **Full MT Stage 3A–6.5 (`tpt=1`, live D3D11 + Smart 15Hz)** | **`~50 s` (`~10×`)** | **`~118 s`** *(40d rate)* | **`~4.63×`** (live playable!) |

- **Sub-phase speedups (5,000-star Y2700)**: Save-load distance matrix **`~10×`**, `UpdateAI` **`10.61×`**, `WaitGroup::Wait` **`4.32×`**, `DailyUpdate` **`2.89×`**, OS page faults **`-12.7×`**, unthrottled pure 2D/UI render **`-17.7%`** (`10.19 s -> 8.38 s`), Smart 30Hz render **`-51.7%`** (`10.19 s -> 4.93 s`).

### 3. Real-World 100-Year Modded Playthrough — Stellaris v4.6.1 (`25d2`, 10 Mods)

Stellaris **v4.6.1 (`25d2`)**, `-rng_seed=42`, `2200 -> 2300`, 1080p visible window, `tpt=1`, with 10 heavy v4.6+ Steam Workshop mods active simultaneously (**Gigastructural Engineering 4.6**, **NSC3**, **UI Overhaul Dynamic**, **Dark Blue UI Remake + Patch**, **Core Framework of Kasako**, **Better Performance & Utilities**, **31 Tradition + 32 AP Slots**, **Universal Game Rules Patch**, **Beautiful Universe v2.0**; `medium` 600-star galaxy, 12 empires):

| Metric (`2200.01.01 -> 2300.01.02`, 36,000 days) | Vanilla + 10 Mods | Full MT (Stage 3A–6.5, 30Hz) + 10 Mods | Improvement |
|---|---:|---:|---:|
| **100-Year Sim Wall Time** | `49.03 min` (`2,941.8 s`) | **`30.75 min` (`1,845.1 s`)** | **`1.59×` (`-18.3 min` saved)** |
| **Average Throughput** | `81.72 ms/day` (`2.04 yr/min`) | **`51.25 ms/day` (`3.25 yr/min`)** | **`+59.4%`** |
| **Sim Effective CPU Cores** | `2.93 cores` | **`4.55 cores`** | **`+55.1%` multi-core scaling** |
| **Peak Physical RAM (`PeakWS`)** | `8,384 MB` | **`6,195 MB`** | **`-2.19 GB` (`-26.1%`)** |
| **OS Page Faults** | `4,542,792` | **`2,579,394`** | **`-43.2%`** |
| **Stability & Errors** | `0` crashes (`12,267` mod log lines) | **`0` crashes** (1.83B allocs, 11.2B triggers) | **100% crash-free** |

### 4. Stellaris v3.14.1592653 "Circinus" (`b9c5`) — 2,500-Star & 1,000-Star Late-Game A/B Benchmarks

Native Stellaris **v3.14.1592653 (`b9c5`)** (`v1.1.0` universal `version.dll`, 9 v3.14 modules, Year `2450 -> 2451` late-game galaxies):

| Scenario (`360d` / Save Load) | Vanilla v3.14 | Full MT v1.1.0 (9 Modules) | Improvement |
|---|---:|---:|---:|
| **2,500-Star Pure Save Load** (`2,473` stars, `25.8k` pops, `47.2k` ships, `417` trade routes) | `77.61 s` | **`37.80 s`** (`DistMatrix 41.60 ms`) | **`2.05×` faster load** |
| **2,500-Star 1-Yr Sim (`tpt=1`, Smart 30Hz)** | `265.44 s` (`737.3 ms/d`) | **`165.03 s` (`458.4 ms/d`)** | **`1.61×` faster** (**`-930 MB` RAM**, **`3.90×` less kernel CPU**) |
| **2,500-Star 1-Yr Pure Sim (`tpt=10`)** | `216.95 s` (`602.6 ms/d`) | **`119.15 s` (`331.0 ms/d`)** | **`1.82×` faster** (**`4.54×` less kernel CPU**, **`11.1×` fewer page faults**) |
| **1,000-Star Pure Save Load** (`980` stars, `18.2k` pops, `41.7k` ships) | `27.49 s` (`DistMtx 602.4 ms`) | **`20.38 s`** (`DistMtx` **`6.82 ms`**) | **`1.35×` load** (**`88.3×` faster DistMatrix**) |
| **1,000-Star 1-Yr Sim (`tpt=1`, minimized)** | `145.94 s` (`405.4 ms/d`) | **`113.76 s` (`316.0 ms/d`)** | **`1.28×` faster** (`1.79×` less kernel CPU, `-244 MB` RAM) |

- **200 Hz X-Ray Bottleneck Collapse (v3.14 1,000-Star)**: `CModifierNode` worker mutex stalls collapsed **`26.5×`** (`25,273 -> 953`, `MergeParent` `15,404 -> 0` eliminated `100%`), `WaitGroup::Wait_SpinTail` & grain-1 task storms eliminated **`100%`**, `UpdateAI` profiler samples dropped **`3.44×`**, `CShipSection::MicroUpdate` dropped **`39.6×`**, and `DailyUpdate` active worker parallelism rose **`2.74×`** (`1.22 -> 3.34` workers).

### 5. Hard Correctness & Determinism Verification

- **Bit-exact SHA-256 parity**: 30-day short-window test saves match Vanilla **byte-for-byte** in uncompressed `debug_dumpgamestate` across **both** supported engines (v4.6.2: `9,529,518 bytes`, `0` diffs, `3,846,550` live shadow checks `0` mismatches; v4.6.1: `9,660,596 bytes`, `674,562 / 674,562` lines, `0` diffs; **v3.14.1592653: `11,859,109 bytes`, `random_count` delta `0`, exact SHA-256 match**). *(Note: over long multi-year runs or different frame-rate cadences, Stellaris's stock wall-clock AI budget naturally diverges even between consecutive Vanilla runs.)*
- **Live Shadow Verification**: **`149,704,259` live shadow checks** across all 8 runtime verifiers (`MTS_*_VERIFY=1`) with all 10 v4.6+ mods enabled -> **`0` mismatches**; on v3.14, all **9/9 modules** passed new-game smoke shadow verification (`4,812,611` checks) with **`0` mismatches**.
- **Static & Unit Tests**: All **205 verified v4.6.2 sites** (20 modules) and **102 verified v3.14 sites** (9 modules) pass Capstone x64 disassembly & signature audit (`mt/verify_all.py`: `0 error(s)`), **34/34 Windows C++20 unit test suites** and **6/6 macOS arm64 unit test suites PASS**, static PE `.tls` stays under `5 KB/thread`, and DLL imports stay strictly within `KERNEL32 / USER32 / ADVAPI32` with `17/17` `version.dll` proxy exports.

---

## Quick Install & How to Use (No Mod Activation, Zero Launch Options)

### Step 1: Open Your Stellaris Game Folder
In your **Steam Library**, right-click **Stellaris** → **Manage** → **Browse local files** to open the root installation folder containing `stellaris.exe` (e.g. `...\SteamLibrary\steamapps\common\Stellaris\`).

### Step 2: Extract Directly Next to `stellaris.exe`
Download **`stellaris_mt_universal_win64.zip`** from [**GitHub Releases**](https://github.com/tom63001/TrueMultiThreadingStellaris/releases/latest) and extract its contents **directly into the folder containing `stellaris.exe`** (do **not** place them inside a nested `stellaris_mt_universal_win64\` subfolder). The exact same `version.dll` + `stellaris_mt.ini` automatically supports **both Stellaris v4.6.2 (`9281`) and v3.14.1592653 (`b9c5`)**:

```text
Stellaris/
├── stellaris.exe              <-- Vanilla game executable (untouched)
├── version.dll                <-- Universal optimizer DLL (auto-detects v4.6.2 & v3.14)
├── stellaris_mt.ini           <-- Ready-to-use configuration file (edit in Notepad if needed)
└── stellaris_mt.ini.example   <-- Backup reference template
```

> *(Note: If you built from source or only extracted `stellaris_mt.ini.example`, rename/copy it to `stellaris_mt.ini`. If Windows File Explorer hides known file extensions, make sure the filename is `stellaris_mt.ini` and not `stellaris_mt.ini.txt` or `stellaris_mt.ini.example`.)*

### Step 3: (Optional) Tune `stellaris_mt.ini` for Your CPU
The included `stellaris_mt.ini` works **out of the box**, or you can open it in Notepad to pick a hardware preset:
- **All CPUs Auto-Tuned Out of the Box (`MTS_SMT_THREADS = 0`)**: Automatically detects and configures Single-CCD AMD X3D (`5800X3D` / `7800X3D` / `9800X3D`), Dual-CCD Asymmetric X3D (`7950X3D` / `9950X3D`), Symmetric Dual-CCD Ryzen 9 (`5900X`–`9950X`), Intel 12th–15th Gen / Core Ultra Hybrid P+E (`EfficiencyClass` P/E `CpuSets` + automatic non-AMD Zen-spin gating), and homogeneous multi-core CPUs with zero manual editing. Optional manual override blocks (`[preset_dual_ccd_x3d]`, `[preset_dual_ccd_non_x3d]`, `[preset_intel_hybrid]`, `[preset_low_memory_16gb]`) remain available in `stellaris_mt.ini`.
- *(Recommended optional boost)* Delete the leading `# ` on `# MTS_RENDER_FAST_HZ = 30` under `[render_stage6]` for even faster hands-off Fastest-speed Galaxy-Map simulation (instantly restores full native 60–240 FPS on any mouse move, wheel zoom, click, pause, or solar-system view).

### Step 4: Launch Stellaris Normally & Verify It Is Active
1. **Just click Play**: Launch Stellaris normally from Steam or the Paradox Launcher — **you do NOT need to enable any mod in the Paradox Launcher, and you do NOT need any Steam launch options** (Ironman, checksums `9281` / `b9c5`, existing saves, and mods all work seamlessly).
2. **Verify it is working**: Once the game starts, **`stellaris_mt.log`** is created automatically next to `stellaris.exe`. Open it in Notepad and confirm:
   - Line 1 shows `stellaris_mt v1.2.0 initialized (...)` and `TARGET: ...` matches your game version (`v4.6.2-9281` or `v3.14.1592653-b9c5`)
   - `CONFIG: loaded ... keys from ...\stellaris_mt.ini`
   - Every enabled module reports `OPT MODULE ... enabled=1 installed=1 ... hooks_failed=0`

> **Troubleshooting**: If **`stellaris_mt.log` does not appear** after launching Stellaris, verify that `version.dll` and `stellaris_mt.ini` sit directly next to `stellaris.exe` (not inside a subfolder).
>
> **16 GB RAM + Heavy Modpacks (40+ Workshop Mods) & Commit Diagnostics**: Large cosmetic/content modpacks can push vanilla Stellaris's Windows Commit Charge (`PrivateUsage`) past `11–13 GB` even while physical `WorkingSet` is only `~4–5 GB`. `opt_allocator` now uses demand-committed 64 KiB slices + `MEM_DECOMMIT` + abandoned-segment reclamation by default (saving `4–6 GB` of Commit Charge vs eager 32 MiB segments), and automatically triggers an emergency purge + diagnostic dump if system commit exceeds `85%`. On **16 GB RAM** laptops/PCs running **40+ mods**, we also recommend: (1) setting Windows Pagefile max size to **`>= 24–32 GB`** (and running `wsl --shutdown` if `vmmemWSL` is holding background commit), (2) uncommenting **`[preset_low_memory_16gb]` (`MTS_LOW_MEM_MODE = 1`)** in `stellaris_mt.ini`, and (3) setting **`MTS_MEM_DIAG = 1`** to log full `VirtualQuery` `MEM_COMMIT` breakdowns directly to `stellaris_mt.log`.
>
> Prefer compiling `version.dll` yourself? See [Build From Source](#build-from-source-windows-x64) below.

### Uninstall
Close Stellaris and delete `version.dll`, `stellaris_mt.ini`, and `stellaris_mt.log` (plus `stellaris_mt.ini.example`) from the Stellaris folder. Zero game files or saves are modified.

*(See [mt/dist/README.md](mt/dist/README.md) and [mt/dist/stellaris_mt.ini.example](mt/dist/stellaris_mt.ini.example) for all fine-grained module and troubleshooting toggles.)*

---

## Architecture Overview

### Stellaris v4.6.2 "Corona Borealis" (`9281`) — 20 Modules · 205 Verified Sites (Windows x64)

| Stage | Modules | Key Optimizations |
|---|---|---|
| **Stage 3A — Core Runtime** | `opt_distmatrix`, `opt_allocator`, `opt_scheduler` | 16T parallel CSR Dijkstra galactic distance matrix (`11.6×` save load); Microsoft `mimalloc` v2.2.7 demand-commit + `MEM_DECOMMIT` allocator (`-4 to -6 GB` Commit Charge, `-2.2 GB` RAM); Clausewitz `WakeFix` + lock-free `TaskSlab` + 5 TTAS spinlock patches + Zen PAUSE tuning + auto X3D / Dual-CCD / Intel Hybrid P+E `CpuSets` placement. |
| **Stage 3B — Simulation Overhaul** | `opt_ai`, `opt_daily`, `opt_micro` | `<220 KB` L2-resident Forward/Reverse Sparse CSR + Bidirectional 4-ary Heap Dijkstra / Level-BFS + 8-slot Resumable Source/Sink Cache (zero `512`-portal cap), LPT country dispatch + `tpt=1` main-thread freeze shield, diplo TLS fix; sector BFS & parallel ship recalc + AVX2 modifier scan + system access cache + parallel `CountryFocus`; parallel `ShipMicroSerial` + exact 157,081-entry `Sin` LUT + zero-copy ship batches. |
| **Stage 4 — Deep Parallelism** | `opt_s4_daily`, `opt_s4_micro`, `opt_s4_ai` | Parallel `any_relation`, empty-bucket modifier skip, sensor/visibility & sector caches, AVX2 ship regen; 8T `FleetMove` (zero-write stationary skip), parallel `Aura` + Murmur3 diff, O(1) counter-PRNG, Combat/Hangar fast paths; worker sentinel spin-storm fix, resumable pathing, fleet sort dedup, `NPlanetJobs` hash cache, iterative `CTrigger` AST evaluator + `.rdata` `CCompositeTrigger::CheckSynchronized` UAF-child sanitizer. |
| **Stage 5 — Daily Fusion & Zero-RFO** | `opt_s5_daily` | Empty `DelayedEvents` O(1) skip & dead-code removal; `S5A7` `double`-ABI RDTSC `MidTickRender` pre-gate & `S5A8` 64-fleet `DailyUpdateSerial` mid-tick render checkpoints; fused 3-in-1 `CalcRegenAll` & `CalcPower` + HSA carry-over cache (`16384`-slot TLS LUT for heavy modpacks); `FleetPar` LPT + `ShipRecalc` epoch dedup; zero-RFO `CModifier` merge/clone + leaf `MarkDirty` skip; sparse incremental `CloakDetect` + Pass2/Pass4 overhaul. |
| **Stage 6 & 6.5 — 2D GUI & Interactive Smoothness** | `opt_s6_render` | `S6R1v4` Adaptive Per-Parent Giant-Container Mirror (8T parallel visibility pre-scan, 99.6–99.99% hit rate, immune to HUD churn); zero-alloc `CullIcons`; `S6R3` 8T parallel 176k-widget `HandleInput` pre-filter (preserving hover tooltips & focused widgets across paced/mid-tick frames); `S6R6` `O(N)` solar-system-entry icon compaction (`~80 ms -> ~15 µs`) + 67% off-screen viewport gating; `S6R4` cached `GetDoubleClickTime`; `S6R7` smooth camera zoom/pan/system-entry 16 ms frame budget; `S6R5` Smart 30Hz Galaxy FF pacing + zero-syscall minimized skip. |
| **Stage 7 — Monthly, Interior AI & Pop Modifiers** | `opt_s7_monthly` (+4 submodules), `opt_s7_interior`, `opt_s7_popmod` | O(1) species dedup, `CPopGroup` flat hash, 128-bit ethic interner, defense-army skip + 1024-bit ordinal bitset, 2-stage OCC parallel colony precompute, multi-source CSR border distance table; O(N+E) civilian-ship reachable BFS + tooltip-free AI building prechecks; AVX2 256B `CModifier` clone + fused devirt children release. |
| **Stage 8 — Lazy Pop Trees & Daily Fast-Gates** | `opt_s8_daily` (+4 submodules) | Demand-driven lazy `CPopGroup` tooltip `m_Children` construction + leaf skips; `CFleet::DailyUpdateSerial` & `CAutoFleetOrder` fast-gates; `CPopGroup::DailyUpdateSerial` & `PrePass2` fast-paths; `CCosmicStormManager` & Visibility Pass 6 acceleration. |
| **Stage 9 — Massive Fleet Combat & 3D Battle Render** | `opt_s9_combat` (`S9A`–`S9D`) | Phase-4 `SCombatTargetCache` prototype dedup (`93.75%` hit) + `98.78%` avg-range memo + 8T primary target scoring; `<512 KB` L2-resident 64B `ShipTargetHotEntry` table + `99.96%` weapon profile cache; `_mul128` 128-bit fixed-point damage math + single-pass AVX2 8-wide multi-ID modifier lookup; frozen-subtick duplicate `MidTickRender` dedup + `O(N)` `CTrailEffect` & `CShieldHitEffect` compaction (**`4.51×` Galaxy View / `2.01×` 3D System View** on 6,302-ship battles). |

### Stellaris v3.14.1592653 "Circinus" (`b9c5`) — 9 Modules · 102 Verified Sites (`mt/src/v314/`, Windows x64)

| Modules (`mt/src/v314/`) | Key Pre-4.0 Engine Optimizations |
|---|---|
| `opt_v314_allocator`, `opt_v314_distmatrix`, `opt_v314_scheduler`, `opt_v314_fastmath` | `mimalloc` v2.2.7 static UCRT base hooks; 16T CSR `RecalcGalacticDistanceMatrix` (`79–88×` faster); lock-free Vyukov MPMC `ShortTask` queue replacing pre-4.0 dual-mutex `CPdxTaskPool` + lock-free `CTask` recycler + 7 TTAS patches + symmetric dual-CCD support; `Sin`/`Cos` LUTs & O(1) counter-PRNG. |
| `opt_v314_ai`, `opt_v314_daily`, `opt_v314_micro` | L2 Sparse CSR + Bidir/Resumable Dijkstra across all 4 bypass queries (incl. `NoRelayHops`), `/GA` slot-0 PE `.tls` opinion-cache propagation, 990-vtable iterative `CTrigger` AST + UAF sanitizer; `CModifierNode` 40k-mutex-stall elimination (`-26.5×` stalls, `MergeParent` `100%` eliminated), sparse-handle-safe `SectorHopBFS`, parallel `CShip::RecalculateStats`, persistent 8T 5-stage `FleetMove` + `Aura` + `CShipSection`. |
| `opt_v314_pops_trade`, `opt_v314_render` | **v3.14-Exclusive**: pre-4.0 individual `CPop` / `CJobType` slot & job-weight deduplication + AVX2 housing & political power, physical starbase `CTradeRouteManager` bounded BFS (`80%+` zero-range fast skip) & trade pathfinding; Stage 6/6.5 GUI mirror, 8T `HandleInput` hover-safe filter, `O(N)` `GalIcons`, and Smart FF pacing ported to v3.14. |

---

## Build From Source (Windows x64)

Requirements: **Visual Studio 2022** (C++ Desktop / MSVC x64 + MASM64 `ml64.exe`).

Run `build.bat` in the repository root:

```bat
build.bat
```

Outputs:
- `build\version.dll` & `build\stellaris_mt.ini` (ready to copy directly next to `stellaris.exe`)
- `mt\build\stellaris_mt.dll` & `mt\build\version.dll`
- `mt\build\rip_profiler.exe` (multi-thread x64 stack-walk sampling profiler for both v4.6.2 & v3.14)
- `mt\build\test_*.exe` (34 C++20 unit test suites across core, v4.6.2 Stages 3A–9, and v3.14)

To run all 34 Windows unit tests & dual-target static binary verification:

```powershell
powershell -ExecutionPolicy Bypass -File .github\Scripts\run_windows_test_matrix.ps1 -VerifyRootBuildOutput
powershell -ExecutionPolicy Bypass -File .github\Scripts\verify_static.ps1
```

### Install or Build From Source (macOS Apple Silicon `arm64` — Stellaris v4.6.2 `9281` ONLY)

> **Scope Note**: The macOS Apple Silicon (`arm64`) package (`stellaris_mt_v462_macos_arm64.zip` / `libstellaris_mt.dylib`) **exclusively supports Stellaris v4.6.2 (`9281`, Mach-O `LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2`)**. Stellaris v3.14 and Intel x86_64 Macs are not supported on macOS.

- **Prebuilt Release Zip (No Xcode Required)**: Download **`stellaris_mt_v462_macos_arm64.zip`** from [**GitHub Releases**](https://github.com/tom63001/TrueMultiThreadingStellaris/releases/latest), unzip it, open Terminal in the extracted folder, and run:
  ```bash
  xattr -cr . && bash ./install_macos.sh
  ```
- **Build From Source** (Apple Silicon Mac + Xcode Command Line Tools `clang++`):
  ```bash
  bash mt/build_macos.sh --test     # Builds mt/build_macos/libstellaris_mt.dylib & runs all 6 arm64 test suites
  bash mt/dist/install_macos.sh     # Installs libstellaris_mt.dylib + stellaris_mt.ini & generates launcher helper
  ```

---

## License

Released under the [MIT License](LICENSE). Third-party notices (Microsoft `mimalloc`, MIT) are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
