# Stellaris Multi-Thread Optimizer (`stellaris_mt`)

[![Build & Test](https://github.com/tom63001/TrueMultiThreadingStellaris/actions/workflows/ci.yml/badge.svg)](https://github.com/tom63001/TrueMultiThreadingStellaris/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tom63001/TrueMultiThreadingStellaris?label=Release&color=brightgreen)](https://github.com/tom63001/TrueMultiThreadingStellaris/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

Plug-and-play universal single-binary C++20 runtime performance & multi-threading optimizer for **Stellaris v4.6.2 "Corona Borealis" (checksum `9281`)** and **Stellaris v3.14.1592653 "Circinus" (checksum `b9c5`)** on **Windows x64** (`version.dll` + `stellaris_mt.ini`), plus a native **macOS Apple Silicon (`arm64`)** Mach-O port (`libstellaris_mt.dylib`, **exclusively for Stellaris v4.6.2 `9281`**) — zero gameplay rule cuts, unchanged vanilla checksums (`9281` / `b9c5`), and **100% bit-exact operator equivalence verified by 150M+ live shadow checks, 30-day SHA-256 gamestate parity & cross-OS/cross-ISA `-deepsyncscan` multiplayer**.

> [!IMPORTANT]
> **Platform & Game-Version Support Matrix (`v1.2.0`)**:
> - **Windows x64 (`stellaris_mt_universal_win64.zip` -> `version.dll` + `stellaris_mt.ini`)**: Universal single binary supporting **both Stellaris v4.6.2 (`9281`)** (**16 top-level modules** [25 optimization submodules, 205 verified sites]) **and Stellaris v3.14.1592653 (`b9c5`)** (**9 modules**, 102 verified sites).
> - **macOS Apple Silicon `arm64` (`stellaris_mt_v462_macos_arm64.zip` -> `libstellaris_mt.dylib`)**: **Exclusively targets Stellaris v4.6.2 (`9281`)** (`LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2`, **6 modules**, 75 verified sites). **Stellaris v3.14 and Intel x86_64 Macs are NOT supported on macOS** (unrecognized binaries pass through cleanly with `0` hooks).

> [!NOTE]
> **Disclaimer**: This is an **unofficial, free, non-commercial, open-source** research & performance optimization project. It is **not affiliated with, endorsed by, or supported by Paradox Interactive**. It contains **zero** Paradox game assets, does not unlock DLCs, does not bypass DRM, and modifies no game files on disk. Every hook enforces strict x64 machine-code signature checks and safely refuses to patch on unsupported game versions.

---

## Verified A/B Benchmark Highlights (`Vanilla` vs `v1.0.0` vs `v1.2.0`)

All primary v4.6.2 benchmarks below were measured back-to-back on **AMD Ryzen 7 5800X3D (8C/16T, 96 MB 3D V-Cache)** + **RTX 4080** in **`1920×1080` foreground visible D3D11 rendering (`ticks_per_turn=1`)** using each release's **untouched out-of-the-box `stellaris_mt.ini`** (unthrottled native FPS unless explicitly noted). To reflect both normal playthroughs and worst-case late-game bottlenecks, benchmarks are split into **Part A (Standard `1.0×` Hyperlane Playthroughs)** and **Part B (Extreme Stress Regimes: `2.5×` Hyperlanes + `695–1,257` Active Portals & `6,302`-Ship Single-System Doomstack Combat)**:

### Part A — Standard-Density Playthroughs (`1.0×` Hyperlanes: Normal Player Galaxies & `< 512`-Portal Mega-Galaxies)

#### A1. Real Player 800-Star `Large` Late-Game Playthrough (`1.0×` Hyperlanes, Heavy `9,624` `CPopGroup`s & `8,365` Distributed Fleets, v4.6.2 `9281`)

Real player Year-`2380` late-game save (`801` star systems [`799` active], **`1.0×` standard hyperlanes = `2,296` directed edges / `avg_deg = 2.87`**, `608` active portals, `82` countries, `564` multi-species colonies, **`9,624` `CPopGroup`s**, **`8,365` distributed fleets**, `15,090` ships, `1,228` active skirmishes), `2380.07.09 -> 2380.10.10` (`90 days` / 3 monthly crossovers):

| Metric (`1920×1080` Foreground, `tpt=1`, `90d`) | Vanilla v4.6.2 | `stellaris_mt` v1.0.0 | `stellaris_mt` v1.2.0 | Speedup (`v1.0.0` / `v1.2.0` vs Vanilla) |
|---|---:|---:|---:|---:|
| **`RecalcCachedData` (Load Cache Rebuild)** | `7.68 s` | `14.11 s` *(borderline `G=608 > 512`)* | **`3.03 s`** | `0.54×` / **`2.53×` (`4.66×` vs `v1.0.0`)** |
| **Pure Save Load (`Launch -> Playable` total)** | `16.31 s` (`38.81 s`) | `20.08 s` (`41.66 s`) | **`8.86 s` (`29.18 s`)** | `0.81×` / **`1.84×` (`2.27×` vs `v1.0.0`)** |
| **90-Day Live `1080p` Sim Wall Time** | `78.34 s` | **`60.99 s`** | **`51.25 s`** | **`1.28×` (`v1.0.0`)** / **`1.53×` (`v1.2.0`)** |
| **Average Sim Speed / Throughput** | `870.4 ms/day` (`1.15 d/s`) | `677.6 ms/day` (`1.48 d/s`) | **`569.4 ms/day` (`1.76 d/s`)** | **`+28.5%` (`v1.0.0`)** / **`+52.9%` (`v1.2.0`)** |
| **Peak Physical RAM (`PeakWS`)** | `5,660 MB` | `5,790 MB` | **`5,133 MB`** | **`-527 MB` vs Vanilla / `-657 MB` vs `v1.0.0`** |
| **Peak Virtual Commit (`PeakPagefileUsage`)** | `7,914 MB` | `12,314 MB` | **`8,102 MB`** | **`-4.11 GB` (`-34.2%`) vs `v1.0.0`** |

#### A2. Standard 5,000-Star Mega-Galaxy (`1.0×` Hyperlanes, `25` Portals `< 512` Cap, `15,139` Distributed Fleets, v4.6.2 `9281`)

Standard-density 5,000-star galaxy (`4,971` star systems [`4,970` active], **`1.0×` standard hyperlanes = `17,764` directed edges / `avg_deg = 3.57`**, **`25` active portals `< 512` cap**, `35` playable empires / `176` countries, `596` colonies, `1,733` `CPopGroup`s, **`15,139` distributed fleets**, `21,547` ships), `2300.01.01 -> 2300.03.02` (`60 days` / 2 monthly crossovers):

| Metric (`1920×1080` Foreground, `tpt=1`, `60d`) | Vanilla v4.6.2 | `stellaris_mt` v1.0.0 | `stellaris_mt` v1.2.0 Default *(+`Fast 30Hz`)* | Speedup (`v1.0.0` / `v1.2.0` vs Vanilla) |
|---|---:|---:|---:|---:|
| **`RecalcCachedData` (Load Cache Rebuild)** | `162.80 s` (`2m 43s`) | **`3.84 s`** | **`3.68 s`** *(`3.10 s`)* | **`42.40×` (`v1.0.0`)** / **`44.29×`–`52.52×` (`v1.2.0`)** |
| **Pure Save Load (`Launch -> Playable` total)** | `456.10 s` (`477.98 s`) | **`18.68 s` (`41.15 s`)** | **`20.88 s` (`45.76 s`)** | **`24.42×` (`v1.0.0`)** / **`21.84×` (`v1.2.0`)** |
| **60-Day Live `1080p` Sim Wall Time** | `72.26 s` | **`34.83 s`** *(no `S5A8` UI frames)* | **`53.38 s`** *(**`17.64 s`** @ `Fast 30Hz`)* | **`2.07×` (`v1.0.0`)** / **`1.35×` (`4.10×` @ `30Hz`)** |
| **Average Sim Speed / Throughput** | `1,204.4 ms/day` (`0.83 d/s`) | `580.5 ms/day` (`1.72 d/s`) | **`889.8 ms/day`** *(**`294.1 ms/day`** @ `30Hz`)* | **`36.9×`–`50.6×` fewer sim page faults** |
| **Peak Physical RAM (`PeakWS`)** | `4,462 MB` | `6,569 MB` | **`6,361 MB`** *(`5,702 MB`)* | **`-208` to `-867 MB` vs `v1.0.0`** |
| **Peak Virtual Commit (`PeakPagefileUsage`)** | `8,166 MB` | `12,719 MB` | **`8,727 MB`** *(`8,680 MB`)* | **`-3.90 GB` (`-31.4%`) vs `v1.0.0`** |

> **Note on 5,000-Star `1.0×` UI Responsiveness (`v1.0.0` vs `v1.2.0`)**: Within its original design envelope (`1.0×` hyperlanes, `G < 512` portals, `15,139` distributed fleets), `v1.0.0` already delivered **`24.4×` faster save loading** and **`2.07×` faster raw simulation** than Vanilla — however, `v1.0.0` rendered `0` mid-tick UI frames during `15,139`-fleet `CFleet::DailyUpdateSerial`, freezing camera input until each day finished. `v1.2.0`'s out-of-the-box default adds **`S5A8` 64-fleet `TryMidTickRender` checkpoints** (`236` interactive UI opportunities/day at unthrottled `60+ FPS`, `1.35×` faster than Vanilla without UI freezes), while uncommenting `MTS_RENDER_FAST_HZ = 30` reaches **`17.64 s` (`4.10×` vs Vanilla / `1.97×` vs `v1.0.0`)** and still restores instant `60–240 FPS` on any mouse or camera input.

---

### Part B — Extreme Late-Game Stress Regimes (`2.5×` Hyperlanes + `695–1,257` Active Portals `> 512` Cap, & `6,302`-Ship Single-System Doomstack)

#### B1. 1,000-Star `Huge` `2.5×` Dense-Hyperlane + Full 695-Portal Hyper-Relay Network (v4.6.2 `9281`)

Unmodded Stellaris **v4.6.2 (`9281`)**, `huge` galaxy (`975` star systems, **`3,822` directed hyperlanes / `avg_deg = 3.92` at `2.5×` density**, **`695` active portals**: `606` `100%`-connected Hyper-Relays forming `2,200` relay highway edges + `65` active Gateways + `24` Wormholes; `25` playable empires / `87` countries, `247` multi-species colonies, `1,791` `CPopGroup`s, `2,317` fleets, `29,393` ships, `26` active multi-front wars), Year `2450.01.12 -> 2450.04.12` (`90 days` / 3 monthly crossovers):

| Metric (`1920×1080` Foreground, `tpt=1`, `90d`) | Vanilla v4.6.2 | `stellaris_mt` v1.0.0 | `stellaris_mt` v1.2.0 | `v1.2.0` Improvement |
|---|---:|---:|---:|---:|
| **`RecalcCachedData` (Load Cache Rebuild)** | `6.12 s` | `31.70 s` *(hit `G=512` cap)* | **`2.18 s`** | **`2.81×` vs Vanilla / `14.54×` vs `v1.0.0`** |
| **Pure Save Load (`Launch -> Playable` total)** | `12.77 s` (`35.95 s`) | `36.25 s` (`58.87 s`) | **`6.97 s` (`29.48 s`)** | **`1.83×` vs Vanilla / `5.20×` vs `v1.0.0`** |
| **90-Day Live `1080p` Sim Wall Time** | `43.66 s` | `58.47 s` | **`29.58 s`** | **`1.48×` vs Vanilla / `1.98×` vs `v1.0.0`** |
| **Average Sim Speed / Throughput** | `485.1 ms/day` (`2.06 d/s`) | `649.7 ms/day` (`1.54 d/s`) | **`328.7 ms/day` (`3.04 d/s`)** | **`+47.6%` vs Vanilla / `+97.7%` vs `v1.0.0`** |
| **Peak Physical RAM (`PeakWS`)** | `4,890 MB` | `5,319 MB` | **`5,084 MB`** | **`-235 MB` vs `v1.0.0`** |
| **Peak Virtual Commit (`PeakPagefileUsage`)** | `6,644 MB` | `10,983 MB` | **`7,172 MB`** | **`-3.81 GB` (`-34.7%`) vs `v1.0.0`** |

#### B2. 5,000-Star `2.5×` Dense-Hyperlane + 1,257-Portal Mega-Galaxy Late-Game (v4.6.2 `9281`)

Stellaris **v4.6.2 (`9281`)**, 5,000-star mega-galaxy (`4,969` star systems, `52,443` planets, `4,976` starbases, **`25,644` directed hyperlanes / `avg_deg = 5.16` at `2.5×` density**, **`1,257` active portals**: `1,123` `100%`-connected Hyper-Relays forming `4,834` relay highway edges + `110` active Gateways + `24` Wormholes; `35` playable empires / `177` countries, `717` multi-species colonies, `5,140` `CPopGroup`s, `7,592` fleets, `56,669` ships, `38` active wars), Year `2450.01.12 -> 2450.03.12` (`60 days` / 2 monthly crossovers):

| Metric (`1920×1080` Foreground, `tpt=1`, `60d`) | Vanilla v4.6.2 | `stellaris_mt` v1.0.0 | `stellaris_mt` v1.2.0 | `v1.2.0` Improvement |
|---|---:|---:|---:|---:|
| **`RecalcCachedData` (Load Cache Rebuild)** | `219.34 s` (`3m 39s`) | `1,123.36 s` (`18m 43s`) | **`5.47 s`** | **`40.10×` vs Vanilla / `205.37×` vs `v1.0.0`** |
| **Pure Save Load (`Launch -> Playable` total)** | `376.00 s` (`400.49 s`) | `1,141.65 s` (`1,164.11 s`) | **`23.33 s` (`47.15 s`)** | **`16.12×` load (`8.49×` boot) vs Vanilla** |
| **60-Day Live `1080p` Sim Wall Time** | `169.20 s` | `> 279.14 s` *(25m timeout)* | **`83.39 s`** | **`2.03×` faster than Vanilla** *(unthrottled FPS)* |
| **Average Sim Speed / Throughput** | `2,819.9 ms/day` (`0.355 d/s`) | `> 4,652 ms/day` | **`1,389.8 ms/day` (`0.720 d/s`)** | **`2.03×` throughput (`85.6×` fewer sim page faults)** |
| **Peak Physical RAM (`PeakWS`)** | `5,369 MB` | `7,142 MB` | **`6,528 MB`** | **`-614 MB` vs `v1.0.0`** |
| **Peak Virtual Commit (`PeakPagefileUsage`)** | `8,613 MB` | `13,057 MB` | **`9,111 MB`** | **`-3.95 GB` (`-30.2%`) vs `v1.0.0`** |

- **Sparse CSR Scaling on 5,000 Stars**: `v1.2.0` builds the entire `N=4,969, E=25,644, G=1,234` galactic + relay/gateway graph in **`1.310 ms`** using just **`320.1 KB`** (comfortably inside L2 cache), while cutting simulation OS page faults from `4,387,936` (Vanilla) to **`51,279`** (**`85.6×` reduction**). *(Enabling optional `MTS_RENDER_FAST_HZ=30` in `stellaris_mt.ini` further accelerates hands-off 5,000-star `tpt=1` simulation to **`3.3×–4.3×`** vs Vanilla; continuous 80-year evolution `2220 -> 2300` passed `5.05B` `mimalloc` allocations with **`0` crashes**.)*

#### B3. Massive 6,302-Ship Single-System Fleet Battle (`1920×1080` Foreground, `tpt=1`, 10 Days, v4.6.2 `9281`)

`6,302` late-game warships (`96` fleets) + `~6,400` active missiles engaged simultaneously in a single solar system (`sys=125`, `2400.01.02 -> 2400.01.12`, `10 days`):

| Camera View & Metric (`1080p` Foreground, `tpt=1`, `10d`) | Vanilla v4.6.2 | `stellaris_mt` v1.0.0 | `stellaris_mt` v1.2.0 | `v1.2.0` Improvement |
|---|---:|---:|---:|---:|
| **Galaxy View (`sys=-1`) — 10-Day Sim Time** | `73.53 s` (`7.35 s/d`) | `222.70 s` (`22.27 s/d`) | **`16.30 s` (`1.63 s/d`)** | **`4.51×` vs Vanilla / `13.66×` vs `v1.0.0`** |
| **Galaxy View (`sys=-1`) — Peak RAM / Commit** | `3,432` / `6,252 MB` | `4,799` / `10,607 MB` | **`3,651` / `6,794 MB`** | **`-1.15 GB` RAM / `-3.81 GB` Commit vs `v1.0.0`** |
| **3D Battle View (`sys=125`) — 10-Day Sim Time** | `142.67 s` (`14.27 s/d`) | `276.02 s` (`27.60 s/d`) | **`71.00 s` (`7.10 s/d`)** | **`2.01×` vs Vanilla / `3.89×` vs `v1.0.0`** |
| **3D Battle View (`sys=125`) — Peak RAM / Commit** | `5,699` / `8,549 MB` | `7,689` / `13,465 MB` | **`5,783` / `9,548 MB`** | **`-1.91 GB` RAM / `-3.92 GB` Commit vs `v1.0.0`** |

> **Why `v1.0.0` Accelerated Standard `1.0×` Galaxies (Part A) Yet Regressed on Extreme Stress Regimes (Part B) — and How `v1.2.0` Solved All Three**:
> 1. **`G=512` Dense Portal Cap $\rightarrow$ `<320 KB` Zero-Cap Sparse CSR (`opt_ai`)**: `v1.0.0`'s dense `GalaxyPortalGraph` accelerated `<512`-portal galaxies by `24.4×` (A2), but hit a hard `G=512` ceiling and L3/mutex fallback once `2.5×` hyperlanes + full AI Hyper-Relay networks pushed portals to `695`–`1,257` (B1–B2). `v1.2.0` packs all hyperlanes and portals into a `<49–320 KB` L1/L2-resident Forward/Reverse Sparse CSR graph (`0.20–1.31 ms` build) with zero portal cap.
> 2. **`fleet_count < 128` Single-Thread Cliff $\rightarrow$ Ship-Weighted LPT & Stage 9 Combat (`opt_s4_micro` + `opt_s9_combat`)**: `v1.0.0` parallelized combat/micro batches only when `fleet_count >= 128`, scaling well across `8,365–15,139` distributed fleets (`4.64` effective cores in A1), **but** collapsing to `1` thread (`1.13` effective cores vs Vanilla's `6.40` task-pool cores) when `6,302` ships converged into `96 < 128` doomstack fleets inside one system (B3). `v1.2.0` eliminates the `128`-fleet cliff with ship-weighted dynamic work-stealing and adds **Stage 9 (`S9A`–`S9D`)** Phase-4 target-cache dedup, `<512 KB` 64B weapon target hot-tables, `_mul128` damage math, and frozen-subtick `MidTickRender` dedup (`222.70 s -> 16.30 s`, **`13.66×` faster**).
> 3. **Eager `32 MiB` Segment Pre-Commit $\rightarrow$ Demand-Committed `64 KiB` Slices (`opt_allocator`)**: `v1.0.0` ran `mimalloc` with `eager_commit=1` (`+3.9–4.4 GB` extra virtual commit across every save, triggering OS `Memory Compression` CPU contention); `v1.2.0` switches to demand-committed 64 KiB slices + `MEM_DECOMMIT` + `<5 KB` static `.tls`, cutting commit by `3.8–4.1 GB` vs `v1.0.0`.

---

### Part C — Modded 100-Year Endurance & Stellaris v3.14 (`b9c5`) Benchmarks

#### C1. Historical 100-Year Modded Endurance Benchmark — Stellaris v4.6.1 (`25d2` Historical Baseline, 10 Heavy Mods)

Stellaris **v4.6.1 (`25d2`)**, `-rng_seed=42`, `2200 -> 2300`, 1080p visible window, `tpt=1`, with 10 heavy v4.6+ Steam Workshop mods active simultaneously (**Gigastructural Engineering 4.6**, **NSC3**, **UI Overhaul Dynamic**, **Dark Blue UI Remake + Patch**, **Core Framework of Kasako**, **Better Performance & Utilities**, **31 Tradition + 32 AP Slots**, **Universal Game Rules Patch**, **Beautiful Universe v2.0**; `medium` 600-star galaxy, 12 empires):

| Metric (`2200.01.01 -> 2300.01.02`, 36,000 days) | Vanilla + 10 Mods | Full MT (Stage 3A–6.5, 30Hz) + 10 Mods | Improvement |
|---|---:|---:|---:|
| **100-Year Sim Wall Time** | `49.03 min` (`2,941.8 s`) | **`30.75 min` (`1,845.1 s`)** | **`1.59×` (`-18.3 min` saved)** |
| **Average Throughput** | `81.72 ms/day` (`2.04 yr/min`) | **`51.25 ms/day` (`3.25 yr/min`)** | **`+59.4%`** |
| **Sim Effective CPU Cores** | `2.93 cores` | **`4.55 cores`** | **`+55.1%` multi-core scaling** |
| **Peak Physical RAM (`PeakWS`)** | `8,384 MB` | **`6,195 MB`** | **`-2.19 GB` (`-26.1%`)** |
| **OS Page Faults** | `4,542,792` | **`2,579,394`** | **`-43.2%`** |
| **Stability & Errors** | `0` crashes (`12,267` mod log lines) | **`0` crashes** (1.83B allocs, 11.2B triggers) | **100% crash-free** |

#### C2. Stellaris v3.14.1592653 "Circinus" (`b9c5`) — 2,500-Star & 1,000-Star Late-Game A/B Benchmarks

Native Stellaris **v3.14.1592653 (`b9c5`)** (universal `version.dll`, 9 v3.14 modules, Year `2450 -> 2451` late-game galaxies):

| Scenario (`360d` / Save Load) | Vanilla v3.14 | Full MT (9 v3.14 Modules) | Improvement |
|---|---:|---:|---:|
| **2,500-Star Pure Save Load** (`2,473` stars, `25.8k` pops, `47.2k` ships, `417` trade routes) | `77.61 s` | **`37.80 s`** (`DistMatrix 41.60 ms`) | **`2.05×` faster load** |
| **2,500-Star 1-Yr Sim (`tpt=1`, Smart 30Hz)** | `265.44 s` (`737.3 ms/d`) | **`165.03 s` (`458.4 ms/d`)** | **`1.61×` faster** (**`-930 MB` RAM**, **`3.90×` less kernel CPU**) |
| **2,500-Star 1-Yr Pure Sim (`tpt=10`)** | `216.95 s` (`602.6 ms/d`) | **`119.15 s` (`331.0 ms/d`)** | **`1.82×` faster** (**`4.54×` less kernel CPU**, **`11.1×` fewer page faults**) |
| **1,000-Star Pure Save Load** (`980` stars, `18.2k` pops, `41.7k` ships) | `27.49 s` (`DistMtx 602.4 ms`) | **`20.38 s`** (`DistMtx` **`6.82 ms`**) | **`1.35×` load** (**`88.3×` faster DistMatrix**) |
| **1,000-Star 1-Yr Sim (`tpt=1`, minimized)** | `145.94 s` (`405.4 ms/d`) | **`113.76 s` (`316.0 ms/d`)** | **`1.28×` faster** (`1.79×` less kernel CPU, `-244 MB` RAM) |

- **200 Hz X-Ray Bottleneck Collapse (v3.14 1,000-Star)**: `CModifierNode` worker mutex stalls collapsed **`26.5×`** (`25,273 -> 953`, `MergeParent` `15,404 -> 0` eliminated `100%`), `WaitGroup::Wait_SpinTail` & grain-1 task storms eliminated **`100%`**, `UpdateAI` profiler samples dropped **`3.44×`**, `CShipSection::MicroUpdate` dropped **`39.6×`**, and `DailyUpdate` active worker parallelism rose **`2.74×`** (`1.22 -> 3.34` workers).

*(For the mathematical parity rules, 150M+ live shadow checks, and 30-day SHA-256 gamestate equivalence proofs behind these numbers, see [How It Works & Why It Works & Correctness](#how-it-works--why-it-works--correctness) below.)*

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
> **Multiplayer Compatibility (Cross-OS & Cross-ISA Verified)**: `stellaris_mt` is **fully multiplayer-compatible**. Because it never alters game rules, save formats, or vanilla checksums (`9281` / `b9c5`) and preserves bit-exact simulation math (verified in live multi-month **Windows `x64` AVX2 <-> macOS Apple Silicon `arm64` NEON** sessions under `-deepsyncscan` with **`0` OOS**):
> - **Mixed lobbies work**: You can join or host lobbies with vanilla players without checksum mismatches or desyncs (note that Clausewitz lockstep paces the lobby to the slowest connected machine).
> - **Best multiplayer speedup**: Have all human players in the lobby install `stellaris_mt` (`version.dll` on Windows / `libstellaris_mt.dylib` on Apple Silicon macOS) so every peer simulates ticks at full multi-threaded speed.
>
> **16 GB RAM + Heavy Modpacks (`40+ Mods / 4+ GB Texture Packs + 600+ Stars`) & Commit Diagnostics**: `opt_allocator` uses demand-committed 64 KiB slices + `MEM_DECOMMIT` + abandoned-segment reclamation by default — saving `4–6 GB` of Commit Charge **relative to `v1.1.x`'s eager 32 MiB pre-commit policy and early/mid-game save commit baselines** — and automatically triggers an emergency purge (logging exact pre/post purge deltas) if system commit exceeds `85%`. **Important physical boundary**: under ultra-heavy modpacks (such as **`40+ mods / 4+ GB texture packs + 600+ stars`**), **even pure vanilla Stellaris without any plugin** reaches **`20–22 GB` of system-wide Commit Charge within 10 minutes**. Therefore, **16 GB physical RAM** machines **must**: (1) configure a **`>= 24–32 GB` Windows system Pagefile**, (2) close background commit consumers (**`WSL2` via `wsl --shutdown` and browser processes**) before launching the game, and (3) enable **`[preset_low_memory_16gb]` (`MTS_LOW_MEM_MODE = 1`)** in `stellaris_mt.ini`. Setting **`MTS_MEM_DIAG = 1`** logs exact `mi_arenas` (`mi_is_in_heap_region`), `gpu_wc` driver write-combine buffers, Top-4 `large>=16M` blocks, and `large16m_by_dll` caller-DLL `VirtualAlloc >= 16 MiB` attribution directly to `stellaris_mt.log`.
>
> **Verify Download Provenance & Security Reports**: Every GitHub Release publishes cryptographic build-provenance attestations (for **both** the `.zip` archives and the extracted `version.dll` / `libstellaris_mt.dylib`), CycloneDX 1.5 SBOMs, and Microsoft Defender + ClamAV scan reports — see [Supply-Chain Security & Binary Verification](#supply-chain-security--binary-verification) below, or compile from source via [Build From Source](#build-from-source-windows-x64).

### Uninstall
Close Stellaris and delete `version.dll`, `stellaris_mt.ini`, and `stellaris_mt.log` (plus `stellaris_mt.ini.example`) from the Stellaris folder. Zero game files or saves are modified.

*(See [mt/dist/README.md](mt/dist/README.md) and [mt/dist/stellaris_mt.ini.example](mt/dist/stellaris_mt.ini.example) for all fine-grained module and troubleshooting toggles.)*

---

## Architecture Overview

### Stellaris v4.6.2 "Corona Borealis" (`9281`) — 16 Top-Level Modules (25 Optimization Submodules, 205 Verified Sites, Windows x64)

| Stage | Modules | Key Optimizations |
|---|---|---|
| **Stage 3A — Core Runtime** | `opt_distmatrix`, `opt_allocator`, `opt_scheduler` | 16T parallel CSR Dijkstra galactic distance matrix (`11.6×` save load); Microsoft `mimalloc` v2.2.7 demand-commit + `MEM_DECOMMIT` allocator (`-4 to -6 GB` Commit Charge vs `v1.1.x` eager pre-commit, `-2.2 GB` RAM); Clausewitz `WakeFix` + lock-free `TaskSlab` + 5 TTAS spinlock patches + Zen PAUSE tuning + auto X3D / Dual-CCD / Intel Hybrid P+E `CpuSets` placement. |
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

## How It Works & Why It Works & Correctness

### 1. How It Works (Zero-File-Modification Runtime Interception)

- **Zero-Touch Loader & Binary Fingerprinting**: On Windows x64, `version.dll` loads automatically via standard Win32 DLL search order and forwards all `17/17` ordinal exports straight to `C:\Windows\System32\version.dll` (on macOS Apple Silicon `arm64`, `libstellaris_mt.dylib` loads via `DYLD_INSERT_LIBRARIES` specifically for `v4.6.2`). Before allocating near-2 GiB executable slabs or touching `.text`, `mts::detect_stellaris_target` verifies the exact binary fingerprint (PE `TimeDateStamp` + `SizeOfImage` on Windows; Mach-O `LC_UUID` on macOS). Any unrecognized game patch or tool exits `DllMain` as a pure **`0`-hook pass-through**.
- **`.pdata`-Verified 12-Byte Signature Detours & ABI Thunks**: Every hook (`mts::mts_install_detour`) and in-place patch (`mts::mts_apply_code_patch`) validates at least **12 bytes** of expected machine code at top-level `.pdata` function boundaries, rejects short relative branches (`70..7F`, `EB`, `E0..E3`) or `ret` instructions in stolen prologues, and routes non-standard register conventions or `XMM` vector state through dedicated MASM64 / ARM64 naked thunks.
- **Demand-Committed Memory & Dynamic TLS**: Early UCRT base hooks redirect heap traffic through Microsoft `mimalloc` v2.2.7 configured for demand-committed 64 KiB slices + real `MEM_DECOMMIT` + FLS thread-exit segment reclamation (cutting virtual Commit Charge by `3.8–6.0 GB` relative to `v1.1.x` eager 32 MiB pre-commit across early/mid-game and late-game saves). Worker scratch buffers use dynamic TLS (`TlsAlloc` / `pthread_key_t`) so static PE `.tls` stays under `5 KB` (avoiding Windows' 64-slot static TLS limit under Steam / GPU overlays), while explicitly propagating Clausewitz's `/GA` slot-0 TLS pointer onto custom worker threads.

### 2. Why It Works (Breaking Clausewitz's Real Late-Game Bottlenecks)

1. **Pointer-Chasing Hyperlane/Portal Graphs & $O(G^3)$ Explosions $\rightarrow$ L1/L2-Resident Sparse CSR (`<50–320 KB`)**:
   - In late-game galaxies with `2.5×` hyperlanes (`25,644` directed edges) and `1,200+` Hyper-Relays & Gateways, vanilla `RecalcCachedData` and AI fleet routing repeatedly chase scattered `CGalacticObject` / `CBypass` heap pointers across main RAM (and `v1.0.0`'s early dense $O(N \cdot G)$ portal cache hit a `512`-portal cap and multi-GB commit thrash).
   - `v1.2.0` packs the entire galactic hyperlane + active bypass network into a **`48.8 KB` (1,000-star) to `320.1 KB` (5,000-star) L1/L2-resident Forward/Reverse Sparse CSR graph** built in `0.20–1.31 ms`, queried via Bidirectional 4-ary Heap Dijkstra / Level-BFS and an 8-slot Resumable Source/Sink Cache — accelerating 5,000-star `RecalcCachedData` by **`40.1×` over Vanilla** (`219.34 s -> 5.47 s`) and **`205.4×` over `v1.0.0`**, with zero portal cap.
2. **Serial Main-Thread Loops, Mutex Storms & Cache-Line Ping-Pong $\rightarrow$ Lock-Free LPT Parallelism & Zero-RFO Tables**:
   - Vanilla executes heavy portions of `DailyUpdateSerial`, `CPopGroup` modifier trees, `UpdateAI`, and `CCombat` Phase-4 weapon targeting serially on one core, while worker threads contend on `CModifierNode` mutexes, grain-1 `CPdxTaskPool` wakeups, and cross-core Read-For-Ownership (RFO) cache-line invalidations.
   - `stellaris_mt` replaces mutex-heavy task dispatch and hot spinlocks with lock-free task slabs / Vyukov MPMC queues + Zen-tuned TTAS `PAUSE` backoff, schedules countries/fleets/colonies in **Longest-Processing-Time (LPT)** order across topology-aware worker pools (AMD 3D V-Cache CCDs, symmetric Dual-CCD, Intel P/E `CpuSets`, Apple Silicon P/E QoS), and evaluates hot loops against immutable epoch-stamped L2 tables (`<512 KB` 64-byte `ShipTargetHotEntry` combat cache, lazy `CPopGroup` tooltip trees, iterative `CTrigger` AST) with **zero shared cache-line writes**.
3. **Frozen-Subtick Duplicate Rendering & $O(N^2)$ UI/VFX Compaction $\rightarrow$ Sub-Tick Frame Dedup & $O(N)$ Sweeps**:
   - Because Clausewitz steps `1 day = 10 sub-ticks`, running at `ticks_per_turn=1` repeatedly invokes `MidTickRender` and 176k-widget `CGui::HandleInput` walks while ship coordinates are frozen mid-subtick, and compacts 6,300-ship weapon trails, shield hits, and system-entry map icons via $O(N^2)$ `RemoveAt(0)` shifts.
   - `stellaris_mt` suppresses duplicate frozen-subtick `MidTickRender` passes (instantly waking to full native 60–240 FPS on any mouse, wheel, hotkey, or camera movement), mirrors giant 2D UI widget containers across 8 threads (`99.6%+` hit rate), and replaces $O(N^2)$ trail/shield/icon shifts with single-pass $O(N)$ two-pointer compactions.

### 3. Correctness & Bit-Exact Parity (Zero Gameplay Cuts)

- **100% Mathematical Equivalence**: `stellaris_mt` **never** culls pops, **never** disables or throttles AI decisions, **never** skips combat ticks, and **never** alters game rules, save formats, or multiplayer/Ironman checksums (`9281` / `b9c5`). Fixed-point arithmetic uses exact 128-bit `_mul128` (`CPdxFixedPoint` 64.64) and single-pass AVX2 modifier scans that preserve exact vanilla rounding and accumulation order.
- **Deterministic Parallel Reduction**: Parallel worker passes read immutable snapshot state, accumulate into thread-local or per-entity slots, and commit stateful mutations (PRNG draws, damage application, fleet sorting, colony modifiers) in canonical deterministic entity-ID order.
- **Cross-OS & Cross-ISA Live Multiplayer Verified**: Passed multi-month live dual-client multiplayer verification across **Windows `x64` (AVX2) <-> macOS Apple Silicon `arm64` (NEON)** (cross-OS, cross-ISA) with **`-deepsyncscan`** enabled and **`0` OOS (Out-of-Sync)**.
- **4-Layer Verification Gate**:
  1. **Static Disassembly & Binary Contract Audit**: `mt/verify_all.py` and `mt/verify_macos.py` audit all **205** v4.6.2 x64 verified sites (16 top-level modules / 25 optimization submodules), **102** v3.14 x64 verified sites (9 modules), and **75** macOS ARM64 verified sites (6 modules) via Capstone disassembly — enforcing **`0` RVA/byte overlaps**, `<5 KB` static PE `.tls`, strict OS import allowlists (`KERNEL32 / USER32 / ADVAPI32` on Windows), and `17/17` `version.dll` proxy exports.
  2. **35 Windows + 6 macOS Automated C++20 Test Suites**: Every module is covered by dedicated CTest / isolated matrix suites validating Win64/ARM64 register preservation, `.rdata` vtable UAF trigger sanitizers, memory attribution diagnostics, boundary overflows, and randomized differential fuzzing.
  3. **150M+ Live Runtime Shadow Checks (`MTS_*_VERIFY=1`)**: Runs the optimized path and the original vanilla function side-by-side inside live `stellaris.exe` sessions and asserts bit-identical outputs — **`149,704,259` checks** across a 100-year 10-mod v4.6 playthrough, **`3,846,550` checks** on v4.6.2 + **`15,011+` combat shadow checks** on 6,302-ship battles, and **`4,812,611` checks** across all 9 v3.14 modules, all with **`0` mismatches**.
  4. **Byte-for-Byte `debug_dumpgamestate` SHA-256 Parity**: 30-day fixed-seed (`-rng_seed=42`) live runs match Vanilla's uncompressed gamestate **byte-for-byte** across **both** supported engines (**v4.6.2**: `9,529,518 bytes`, `0` diffs; **v4.6.1**: `9,660,596 bytes`, `674,562 / 674,562` lines, `0` diffs; **v3.14.1592653**: `11,859,109 bytes`, `random_count` delta `0`, identical SHA-256). *(Over multi-year runs or different frame-rate cadences, Stellaris's stock wall-clock AI budget timer naturally diverges even between two consecutive Vanilla runs.)*

---

## Build From Source (Windows x64)

Requirements: **Visual Studio 2022** (C++ Desktop / MSVC x64 + MASM64 `ml64.exe`; **CMake 3.21+ & Ninja** come bundled with Visual Studio).

### Option A: CMake + Ninja + CTest (Incremental Build & Per-Suite Targets)

From an **x64 Native Tools Command Prompt / Developer PowerShell for VS 2022** in the repository root:

```powershell
cmake --preset windows-release
cmake --build --preset windows-release --parallel
ctest --preset windows-release --output-on-failure --no-tests=error
cmake --install build/cmake/windows-release --prefix build/cmake/windows-release/stage
```

Staged install outputs in `build\cmake\windows-release\stage\`: `version.dll` + `stellaris_mt.ini` (ready to copy next to `stellaris.exe`), plus `build\cmake\windows-release\tools\rip_profiler.exe` and `build\cmake\windows-release\tests\test_*.exe` (35 suites).

### Option B: Classic One-Click `build.bat`

```bat
build.bat
```

Outputs `build\version.dll` & `build\stellaris_mt.ini`, `mt\build\stellaris_mt.dll`, `mt\build\rip_profiler.exe`, and `mt\build\test_*.exe` (35 C++20 unit test suites).

To run the full 35-suite timeout-enforced matrix & dual-target static binary verification:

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
- **Build From Source** (Apple Silicon Mac + Xcode Command Line Tools `clang++`, via CMake+Ninja or `build_macos.sh`):
  ```bash
  # Option A: CMake + Ninja + CTest
  cmake --preset macos-arm64-release
  cmake --build --preset macos-arm64-release --parallel
  ctest --preset macos-arm64-release --output-on-failure --no-tests=error

  # Option B: Standalone script + installer
  bash mt/build_macos.sh --test     # Builds mt/build_macos/libstellaris_mt.dylib & runs all 6 arm64 test suites
  bash mt/dist/install_macos.sh     # Installs libstellaris_mt.dylib + stellaris_mt.ini & generates launcher helper
  ```

---

## Supply-Chain Security & Binary Verification

Every official release candidate passes a multi-stage automated supply-chain gate before publication (`.github/workflows/ci.yml` & `.github/workflows/release.yml`):

1. **Locked Third-Party Sources**: `security/dependencies.lock.json` locks every tracked file of statically linked `microsoft/mimalloc` (`v2.2.7`, commit `6a53d72d46a1`) by LF-normalized SHA-256 and Git blob OID (`verify_dependencies_lock.py`, read-only in CI).
2. **Dual-Engine Malware Scanning**: Both raw release `.zip` archives and safely extracted binaries/scripts are scanned by **Microsoft Defender** (`scan_defender.ps1`, verifying engine freshness, threat-detection history, and pre/post-scan SHA-256 parity) and **ClamAV** (`verify_security_scans.py`).
3. **CycloneDX 1.5 SBOM & Vulnerability Gating**: Per-platform SBOMs (`sbom-win64.cdx.json`, `sbom-macos-arm64.cdx.json` — explicitly including statically linked `mimalloc` PURL/CPE and root binary digests) and sanitized scan reports (`security-report-win64.json`, `security-report-macos-arm64.json`) are scanned with **Grype** + **`pip-audit`** (re-scanned weekly via `security-rescan.yml`) and attached directly to each GitHub Release.
4. **Cryptographic Build Provenance (ZIPs & Extracted Binaries)**: Releases sign SLSA build provenance via `actions/attest-build-provenance` for **both** the `.zip` packages **and** the standalone `version.dll` / `libstellaris_mt.dylib` binaries, so you can verify an already-installed file in your game folder at any time using [GitHub CLI](https://cli.github.com/):

```powershell
# Verify downloaded release archive OR already-extracted binary directly in your Stellaris folder:
gh attestation verify stellaris_mt_universal_win64.zip --repo tom63001/TrueMultiThreadingStellaris
gh attestation verify version.dll --repo tom63001/TrueMultiThreadingStellaris
gh attestation verify libstellaris_mt.dylib --repo tom63001/TrueMultiThreadingStellaris
```

5. **Code Signing & Privacy Policy**: See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) for Windows Authenticode signing governance (free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/); post-signing PE64 byte-equivalence enforced by `verify_authenticode_equivalence.py`) and our strict zero-network, zero-telemetry offline privacy guarantee.

---

## License

Released under the [MIT License](LICENSE). Third-party notices (Microsoft `mimalloc`, MIT) are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
