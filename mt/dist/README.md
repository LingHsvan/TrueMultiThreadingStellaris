# Stellaris Multi-Thread Optimizer (`stellaris_mt.dll` / `version.dll`, `v1.2.0`)

Plug-and-play universal single-binary C++20 runtime performance module for **Stellaris v4.6.2 "Corona Borealis" (`9281`)** and **Stellaris v3.14.1592653 "Circinus" (`b9c5`)** on Windows x64.

> **Platform & Target Scope**:
> - **Windows x64 (`version.dll` + `stellaris_mt.ini`)**: Universal dual-target support for **Stellaris v4.6.2 (`9281`)** (20 modules, 205 verified sites) and **Stellaris v3.14.1592653 (`b9c5`)** (9 modules, 102 verified sites).
> - **macOS Apple Silicon `arm64` (`libstellaris_mt.dylib`, built from source via `mt/build_macos.sh`)**: **Exclusively targets Stellaris v4.6.2 (`9281`)** (`LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2`, 6 modules, 75 ARM64 hooks; v3.14 is **not** supported on macOS).

---

## Quick Install & How to Use (No Mod Activation, Zero Launch Options)

1. **Open your Stellaris game folder**: In Steam, right-click **Stellaris** → **Manage** → **Browse local files** (the folder containing `stellaris.exe`, e.g. `...\SteamLibrary\steamapps\common\Stellaris\`).
2. **Place `version.dll` and `stellaris_mt.ini` directly next to `stellaris.exe`** (do not leave them inside a subfolder):
   - From a **GitHub Release zip** (`stellaris_mt_universal_win64.zip`): extract `version.dll` and `stellaris_mt.ini` directly into the `Stellaris\` folder (`stellaris_mt.ini` is ready to use out of the box on both v4.6.2 and v3.14.1592653!).
   - From **source build**: copy `mt\build\stellaris_mt.dll` → `version.dll` and `mt\dist\stellaris_mt.ini.example` → `stellaris_mt.ini` (or run `build.bat` and copy from `build\`).
3. **(Optional) Tune `stellaris_mt.ini` in Notepad for your CPU**:
   - **Single-CCD AMD 3D V-Cache** (`5800X3D` / `5700X3D` / `7800X3D` / `9800X3D`) or standard 6–8 core CPUs — **active by default; no changes needed**.
   - **Dual-CCD AMD 3D V-Cache** (`7950X3D` / `9950X3D`) — remove the leading `# ` on each line under `[preset_dual_ccd_x3d]` and save.
   - **Dual-CCD Non-X3D AMD Ryzen 9** (`5900X` / `5950X` / `7900X` / `7950X` / `9900X` / `9950X`) — already runs Main + Normal workers unpinned across both CCDs with `BelowNormal` offloaded to CCD1 by default; optionally remove the leading `# ` under `[preset_dual_ccd_non_x3d]` to scale `MTS_SMT_THREADS` to `14–16`.
   - **Intel Hybrid / Non-AMD** (`13900KF` / `14900KF` / Core Ultra) — remove the leading `# ` on each line under `[preset_intel_hybrid]` and save.
4. **Launch Stellaris normally** from Steam or the Paradox Launcher (**no mod activation in Launcher and no launch options needed**). Open `stellaris_mt.log` beside `stellaris.exe` to confirm:
   - Line 1 shows `stellaris_mt v1.2.0 initialized (... target=v4.6.2-9281 ...)` or `target=v3.14.1592653-b9c5`
   - `CONFIG: loaded N keys from ...\stellaris_mt.ini`
   - Every enabled `OPT MODULE` reports `installed=1 hooks_failed=0`.

### Uninstall

Delete `version.dll` and `stellaris_mt.ini` (and optional `stellaris_mt.log`) from your Stellaris directory. Zero game files are modified on disk.

---

## Configuration Precedence & Safety

- **Environment variables ALWAYS win over `stellaris_mt.ini`.** Any `MTS_*` variable already present in the process environment is never overwritten by `stellaris_mt.ini`.
- **Zero-overhead pass-through default:** If `stellaris_mt.ini` is not present beside `version.dll` and no `MTS_*` environment variables are set, no hooks or patches are installed.
- **Strict version guard:** Every hook and in-place patch verifies exact x64 machine-code signatures against **Stellaris v4.6.2 (`9281`)** (20 modules, 205 verified sites) or **Stellaris v3.14.1592653 (`b9c5`)** (9 modules, 102 verified sites) before patching. On any unrecognized game version or executable, it acts as a zero-hook pass-through proxy instead of crashing.
- **Bit-exactness verified:**
  - **Stellaris v4.6.2 (`9281`)**: **100.000% SHA-256 bit-identical** `debug_dumpgamestate` parity on 30-day test saves (`9,529,518 bytes`, `0` diffs; `3,846,550` live shadow checks, `0` mismatches), 80-year continuous 5,000-star stability run (`2220 -> 2300`, `0` crashes, flat `PeakWS = 5,268 MB`), and `149.7M+` live modded shadow checks on v4.6.1 (`25d2`) with `0` mismatches.
  - **Stellaris v3.14.1592653 (`b9c5`)**: **100.000% SHA-256 bit-identical** `debug_dumpgamestate` parity on 30-day test saves (`11,859,109 bytes`, `random_count` delta `0`), plus `4.81M` new-game smoke shadow checks across all 9/9 modules with `0` mismatches.

---

## Verified Performance Highlights (Ryzen 7 5800X3D + RTX 4080, Out-of-the-Box `.ini`)

### Stellaris v4.6.2 (`9281`) — 3-Way `1920×1080` Foreground Visible Benchmarks (`Vanilla` vs `v1.0.0` vs `v1.2.0`, `tpt=1`)

| Scenario & Metric (`1920×1080` Foreground, `tpt=1`) | Vanilla v4.6.2 | `stellaris_mt` v1.0.0 | `stellaris_mt` v1.2.0 | `v1.2.0` Improvement |
|---|---:|---:|---:|---:|
| **1,000-Star `Huge` (`2.5×` Hyperlanes, `695` Portals) — `RecalcCachedData`** | `6.12 s` | `31.70 s` *(G=512 cap)* | **`2.18 s`** | **`2.81×` vs Vanilla / `14.54×` vs `v1.0.0`** |
| **1,000-Star `Huge` (`2.5×` Hyperlanes, `695` Portals) — `90d` Live Sim** | `43.66 s` (`485.1 ms/d`) | `58.47 s` (`649.7 ms/d`) | **`29.58 s` (`328.7 ms/d`)** | **`1.48×` vs Vanilla / `1.98×` vs `v1.0.0`** |
| **1,000-Star `Huge` — Peak Physical RAM / Virtual Commit** | `4,890` / `6,644 MB` | `5,319` / `10,983 MB` | **`5,084` / `7,172 MB`** | **`-3.81 GB` Commit vs `v1.0.0`** |
| **5,000-Star Mega (`2.5×` Hyperlanes = `25,644` Edges, `1,257` Portals) — `RecalcCachedData`** | `219.34 s` | `1,123.36 s` | **`5.47 s`** | **`40.10×` vs Vanilla / `205.37×` vs `v1.0.0`** |
| **5,000-Star Mega (`2.5×` Hyperlanes) — Pure Save Load (`Launch -> Playable`)** | `376.00 s` (`400.49 s`) | `1,141.65 s` (`1,164.11 s`) | **`23.33 s` (`47.15 s`)** | **`16.12×` load (`8.49×` boot) vs Vanilla** |
| **5,000-Star Mega (`2.5×` Hyperlanes) — `60d` Live Sim** | `169.20 s` (`2,819.9 ms/d`) | `> 279.14 s` *(timeout)* | **`83.39 s` (`1,389.8 ms/d`)** | **`2.03×` vs Vanilla (`85.6×` fewer sim page faults)** |
| **5,000-Star Mega — Peak Physical RAM / Virtual Commit** | `5,369` / `8,613 MB` | `7,142` / `13,057 MB` | **`6,528` / `9,111 MB`** | **`-3.95 GB` Commit vs `v1.0.0`** |
| **6,302-Ship Single-System Battle (`10d`) — Galaxy View (`sys=-1`)** | `73.53 s` | `222.70 s` | **`16.30 s`** | **`4.51×` vs Vanilla / `13.66×` vs `v1.0.0`** |
| **6,302-Ship Single-System Battle (`10d`) — 3D Battle View (`sys=125`)** | `142.67 s` | `276.02 s` | **`71.00 s`** | **`2.01×` vs Vanilla / `3.89×` vs `v1.0.0`** |

- **L1/L2-Resident Sparse CSR (`opt_ai`)**: Packs `N=975, E=3,818, G=662` into **`48.8 KB` (`0.202 ms`)** and `N=4,969, E=25,644, G=1,234` into **`320.1 KB` (`1.310 ms`)**, eliminating `O(K^3)` Floyd-Warshall, `O(N^2)` portal tables, and `v1.0.0`'s `512`-portal cap (`0` fallbacks).
- **Stage 9 Massive Fleet Combat & 3D Battle Render (`MTS_OPT_S9_COMBAT=1`)**: Combines Phase-4 `SCombatTargetCache` dedup, `<512 KB` 64B `ShipTargetHotEntry` L2 table, `_mul128` 128-bit fixed-point damage math, and frozen-subtick duplicate `MidTickRender` suppression + `O(N)` trail/shield compaction (`0` mismatches across `15,011+` live shadow checks; `-1.91 GB` physical RAM & `-3.92 GB` commit charge vs `v1.0.0` in 3D view).

### Stellaris v3.14.1592653 (`b9c5`) — 2,500-Star & 1,000-Star Late-Game Galaxies (`2450 -> 2451`)

| Scenario (`360d` / Save Load) | Vanilla v3.14 | Full MT v1.1.0 (9 Modules) | Improvement |
|---|---:|---:|---:|
| **2,500-Star Pure Save Load** | `77.61 s` | **`37.80 s`** (`DistMatrix 41.60 ms`) | **`2.05×` faster load** |
| **2,500-Star 1-Yr Sim (`tpt=1`, Smart 30Hz)** | `265.44 s` | **`165.03 s`** (`458.4 ms/day`) | **`1.61×` faster** (**`-930 MB` RAM**, **`3.90×` less kernel CPU**) |
| **2,500-Star 1-Yr Pure Sim (`tpt=10`)** | `216.95 s` | **`119.15 s`** (`331.0 ms/day`) | **`1.82×` faster** (**`4.54×` less kernel CPU**, **`11.1×` fewer page faults**) |
| **1,000-Star DistMatrix / 1-Yr `tpt=1`** | `602.4 ms` / `145.94 s` | **`6.82 ms`** / **`113.76 s`** | **`88.3×` DistMatrix** / **`1.28×` sim** (`-26.5×` `CModifierNode` stalls) |

### Stellaris v4.6.1 (`25d2`) Historical Deep-Dive — 5,000-Star Year-2700 Save (`53,678` ships)

| Configuration | Save Load | 1-Year Sim (`360d`) | Speedup vs Vanilla `tpt=1` |
|---|---:|---:|---:|
| Vanilla (`tpt=1`, default render) | 492.2 s | 547.11 s | 1.00× |
| Vanilla (`tpt=10`, pure sim) | 520.5 s | 394.38 s | 1.39× |
| **Stage 3A+3B+4 (`tpt=1`, `MTS_MIDTICK_RENDER_HZ=15`)** | **49.8 s (`9.9×`)** | **194.88 s** | **`2.81×`** |
| **Stage 3A+3B+4 (`tpt=1`, `MTS_MIDTICK_RENDER_HZ=0`)** | **50.0 s (`9.8×`)** | **169.10 s** | **`3.24×`** |
| **Stage 3A+3B+4 (`tpt=10`, pure sim)** | **50.4 s (`10.3×`)** | **140.25 s** | **`3.90×` (`2.81×` vs `tpt=10`)** |
| **Stage 3A+3B+4+5 (`tpt=10`, pure sim)** | **52.4 s (`9.9×`)** | **120.65 s** | **`4.53×` (`3.27×` vs `tpt=10`)** |
| **Stage 3A+3B+4+5+6 (`tpt=1`, live D3D11 + Smart Galaxy FF `30 Hz`)** | **~52 s (`9.5×`)** | **~126 s (`350.8 ms/d` 40d)** | **`~4.34×` (live playable D3D11!)** |
| **Stage 3A+3B+4+5+6 (`tpt=1`, live D3D11 + Smart Galaxy FF `15 Hz`)** | **~50 s (`9.8×`)** | **~118 s (`328.4 ms/d` 40d)** | **`~4.63×` (live playable D3D11!)** |

**Stage 6 + 6.5 Render Pipeline & Interactive Smoothness Highlights (`MTS_OPT_S6_RENDER=1`, `opt_s6_render`):**
- **Pure Render Pipeline Speedup (unthrottled native FPS, 5,000-star Y2700 live D3D11)**: Total render cost reduced from `10.19 s -> 8.38 s` (**`-17.7%`** pure render speedup with ZERO throttling; `MidTickRender` `13.31 -> 10.7 ms/frame`, total 40d wall sim `18.87 s -> 17.56 s`) via:
  - `S6R1v4` Adaptive Per-Parent Giant-Container Mirror (8-thread parallel visibility pre-scan over the 4,967-star container with **99.6% hit rate**, O(1) 1-cache-line direct-parent invalidation immune to HUD churn, zero hidden-grandchild expansion on mega galaxies, and devirtualized/hoisted emit),
  - `S6R2` zero-alloc `CullIcons` (eliminates 4 MB/frame heap zero/free & skips GalacticObjMapIcons in 1 check),
  - `S6R6` `CMapIconManager::UpdateGalacticObjIcons` + `UpdateIconArray` (**eliminates ~80 ms `O(N^2)` solar-system-entry freeze -> `~15 µs` `O(N)` compaction**, instant 2 ns return in solar-system view, and **67% off-screen viewport gating** with frame-1 refresh on re-entry),
  - `S6R3b-v2` 8-thread parallel read-only pre-filter over `176k` widgets in `CGui::HandleInput` + `S6R4` cached `GetDoubleClickTime` (`99%` syscalls removed).
- **Smooth Interactive Zoom & System-Entry (`MTS_RENDER_SMOOTH_INTERACT=1`, default ON with `MTS_OPT_S6_RENDER=1`)**: During active zoom, pan, mouse-wheel (`WM_MOUSEWHEEL`), or solar-system-entry bursts (single-player only, speed ≥ Fast, unpaused), `S6R7` (`CInGameIdler::UpdateTickSpeed`) guarantees ≥1 rendered frame and smooth tick pacing (~50 ms budget) so camera zoom/system-entry stays smooth without starving the render thread, while restoring full unthrottled fast-forward speed 400 ms after interaction ends (0 overhead when hands-free).
- **Smart Galaxy-Map Fast-Forward Pacing (`MTS_RENDER_FAST_HZ=30` or `15`)**: Lock-step synchronizes `HandleInput` (cuts 176k-widget scans by **-90.1%** on 5,000-star Y2200), `CMapIconManager::Update`, `CInGameIdler::Render`, and 1 ms RDTSC zero-syscall `ShouldRenderMidTick` pre-gate (`S6R5c`). Cuts Y2700 live D3D11 total render time by **`-51.7%`** (`10.19 s -> 4.93 s`, Outer loop `-68.2%` to `0.72 s`), and accelerates 5,000-star Y2200 1-year (`tpt=1`, `30 Hz`) to **`21.98 s` (`61.06 ms/day` / `2.73 yr/min`, `2.12×` faster than Stage 6 v1's `129.49 ms/day`)**. Window-scoped 16 ms input detection eliminates background desktop false wakeups while instantly restoring full native 60–240 FPS on any focus/cursor/wheel/key/camera activity.
- **Minimized Window Render Skip (zero-syscall SDL2 `SDL_WINDOW_MINIMIZED` + 16 ms cached `IsIconic`)**: On 5,000-star Y2200 (`180d`, `tpt=1`, minimized), slashes outer-loop render/GUI waste by **`-81.7%`** (`6.74 s -> 1.23 s`), accelerating total simulation by **`1.64×`** (`78.0 -> 47.6 ms/day`).

**Per-Stage 1-Year Highlights (Stage 5, `tpt=10`, 5,000 stars, 53k+ ships, 36 wars):**
- **Save Load (`RecalcGalacticDistanceMatrix`)**: `520.5 s -> 52.4 s` (**`9.9×`**)
- **`UpdateAI` (`CAICountry`)**: `164.98 s -> 15.56 s` (**`10.61×`**)
- **`AdvanceTick` (pure sim loop)**: `375.51 s -> 104.29 s` (**`3.60×`**)
- **`DailyUpdate`**: `136.27 s -> 47.22 s` (`131.5 ms/day`, **`2.89×`**, `-26.3%` vs Stage 4)
- **`MonthlyUpdate`**: `13.13 s -> 8.63 s` (**`1.52×`**)
- **`WaitGroup::Wait` (main-thread barrier stalls)**: `97.98 s -> 22.69 s` (**`4.32×`**, `-34.7%` vs Stage 4)
- **OS Page Faults**: `22.27M -> 1.75M` (**`12.7×` reduction**)
- **5,000-Star Early-Game 20-Year Stress (`2200 -> 2220`, 7,200d / 72,018 ticks, `tpt=1`, `0 Hz`)**: `730.9 s` total sim (`394.7 s` pure `AdvanceTick` = `54.8 ms/day`, `DailyUpdate = 36.4 ms/day`, `0` crashes)
- **Full 5,000-Star Galaxy Creation & Y2200→Y2700 Maturation (`generate-lategame`)**: `1,778.63 s (29.6 min) -> 344.76 s (5.75 min)` (**`5.16×` faster**, `-23.9 min` saved; `4× Recalc cached data` `669.5 s -> 6.17 s = 108.6×`, fresh Y2200 galaxy ready in `79.3 s` = `~17.5×`, `8.61×` less total CPU compute)

*(Stage 5 1-year run completed under 3.15 background host cores; quiet-host 30-day Stage 5 pure-sim rate measured `292.8 ms/day` = `~105.4 s/yr` with `DailyUpdate = 122.1 ms/day`.)*

---

## Troubleshooting

- **Nothing happened / no `stellaris_mt.log`:** Ensure the DLL is named `version.dll` (not `stellaris_mt.dll`) in the exact same folder as `stellaris.exe`, and `stellaris_mt.ini` (not `.ini.example`) is in that same folder with `MTS_MT_LOG = stellaris_mt.log`.
- **Want faster Galaxy-Map fast-forwarding without losing combat FPS?** Uncomment `MTS_RENDER_FAST_HZ = 30` (or `15`) in `[render_stage6]` — solar-system view, pause, camera movement, and mouse/keyboard input automatically run at full native 60–240 FPS!
- **16 GB RAM + 40+ Workshop Mods (Windows Event 2004 / `0xE0D11001` D3D11 OOM):** Uncomment `[preset_low_memory_16gb]` (`MTS_LOW_MEM_MODE = 1`) in `stellaris_mt.ini`, ensure your Windows Pagefile max size is `>= 24–32 GB` (and close background commit consumers like `vmmemWSL` via `wsl --shutdown`), and set `MTS_MEM_DIAG = 1` to log `VirtualQuery` `MEM_COMMIT` / `PrivateUsage` diagnostics directly to `stellaris_mt.log`.
- **Bisecting a mod conflict or v3.14 behavior:** Set any individual module (`MTS_OPT_AI`, `MTS_OPT_DAILY`, `MTS_OPT_MICRO`, `MTS_OPT_S4_DAILY`, `MTS_OPT_S4_MICRO`, `MTS_OPT_S4_AI`, `MTS_OPT_S5_DAILY`, `MTS_OPT_S6_RENDER`, `MTS_OPT_V314_POPS`, `MTS_OPT_V314_TRADE`, `MTS_OPT_ALLOCATOR`, `MTS_OPT_DISTMATRIX`, or any sub-toggle such as `MTS_OPT_TRIGGER_UAF_GUARD` or `MTS_OPT_S5_FLEET_MIDTICK` listed in `stellaris_mt.ini.example`) to `0` in `stellaris_mt.ini` and relaunch.
