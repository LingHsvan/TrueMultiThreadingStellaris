# Stellaris Multi-Thread Optimizer (`stellaris_mt.dll` / `version.dll`, `v1.2.0`)

Plug-and-play universal single-binary C++20 runtime performance module for **Stellaris v4.6.2 "Corona Borealis" (`9281`)** and **Stellaris v3.14.1592653 "Circinus" (`b9c5`)** on Windows x64, plus a native **macOS Apple Silicon (`arm64`)** release for **Stellaris v4.6.2 (`9281`)**.

> **Platform & Target Scope**:
> - **Windows x64 (`stellaris_mt_universal_win64.zip` -> `version.dll` + `stellaris_mt.ini`)**: Universal dual-target support for **Stellaris v4.6.2 (`9281`)** (**16 top-level modules** [25 optimization submodules, 205 verified sites]) and **Stellaris v3.14.1592653 (`b9c5`)** (**9 modules** [102 verified sites]).
> - **macOS Apple Silicon `arm64` (`stellaris_mt_v462_macos_arm64.zip` -> `libstellaris_mt.dylib`)**: Prebuilt release archive available directly on GitHub Releases (and buildable from source via CMake `cmake --preset macos-arm64-release` or `bash mt/build_macos.sh`). **Exclusively targets Stellaris v4.6.2 (`9281`)** (`LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2`, **6 modules** [75 verified sites]; v3.14 and Intel Macs are **not** supported on macOS).

---

## Quick Install & How to Use (No Mod Activation, Zero Launch Options)

1. **Open your Stellaris game folder**: In Steam, right-click **Stellaris** → **Manage** → **Browse local files** (the folder containing `stellaris.exe`, e.g. `...\SteamLibrary\steamapps\common\Stellaris\`).
2. **Place `version.dll` and `stellaris_mt.ini` directly next to `stellaris.exe`** (do not leave them inside a subfolder):
   - From a **GitHub Release zip** (`stellaris_mt_universal_win64.zip`): extract `version.dll` and `stellaris_mt.ini` directly into the `Stellaris\` folder (`stellaris_mt.ini` is ready to use out of the box on both v4.6.2 and v3.14.1592653!).
   - From **source build**: run `cmake --preset windows-release && cmake --build --preset windows-release --parallel && cmake --install build/cmake/windows-release --prefix build/cmake/windows-release/stage` (copying from `build\cmake\windows-release\stage\`), or run `build.bat` and copy `version.dll` + `stellaris_mt.ini` from `build\`.
   - *(macOS Apple Silicon `arm64`, v4.6.2 `9281` only)*: unzip `stellaris_mt_v462_macos_arm64.zip` and run `xattr -cr . && bash ./install_macos.sh` in Terminal.
3. **(Optional) Tune `stellaris_mt.ini` in Notepad for your CPU**:
   - **Auto-Tuned Out of the Box (`MTS_SMT_THREADS = 0`)**: Automatically detects and configures Single-CCD AMD 3D V-Cache (`5800X3D` / `7800X3D` / `9800X3D`), Dual-CCD Asymmetric 3D V-Cache (`7950X3D` / `9950X3D`), Symmetric Dual-CCD Non-X3D Ryzen 9 (`5900X`–`9950X`), Intel 12th–15th Gen / Core Ultra Hybrid P+E (`CpuSets` P/E routing + non-AMD Zen-spin gating), and standard multi-core CPUs with zero manual editing.
   - Optional manual override blocks (`[preset_dual_ccd_x3d]`, `[preset_dual_ccd_non_x3d]`, `[preset_intel_hybrid]`, `[preset_low_memory_16gb]`) and `[render_stage6]` `MTS_RENDER_FAST_HZ = 30` remain available in `stellaris_mt.ini`.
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
- **Strict version guard:** Every hook and in-place patch verifies exact machine-code signatures against **Stellaris v4.6.2 (`9281`)** (16 top-level modules / 25 optimization submodules, 205 verified sites on Windows x64; 6 modules, 75 verified sites on macOS arm64) or **Stellaris v3.14.1592653 (`b9c5`)** (9 modules, 102 verified sites on Windows x64) before patching. On any unrecognized game version or executable, it acts as a zero-hook pass-through proxy instead of crashing.
- **Bit-exactness & Cross-Platform Multiplayer verified:**
  - **Stellaris v4.6.2 (`9281`)**: **100.000% SHA-256 bit-identical** `debug_dumpgamestate` parity on 30-day test saves (`9,529,518 bytes`, `0` diffs; `3,846,550` live shadow checks + `15,011+` combat shadow checks, `0` mismatches), 80-year continuous 5,000-star stability run (`2220 -> 2300`, `0` crashes, flat `PeakWS = 5,268 MB`), and `149.7M+` live modded shadow checks on historical v4.6.1 (`25d2`) with `0` mismatches.
  - **Stellaris v3.14.1592653 (`b9c5`)**: **100.000% SHA-256 bit-identical** `debug_dumpgamestate` parity on 30-day test saves (`11,859,109 bytes`, `random_count` delta `0`), plus `4.81M` new-game smoke shadow checks across all 9/9 modules with `0` mismatches.
  - **Cross-OS & Cross-ISA Live Multiplayer**: Verified across **Windows `x64` (AVX2) <-> macOS Apple Silicon `arm64` (NEON)** dual-client live multiplayer over multiple in-game months with **`-deepsyncscan`** enabled and **`0` OOS** (works in mixed lobbies with vanilla peers; having all human players install `stellaris_mt` unlocks full multi-threaded tick speed for the entire lobby).
- **Supply-Chain Provenance & SBOM Verification:** Official GitHub Releases publish CycloneDX 1.5 SBOMs (`sbom-*.cdx.json`), Microsoft Defender + ClamAV + Grype scan reports (`security-report-*.json`), and SLSA build-provenance attestations for both the `.zip` archives and standalone binaries (`gh attestation verify version.dll --repo tom63001/TrueMultiThreadingStellaris` / `gh attestation verify libstellaris_mt.dylib --repo tom63001/TrueMultiThreadingStellaris`).
- **Code Signing & Privacy Policy:** See [CODE_SIGNING_POLICY.md](../../CODE_SIGNING_POLICY.md) (`https://github.com/tom63001/TrueMultiThreadingStellaris/blob/main/CODE_SIGNING_POLICY.md`) for SignPath Foundation Windows Authenticode signing governance, PE64 post-signing byte-equivalence verification, and our strict zero-network, zero-telemetry offline privacy policy.

---

## Verified Performance Highlights (Ryzen 7 5800X3D + RTX 4080, Out-of-the-Box `.ini`)

### Stellaris v4.6.2 (`9281`) — 3-Way `1920×1080` Foreground Visible Benchmarks (`Vanilla` vs `v1.0.0` vs `v1.2.0`, `tpt=1`)

| Regime, Scenario & Metric (`1920×1080` Foreground, `tpt=1`) | Vanilla v4.6.2 | `stellaris_mt` v1.0.0 | `stellaris_mt` v1.2.0 | Speedup / Delta |
|---|---:|---:|---:|---:|
| **[Std `1.0×`] 800-Star Player Save (`9,624` PopGroups, `8,365` Fleets) — Pure Load** | `16.31 s` | `20.08 s` *(G=608>512)* | **`8.86 s`** | **`1.84×` vs Vanilla / `2.27×` vs `v1.0.0`** |
| **[Std `1.0×`] 800-Star Player Save — `90d` Live Sim (`PeakPagefileUsage`)** | `78.34 s` (`7,914 MB`) | **`60.99 s`** (`12,314 MB`) | **`51.25 s` (`8,102 MB`)** | **`v1.0.0` `1.28×` / `v1.2.0` `1.53×` (`-4.11 GB` Commit)** |
| **[Std `1.0×`] 5,000-Star Mega (`17,764` Edges, `25` Portals `<512`) — Pure Load** | `456.10 s` | **`18.68 s`** | **`20.88 s`** | **`v1.0.0` `24.42×` / `v1.2.0` `21.84×` vs Vanilla** |
| **[Std `1.0×`] 5,000-Star Mega — `60d` Live Sim *(Default / `Fast 30Hz`)*** | `72.26 s` | **`34.83 s`** *(no `S5A8` UI)* | **`53.38 s` / `17.64 s`** | **`v1.0.0` `2.07×` / `v1.2.0` `1.35×` (`4.10×` @ `30Hz`)** |
| **[Std `1.0×`] 5,000-Star Mega — Peak Physical RAM / Virtual Commit** | `4,462` / `8,166 MB` | `6,569` / `12,719 MB` | **`6,361` / `8,727 MB`** | **`-3.90 GB` Commit vs `v1.0.0` (`36.9×` fewer sim PFs)** |
| **[Extreme `2.5×`] 1,000-Star `Huge` (`3,822` Edges, `695` Portals) — `RecalcCachedData`** | `6.12 s` | `31.70 s` *(G=512 cap)* | **`2.18 s`** | **`2.81×` vs Vanilla / `14.54×` vs `v1.0.0`** |
| **[Extreme `2.5×`] 1,000-Star `Huge` (`695` Portals) — `90d` Live Sim (`Commit`)** | `43.66 s` (`6,644 MB`) | `58.47 s` (`10,983 MB`) | **`29.58 s` (`7,172 MB`)** | **`1.48×` vs Vanilla / `1.98×` (`-3.81 GB` Commit) vs `v1.0.0`** |
| **[Extreme `2.5×`] 5,000-Star Mega (`25,644` Edges, `1,257` Portals) — `RecalcCachedData`** | `219.34 s` | `1,123.36 s` | **`5.47 s`** | **`40.10×` vs Vanilla / `205.37×` vs `v1.0.0`** |
| **[Extreme `2.5×`] 5,000-Star Mega (`1,257` Portals) — Pure Save Load** | `376.00 s` | `1,141.65 s` | **`23.33 s`** | **`16.12×` load (`8.49×` boot) vs Vanilla** |
| **[Extreme `2.5×`] 5,000-Star Mega (`1,257` Portals) — `60d` Live Sim (`Commit`)** | `169.20 s` (`8,613 MB`) | `> 279.14 s` (`13,057 MB`) | **`83.39 s` (`9,111 MB`)** | **`2.03×` vs Vanilla (`-3.95 GB` Commit vs `v1.0.0`)** |
| **[Doomstack] 6,302-Ship Single-System Battle (`96` Fleets, `10d`) — Galaxy View** | `73.53 s` | `222.70 s` *(`<128` fleet cliff)* | **`16.30 s`** | **`4.51×` vs Vanilla / `13.66×` vs `v1.0.0`** |
| **[Doomstack] 6,302-Ship Single-System Battle (`96` Fleets, `10d`) — 3D Battle View** | `142.67 s` | `276.02 s` | **`71.00 s`** | **`2.01×` vs Vanilla / `3.89×` vs `v1.0.0`** |

> *Why `v1.0.0` vs `v1.2.0` differs across regimes*: `v1.0.0` already delivered **`1.28×–2.07×` faster live simulation** and **`24.42×` faster 5,000-star loading** on standard `1.0×` hyperlane galaxies with `<512` portals and distributed fleets, but hit three early architectural limits on extreme stress saves — (1) a hard `G=512` dense portal matrix cap (`695–1,257` portals in `2.5×` relay networks), (2) a `fleet_count >= 128` parallelism gate that fell back to 1 thread when `6,302` ships converged into `96 < 128` fleets in one solar system, and (3) `mimalloc` `eager_commit=1` (`+3.9–4.1 GB` virtual commit). `v1.2.0` eliminates all three via `<320 KB` zero-cap Sparse CSR, ship-weighted dynamic work-stealing + Stage 9 (`S9A`–`S9D`) combat kernels, and demand-committed 64 KiB slices + `MEM_DECOMMIT`.

- **16 Top-Level v4.6.2 Modules (25 Optimization Submodules, 205 Verified Sites)**:
  - **Stage 3A–5 (`opt_distmatrix`, `opt_allocator`, `opt_scheduler`, `opt_ai`, `opt_daily`, `opt_micro`, `opt_s4_daily`, `opt_s4_micro`, `opt_s4_ai`, `opt_s5_daily`)**: 16T CSR galactic distance matrix; `mimalloc` v2.2.7 demand-commit + `MEM_DECOMMIT` allocator; Clausewitz `WakeFix` + lock-free `TaskSlab` + TTAS + auto X3D / Dual-CCD / Intel P+E topology placement; `<320 KB` L1/L2-resident Forward/Reverse Sparse CSR + Bidirectional/Resumable Dijkstra (zero portal cap); iterative `CTrigger` AST + `.rdata` UAF sanitizer; zero-RFO `CModifier` fusion & sparse incremental `CloakDetect`.
  - **Stage 6 & 6.5 (`opt_s6_render`)**: `S6R1v4` 8T adaptive giant-container GUI mirror (`99.6%+` hit rate), zero-alloc `CullIcons`, `O(N)` solar-system-entry icon compaction (`~80 ms -> ~15 µs`), 8T hover-safe `HandleInput` pre-filter, smooth interactive zoom/system-entry frame budget (`MTS_RENDER_SMOOTH_INTERACT=1`), and optional Smart 30Hz Galaxy FF pacing (`MTS_RENDER_FAST_HZ=30`) + minimized skip.
  - **Stage 7–9 (`opt_s7_monthly` [4 submodules], `opt_s7_interior`, `opt_s7_popmod`, `opt_s8_daily` [4 submodules], `opt_s9_combat` [4 submodules])**: Monthly species/ethic/army/colony/border CSR accelerators, O(N+E) interior civilian BFS, AVX2 `CModifier` clone, demand-driven lazy `CPopGroup` tooltip trees & daily fast-gates, and Stage 9 Phase-4 `SCombatTargetCache` + `<512 KB` 64B `ShipTargetHotEntry` + `_mul128` damage math + frozen-subtick `MidTickRender` dedup & `O(N)` trail/shield compaction.

### Stellaris v3.14.1592653 (`b9c5`) — 2,500-Star & 1,000-Star Late-Game Galaxies (`2450 -> 2451`, 9 Modules, 102 Verified Sites)

| Scenario (`360d` / Save Load) | Vanilla v3.14 | `stellaris_mt` v1.2.0 (9 Modules) | Improvement |
|---|---:|---:|---:|
| **2,500-Star Pure Save Load** | `77.61 s` | **`37.80 s`** (`DistMatrix 41.60 ms`) | **`2.05×` faster load** |
| **2,500-Star 1-Yr Sim (`tpt=1`, Smart 30Hz)** | `265.44 s` | **`165.03 s`** (`458.4 ms/day`) | **`1.61×` faster** (**`-930 MB` RAM**, **`3.90×` less kernel CPU**) |
| **2,500-Star 1-Yr Pure Sim (`tpt=10`)** | `216.95 s` | **`119.15 s`** (`331.0 ms/day`) | **`1.82×` faster** (**`4.54×` less kernel CPU**, **`11.1×` fewer page faults**) |
| **1,000-Star DistMatrix / 1-Yr `tpt=1`** | `602.4 ms` / `145.94 s` | **`6.82 ms`** / **`113.76 s`** | **`88.3×` DistMatrix** / **`1.28×` sim** (`-26.5×` `CModifierNode` stalls) |

---

## Build From Source (CMake + Ninja or Standalone Scripts)

- **Windows x64 (VS 2022 MSVC x64 + MASM64, 35 C++20 unit test suites)**:
  - **CMake + Ninja + CTest**:
    ```powershell
    cmake --preset windows-release
    cmake --build --preset windows-release --parallel
    ctest --preset windows-release --output-on-failure --no-tests=error
    cmake --install build/cmake/windows-release --prefix build/cmake/windows-release/stage
    ```
  - **One-click batch script**: run `build.bat` from the repository root (`build\version.dll` + `build\stellaris_mt.ini`).
- **macOS Apple Silicon `arm64` (Stellaris v4.6.2 `9281` only, 6 C++20 unit test suites)**:
  - **CMake + Ninja + CTest**: `cmake --preset macos-arm64-release && cmake --build --preset macos-arm64-release --parallel && ctest --preset macos-arm64-release --output-on-failure --no-tests=error`
  - **Standalone script**: `bash mt/build_macos.sh --test && bash mt/dist/install_macos.sh`

---

## Troubleshooting

- **Nothing happened / no `stellaris_mt.log`:** Ensure the DLL is named `version.dll` (not `stellaris_mt.dll`) in the exact same folder as `stellaris.exe`, and `stellaris_mt.ini` (not `.ini.example`) is in that same folder with `MTS_MT_LOG = stellaris_mt.log`.
- **Want faster Galaxy-Map fast-forwarding without losing combat FPS?** Uncomment `MTS_RENDER_FAST_HZ = 30` (or `15`) in `[render_stage6]` — solar-system view, pause, camera movement, and mouse/keyboard input automatically run at full native 60–240 FPS!
- **16 GB RAM + Heavy Modpacks (`40+ Mods / 4+ GB Texture Packs + 600+ Stars`, Windows Event 2004 / `0xE0D11001` D3D11 OOM):** Demand-committed `mimalloc` slices save `4–6 GB` of Commit Charge relative to `v1.1.x`'s eager 32 MiB pre-commit policy and early/mid-game commit baselines, **however** heavy modpacks (`40+ mods / 4+ GB texture packs + 600+ stars`) push **even pure vanilla Stellaris (without any plugin)** to `20–22 GB` of system-wide Commit Charge within 10 minutes. On **16 GB RAM** PCs, you **must**: (1) set Windows system Pagefile max size to **`>= 24–32 GB`**, (2) close background commit consumers (`wsl --shutdown` for `WSL2` and browser tabs) before launching, and (3) uncomment **`[preset_low_memory_16gb]` (`MTS_LOW_MEM_MODE = 1`)** in `stellaris_mt.ini`. Set **`MTS_MEM_DIAG = 1`** to log exact `mi_arenas`, `gpu_wc` driver write-combine buffers, `HIGH_COMMIT_GUARD` pre/post purge deltas, and `large16m_by_dll` caller-DLL `VirtualAlloc >= 16 MiB` attribution to `stellaris_mt.log`.
- **Bisecting a mod conflict or v3.14 behavior:** Set any individual module (`MTS_OPT_AI`, `MTS_OPT_DAILY`, `MTS_OPT_MICRO`, `MTS_OPT_S4_DAILY`, `MTS_OPT_S4_MICRO`, `MTS_OPT_S4_AI`, `MTS_OPT_S5_DAILY`, `MTS_OPT_S6_RENDER`, `MTS_OPT_S7_MONTHLY`, `MTS_OPT_S7_INTERIOR`, `MTS_OPT_S7_POPMOD`, `MTS_OPT_S8_DAILY`, `MTS_OPT_S9_COMBAT`, `MTS_OPT_V314_POPS`, `MTS_OPT_V314_TRADE`, `MTS_OPT_ALLOCATOR`, `MTS_OPT_DISTMATRIX`, or any sub-toggle listed in `stellaris_mt.ini.example`) to `0` in `stellaris_mt.ini` and relaunch.
