# Mandatory Pre-Release Verification Gate

> **Golden Rule**: **NEVER** tag or publish a release (`v*`) from offline unit tests or static signature checks alone, and **NEVER** recompile a fresh unverified binary during `release.yml`. Every release must build **one** clean candidate artifact from committed `HEAD`, pass all **5 stages** below against that exact candidate `version.dll`, and pass `.github/Scripts/verify_release_gate.py`.

---

## Why Offline Unit Tests Alone Are Never Enough

Several of the highest-impact bugs caught in this project passed 100% of synthetic C++ unit tests before failing or regressing inside a real `stellaris.exe` session:
- **Cross-Segment Vtable Rejection (`bc2d804`)**: Patching `CCompositeTrigger::CheckSynchronized` in `.rdata` caused nested composite triggers (`AND` inside `OR`) to hold `version.dll`'s guard VA in slot `25`, outside `stellaris.exe`'s `[text_lo, text_hi)` — only visible when loading real complex nested triggers or via an explicit cross-segment test.
- **Minimized / `fast_hz=0` D3D11 Command-Queue Leak (`b05e2f8`)**: Skipping `CInGameIdler::Render` 100% passed unit pacing logic tests while starving `GfxNewFrame` / D3D11 staging buffer reclamation in live 5,000-star runs (`~180 MB/s` WorkingSet climb).
- **Hover Tooltip Flicker on `MidTickRender` (`bb42c12`, Issue `#3`)**: Clearing `CGui::m_pTopHoveredElement` during skipped `MidTickRender` frames caused visible tooltip strobing during live unpaused hover.
- **Sparse `CEntityPool` Handle Indices vs `num_sys`**: Late-game saves where `num_sys == 980` placed stars still have active star handles in slots `980..999` (`max_id == 999`), caught immediately by live shadow verification (`MTS_DAILY_VERIFY=1`).

---

## Stage 1 — Clean Commit, Versioned Release Notes & Candidate Artifact Build

Never package or test a release candidate from a dirty working copy that may rely on uncommitted headers, stale `.obj` files, or local untracked files.

1. Run `git ls-files --others --exclude-standard -- mt/src mt/test` to confirm zero untracked source/header/test files were omitted, confirm `git status` is clean, update `mts::kMtsPluginVersion` in `mt/src/version_info.h` to `vX.Y.Z`, and add versioned release notes at `mt/dist/release_notes/vX.Y.Z.md`.
2. Push the candidate commit to `main` so `.github/workflows/ci.yml` builds the immutable candidate artifact `stellaris-mt-candidate-win64` (recording `commit_sha`, `version.dll` SHA-256, and `stellaris_mt_universal_win64.zip` SHA-256 in `CANDIDATE_MANIFEST.json`) and verifies all **35** Windows x64 suites + **6** macOS arm64 suites.
3. Also verify clean-room `git worktree` reproducibility locally (`& "$PWD\.github\Scripts\verify_static.ps1" -CleanWorktreeBuild -RequireAllTargets`).

---

## Stage 2 — Dual-Target Static Disassembly & Strict PE64 Forwarder Audit (`verify_all.py`)

Download `stellaris-mt-candidate-win64` from the `ci.yml` run (`$CAND_DIR`) and run `verify_static.ps1` directly against that exact candidate `version.dll` and both local target binaries:

```powershell
& "$PWD\.github\Scripts\verify_static.ps1" -DllPath "$CAND_DIR\version.dll" -RequireAllTargets
```

Every item below must pass with **`0 error(s)`**:
- **PE Header & `.tls` Invariants**:
  - `v4.6.2 (9281)`: `TimeDateStamp == 0x6b12a621`, `SizeOfImage > 0x03500000`, PE TLS `AddressOfIndex` RVA `== 0x0334f560`.
  - `v3.14.1592653 (b9c5)`: `TimeDateStamp == 0x67e6baf7`, `SizeOfImage == 0x03011000`, PE TLS `AddressOfIndex` RVA `== 0x02aefd20` (`504 B` `/GA` slot-0 template).
- **Probe & Optimization Module Disassembly Audit**:
  - `5` inner / `18` outer probe hook partition (`AdvanceTick` at index `0`).
  - **100%** of detour and patch sites across all **16** v4.6.2 top-level modules (**25** optimization submodules, **205** verified sites) and all **9** v3.14 modules (**102** verified sites) match expected bytes, have `stolen >= 5B` with `0` short branches and `0` `ret` instructions, and have **`0` cross-module RVA collisions or byte-range overlaps**.
- **Built DLL PE64 Contract**:
  - Machine `0x8664` (`AMD64`), `PE32+` (`0x20B`), `IMAGE_FILE_DLL` (`0x2000`), static `.tls < 8,192 B/thread`.
  - Normal, delay-load (`0`), and bound imports strictly within `{'KERNEL32.DLL', 'USER32.DLL', 'ADVAPI32.DLL'}`.
  - All **`17/17`** `System32\version.dll` forwarder exports verified (exact name, exact ordinal `@1..@17`, and exact case-sensitive forwarder symbol target).
- **Script & Manifest Hygiene**:
  - `build.bat` and `mt\build.bat` are strictly 7-bit ASCII + `CRLF`, `mt\*.sh` is strictly `LF`, `mt\build\stellaris_mt.ini` does not exist, and `mt/test/windows_test_suites.txt` matches `mt/test/test_*.cpp` 1:1.

---

## Stage 3 — Complete Standalone Unit Test Matrix (`35/35` Windows + `6/6` macOS Suites)

Run `& "$PWD\.github\Scripts\run_windows_test_matrix.ps1" -VerifyRootBuildOutput` (`0` failures across all 35 Windows suites, plus `6/6` macOS arm64 suites via `bash mt/build_macos.sh --test` covering 6 macOS modules / 75 verified sites):
- **Core (`3`)**: `test_hook`, `test_mem_diag`, `test_target_detect`
- **v4.6.2 (`26`)**: `test_distmatrix`, `test_allocator`, `test_scheduler`, `test_ai`, `test_daily`, `test_micro`, `test_s4_daily`, `test_s4_micro`, `test_s4_ai`, `test_s5_daily`, `test_s6_render`, `test_s7m_species_ethic`, `test_s7m_army`, `test_s7m_colony`, `test_s7m_border`, `test_s7_interior`, `test_s7_popmod`, `test_s8a_popmod_lazy`, `test_s8b_fleet_serial`, `test_s8c_pop_daily`, `test_s8d_storm_vis`, `test_s9a_phase4_fleet`, `test_s9b_weapon_target`, `test_s9c_ship_dmgmath`, `test_s9d_sys3d_render`, `test_s9_umbrella`
- **v3.14 (`6`)**: `test_v314_alloc_math`, `test_v314_scheduler`, `test_v314_graph_ai`, `test_v314_daily_micro`, `test_v314_pops_trade`, `test_v314_render`

---

## Stage 4 — Live `stellaris.exe` Validation on the Exact Candidate `version.dll`

Test the **exact candidate `version.dll`** (`$CAND_DIR\version.dll`) inside real `stellaris.exe` (`v4.6.2` and `v3.14.1592653`):

1. **Live Boot, Save Load & Multi-Day/Multi-Month Simulation**:
   - Confirm `stellaris_mt.log` prints `TARGET: ...`, `ver=vX.Y.Z`, and `installed=1 hooks_failed=0` for every enabled module, flat `WorkingSet`/Commit, `0` UI tooltip flicker, and `0` crashes on clean exit.
2. **Live Shadow Verifier Sweep (`MTS_*_VERIFY=1`) & Engine `error.log` Audit**:
   - Enable the runtime shadow verifiers covering every modified subsystem (including `MTS_S9_COMBAT_VERIFY` for Stage 9).
   - Confirm **`0` shadow mismatches** (`shadow_verify_mismatches == 0`) and **`0` new engine thread-safety warnings** in Paradox's `logs\error.log` (`engine_error_log_clean == true`).

---

## Stage 5 — Tagging & Publishing via `.github/workflows/release.yml`

1. Tag the exact verified candidate commit (`git tag -a vX.Y.Z <commit_sha> -m "vX.Y.Z"` and `git push origin vX.Y.Z`).
2. Prepare the live-verification evidence JSON matching `CANDIDATE_MANIFEST.json` (`tag`, `commit_sha`, `dll_sha256`, `zip_sha256`, `static_audit: {v462_errors: 0, v314_errors: 0}`, and `live_runs` with `shadow_verify_mismatches: 0` and `engine_error_log_clean: true`), and validate locally with `python .github\Scripts\verify_release_gate.py`.
3. Trigger `Release (Windows x64 — Verified Candidate Only)` (`workflow_dispatch`) with `tag`, `candidate_run_id`, and `live_evidence_json`, approve the `production` deployment environment, and confirm the post-publish SHA-256 download check passes.
