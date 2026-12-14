# General Instructions (`TrueMultiThreadingStellaris`)

- `REPO-ROOT` refers to the root directory of this repository.
- `MT-ROOT` refers to `REPO-ROOT/mt` (containing `src/`, `src/v314/`, `test/`, `tools/`, `third_party/mimalloc/`, `dist/`, `build.bat`, and `verify_all.py`).
- Start with `REPO-ROOT/AGENTS.md` and `REPO-ROOT/.github/KnowledgeBase/Index.md` to locate the exact module contract before making architectural or low-level changes.
- Before writing to any source file, **read it again** to respect parallel edits by developers or sibling agents.
- Run tasks end-to-end without asking unnecessary questions unless requirements directly conflict and cannot be resolved from the binary/codebase facts.

---

## Quality Control & Fail-Fast Philosophy

1. **Crash Early in Unit Tests; Fail Safe at the PE Boundary**:
   - In unit tests (`mt/test/test_*.cpp`), never mask invariant violations, race conditions, or signature mismatches behind defensive fallbacks. Failing fast with an explicit `[FAIL]` diagnostic and non-zero exit code is how regressions are caught.
   - At runtime inside `stellaris.exe`, `mts::detect_stellaris_target` (`mt/src/target_detect.cpp`) and per-site 12-byte prologue checks (`mts::mts_install_detour` / `mts::mts_apply_code_patch` in `mt/src/hook.cpp`) enforce hard fail-safe boundaries: if a binary timestamp or prologue does not match, refuse to patch cleanly rather than corrupting `.text`.
2. **Bit-Exact Simulation Equivalence**:
   - Never trade simulation fidelity for speed. All simulation hooks must preserve deterministic fixed-point math (`CFixedPoint` $\times 100000$), tie-breaking order (e.g., `(int64_t dist, uint16_t hops)`), and RNG consumption semantics.
   - New or modified simulation fast paths must support or pass live shadow verification (`MTS_*_VERIFY=1`) with **`0` mismatches**.
3. **Strict PE Dependency Hygiene**:
   - `stellaris_mt.dll` (deployed as `version.dll`) compiles with static CRT (`/MT`) and static `mimalloc` (`MI_STATIC_LIB`, `MI_WIN_USE_FLS`).
   - Its PE import table must contain **only** `KERNEL32.dll`, `USER32.dll`, and `ADVAPI32.dll`, and its PE export table must forward **all `17/17`** `System32\version.dll` symbols (`mt/src/version_proxy.def`).

---

## External Tools, Build Isolation & Environment Context (Windows x64)

- **Always prefer the repository helper scripts** under `REPO-ROOT/.github/Scripts/`:
  - Isolated single-suite compile + run (parallel-agent safe, unique `/Fo` + `/Fd` scratch outside `mt/build/`):
    ```powershell
    & "$PWD\.github\Scripts\build_isolated_test.ps1" -Test test_hook
    ```
  - Static `.bat` encoding, PE export/import, and dual-target `verify_all.py` audit:
    ```powershell
    & "$PWD\.github\Scripts\verify_static.ps1"
    ```
  - Read-only PE64 RVA disassembler, `.pdata` checker, and 12-byte C++ signature generator (prefer `py -3` on Windows to bypass any `WindowsApps\python.exe` Store alias):
    ```powershell
    py -3 "$PWD\.github\Scripts\inspect_rva.py" --target 4.6.2 --rva 0x002ee290
    ```
- **DO NOT** run `mt\build.bat` or compile directly into `mt\build\obj\` while parallel workers are active — concurrent `cl.exe` processes sharing `mt\build\obj\vc140.pdb` fail with `C1041` or corrupt `.obj` inputs mid-link.
- **DO NOT** place `stellaris_mt.ini` inside `mt\build\` (`test_hook.exe` asserts that no `stellaris_mt.ini` sits next to the test binary).
- **Optional Local Developer Environments vs Hermetic CI**:
  - CI builds and runs standalone unit tests on `windows-latest` **without** `stellaris.exe` installed. Never make hardcoded local paths a requirement for CI builds or default unit test success.
  - Local developer machines may optionally have `Stellaris` / `Stellaris_4.6.2` (`9281`) / `Stellaris_3.14` (`b9c5`) installations and an untracked local `bench/` harness for `verify_all.py` static binary audits and live downstream game verification. Never commit gitignored runtime artifacts (`*.sav`, `*.log`, `version.dll`, `stellaris_mt.ini`, or local benchmark/capture directories).

---

## Mandatory Guidelines & Knowledge Base Routing

Follow these documents strictly when working in their domain:

### Operational Guidelines (`REPO-ROOT/.github/Guidelines/`)
- **Win64 ABI, Detour Prologue Rules, Vtable Guards, Lock-Free CSR & Dual-CCD Scheduling**:
  - `REPO-ROOT/.github/Guidelines/Win64_ABI_And_Detours.md`
- **Building, Parallel Agent Scratch Isolation, `.bat` CP936 Pitfalls & Git SHA-256 Rules**:
  - `REPO-ROOT/.github/Guidelines/Building_And_Parallel_Testing.md`
- **Mandatory 5-Stage Pre-Release Verification Gate (Clean Worktree + Live `stellaris.exe`)**:
  - `REPO-ROOT/.github/Guidelines/PreRelease_Verification_Gate.md`

### Architecture & Post-Mortem Knowledge Base (`REPO-ROOT/.github/KnowledgeBase/`)
- **Knowledge Base Entry & Internal API Selection**:
  - `REPO-ROOT/.github/KnowledgeBase/Index.md`
- **Universal Dual-Target Architecture (`V462_9281` 16 Top-Level Modules / 25 Optimization Submodules, 205 Verified Sites + `V314_B9C5` 9 Modules, 102 Verified Sites; macOS `arm64` `V462_9281` 6 Modules, 75 Verified Sites)**:
  - `REPO-ROOT/.github/KnowledgeBase/KB_Architecture_UniversalDualTarget.md`
- **Clausewitz Tick Model (`1 day = 10 ticks`), Sparse `CEntityPool` Handles, `/GA` vs Dynamic PE TLS & `MidTickRender`**:
  - `REPO-ROOT/.github/KnowledgeBase/KB_Clausewitz_TickAndTlsModel.md`
- **Frequency-Ranked Production Post-Mortems & Lessons Learned (`# !!!LEARNING!!!`)**:
  - `REPO-ROOT/.github/KnowledgeBase/Lessons_Learned.md`

---

## Conventions for Maintaining Documentation

- Keep `Guidelines/*.md` focused on enforceable engineering rules, operational commands, and verification gates.
- Keep `KnowledgeBase/KB_*.md` focused on binary contracts, engine data layouts, module responsibilities, and cross-module invariants.
- Record every new non-trivial production bug root cause in `REPO-ROOT/.github/KnowledgeBase/Lessons_Learned.md` (incrementing the counter in `# Orders` if it matches an existing class of bug, or adding a `[1]` entry and `# Refinements` section if new).
- When mentioning a C++ symbol in Markdown, qualify its namespace (`mts::...` or `mts::v314::...`) and cite the header or `.cpp` file defining it.
