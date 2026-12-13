## Stellaris Multi-Thread Optimizer `__TAG__` (Universal: Stellaris v4.6.2 / `9281` & v3.14.1592653 / `b9c5`, Windows x64)

Plug-and-play universal single-binary C++20 runtime performance & multi-threading optimizer (`version.dll` + `stellaris_mt.ini`) for Windows x64. Zero gameplay rule cuts, no checksum changes (`9281` / `b9c5` unchanged), strict x64 machine-code signature verification, and **100% bit-exact gamestate parity**.

> Copy this template to `mt/dist/release_notes/vX.Y.Z.md` when preparing release `vX.Y.Z`, and list the exact modules, benchmark target builds (`v4.6.2` / `v3.14.1592653`), and live shadow-verifier evidence for `vX.Y.Z`.

### What's New in `__TAG__`
- **Universal Single-Binary Dual-Version Support**: **Stellaris v4.6.2 "Corona Borealis" (`9281`)** (20 optimization modules) and **Stellaris v3.14.1592653 "Circinus" (`b9c5`)** (9 optimization modules), with zero-hook safe pass-through on any unknown executable.
- *(Fill in release highlights and benchmark numbers tied to their exact game version & hardware)*

### Quick Install & How to Use
1. In Steam, right-click **Stellaris** -> **Manage** -> **Browse local files**.
2. Extract **`version.dll`** and **`stellaris_mt.ini`** from **`stellaris_mt_universal_win64.zip`** directly beside `stellaris.exe`.
3. Launch Stellaris normally (`MTS_SMT_THREADS = 0` auto-tunes AMD X3D, Dual-CCD Ryzen 9, Intel Hybrid P+E, and homogeneous CPUs out of the box).

---

## 群星（Stellaris）多线程性能优化插件 `__TAG__`（双版本通用版：v4.6.2 `9281` & v3.14.1592653 `b9c5`，Windows x64）

- *(在此填写对应版本的中文更新要点与实机测试结果)*

---

### Build Provenance & SHA-256 Checksums / 构建来源与文件校验和

- **Source Commit**: `__COMMIT_SHA__`

```text
__DLL_SHA256__  version.dll
__ZIP_SHA256__  stellaris_mt_universal_win64.zip
__MACOS_DYLIB_SHA256__  libstellaris_mt.dylib
__MACOS_ZIP_SHA256__  stellaris_mt_v462_macos_arm64.zip
```
