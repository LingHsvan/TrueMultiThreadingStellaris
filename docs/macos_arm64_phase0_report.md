# TrueMultiThreadingStellaris (`stellaris_mt`) macOS ARM64 — Phase 0 实机 PoC 与热点基线报告

- **测试日期**：2026-12-13
- **目标主机**：Apple Silicon **M5** (`ARM64_T8142`) / macOS **27.2.1** (`BuildVersion 26B131`) / SIP **enabled**
- **Git 分支**：`feat/macos-arm64`

---

## 1. 宿主二进制与系统环境盘点

### 1.1 M5 硬件与内核参数（`sysctl` 实测）
- `machdep.cpu.brand_string`: `Apple M5`
- `hw.nperflevels`: `2`
  - `hw.perflevel0`: `name = "Super"`, `physicalcpu = 4`, `logicalcpu = 4`, `l2cachesize = 16777216` (16 MiB)
  - `hw.perflevel1`: `name = "Efficiency"`, `physicalcpu = 6`, `logicalcpu = 6`, `l2cachesize = 6291456` (6 MiB)
- `hw.cachelinesize`: `128` 字节（注：内核返回 `int64_t`，使用 `sysctlbyname` 时缓冲区须为 8 字节）
- `hw.pagesize`: `16384` 字节（16 KiB）

### 1.2 本地 Steam `stellaris.app` Mach-O 盘点
- **路径**：`/Users/linghsvan/Library/Application Support/Steam/steamapps/common/Stellaris/stellaris.app/Contents/MacOS/stellaris`
- **原始备份**：同目录 `stellaris.orig`，SHA-256 = `c621723d9c8e0c1cd153319208d30a9dfbb9e63675be86f9d0ae7debeaa7fe1b`
- **游戏版本**（`launcher-settings.json`）：**Cygnus v4.5.2 (9776)**
- **Mach-O 形态**：Universal Binary (`x86_64` + `arm64`)，`arm64` 切片未完全剥离符号表（`nm -arch arm64` 共 `341,307` 条符号）
- **`arm64` Mach Header**：`MH_MAGIC_64`, `CPU_TYPE_ARM64`, `CPU_SUBTYPE_ARM64_ALL (0x00)`（非 `arm64e`）, `MH_EXECUTE`, `PIE`, `MH_HAS_TLV_DESCRIPTORS`
- **16B `LC_UUID`**：`E648CE69-03FA-3458-BC95-434D578F36A9`
- **段边界**：
  - `__TEXT`: `vmaddr = 0x100000000`, `vmsize = 0x02ff8000` (50,298,880 B), `__text` 起始文件偏移 `38488`（Header + Load Commands 占用 `32 + 5616 = 5648` B，剩余 **32,840 B** 全零填充空间可用于注入 `LC_LOAD_WEAK_DYLIB`）
  - `__DATA_CONST`: `vmaddr = 0x102ff8000`, `vmsize = 0x002a4000`
  - `__DATA`: `vmaddr = 0x10329c000`, `vmsize = 0x005e0000`（含 `__thread_vars` / `__thread_ptrs` / `__thread_data` / `__thread_bss`）
- **原版代码签名与权限**：`flags=0x20002(adhoc,linker-signed)`，**未启用 Hardened Runtime**，**无 entitlements**，**未启用** `dyld-ro`、`hardened-heap` 或 `checked-allocations`。

---

## 2. 最小注入与 W^X / `MAP_JIT` 实机冒烟测试结果

使用自研 `mt/tools/insert_dylib_weak.c` 向 `arm64` 切片注入 `LC_LOAD_WEAK_DYLIB` (`@loader_path/libpoc_wx.dylib`)，并在脱离 `.app` 包的 `/tmp` 中对通用二进制执行无 `--options runtime` 的 Ad-hoc 重签后移回 `Contents/MacOS/stellaris`。

### 关键发现（签名陷阱与规避）
- 若直接在 `stellaris.app/Contents/MacOS/stellaris` 上就地执行 `codesign --force --sign -`，`codesign` 会将其按 `.app` Bundle 处理并因 `Contents/MacOS/console_history.txt` 未签名而保持原 `0x20002(adhoc,linker-signed)` 标志，导致 `dyld` 首行读取 `__TEXT` 时被内核以 `SIGKILL (Code Signature Invalid / Invalid Page)` 终止。
- 在 `/tmp` 目录外独立对该 Mach-O 文件执行 `codesign --force --sign -`（产出 `flags=0x2(adhoc)`, `valid on disk`）再移回 `Contents/MacOS/stellaris` 后，**SIP 开启状态下正常启动且无任何 AMFI 拦截**。

### `libpoc_wx.dylib` 实机日志（`/tmp/stellaris_poc_wx.log`）
```text
exe_base=0x102748000 slide=0x2748000 magic=0xfeedfacf cputype=0x100000c cpusubtype=0x0
__TEXT vmaddr=0x100000000 vmsize=0x2ff8000
LC_UUID=e648ce6903fa3458bc95434d578f36a9
sysctl nperflevels=2 cachelinesize=0 pagesize=16384
perflevel0 name=Super physicalcpu=4
perflevel1 name=Efficiency physicalcpu=6
WX_TEXT_PATCH=PASS orig=0x6db923e9 nop=0xd503201f readback=0x6db923e9 kr1=0 kr2=0
MAP_JIT_EXEC=PASS jit=0x107de4000 delta=0x569c000 (86 MiB) ret=42
```

- **`WX_TEXT_PATCH=PASS`**：16 KiB 对齐 `mach_vm_protect(VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)` → 写入 `NOP` → 还原原指令 → `VM_PROT_READ | VM_PROT_EXECUTE` → `sys_icache_invalidate` 在 macOS 27.2.1 + SIP 开启下全部 `KERN_SUCCESS (0)`。
- **`MAP_JIT_EXEC=PASS`**：单个 `MAP_JIT` 匿名页无需 `jit-write-allowlist` 权限，通过 `pthread_jit_write_protect_np(0/1)` 切换写入/执行成功返回 `42`，且 `mmap(hint)` 实际分配于距离 `exe_base` **+86 MiB** 处（位于 ±128 MiB 范围内，支持 **4 字节单指令 `B <imm26>`** Detour）。
- **弱依赖健壮性**：删除 `libpoc_wx.dylib` 后，`LC_LOAD_WEAK_DYLIB` 宿主仍正常启动（`WEAK_DYLIB_ABSENT_BOOT=PASS`）。
- 测试完成后已将 `stellaris` 从 `stellaris.orig` 精确还原，SHA-256 校验一致。

---

## 3. 原版 M5 基线采样（`sample` 200 Hz）

- 本地存档 `~/Documents/Paradox Interactive/Stellaris/continue_game.json` 指向 `save games/_366908951/autosave_2220.01.01`（`gamestate = 84.4 MB`，1,039 个星系）。
- 使用 `sample <PID> 20 5`（启动后 4–24s）与 `sample <PID> 15 5`（启动后 40–55s）采样观察到：
  1. 启动前 ~25s 主要耗时在本地化加载 `InitLocalisation` → `LocalizationFileParse` → `SLanguageData::ChangeKeyValuePair`（3,296/3,506 samples）与 `PHYSFS` 文件 `access`/`lstat`/`read`；
  2. 40–55s 阶段进入数据库/纹理/着色器编译与 OpenGL-on-Metal 管线初始化（`libGLProgrammability.dylib`、`AGXMetalG17G`、`CTextLexer::GetTok`、`CMemoryFile::Get`），Clausewitz `Task_N` / `Task_BN` 线程池已创建但处于 `psynch_cvwait` 等待主线程初始化完成。
- 在 Phase 2 中，通过 `-gdpr-compliant -continuelastsave` 等待冷启动完成并进入读档时，由 `libstellaris_mt.dylib` 的 `MTS_DISTMATRIX_VERIFY=1` 直接在实机记录 `CGalacticDistanceCache::BuildHyperlaneDistances` 的 Vanilla vs MT 精确耗时对比。

---

## 4. 计划文档第 4 节未决风险核验结论

1. **`stellaris.app` 签名与 Enhanced Security**：已实测无 Hardened Runtime，无 `dyld-ro` / `hardened-heap` / `checked-allocations`。
2. **SIP 下 `VM_PROT_COPY` 行为**：已实测 `WX_TEXT_PATCH=PASS` 与 `MAP_JIT_EXEC=PASS`，未触发 AMFI `SIGKILL`；需在 `.app` 外完成二进制重签再移入包内。
3. **Steam Overlay / Launcher**：在未运行 Steam 客户端环境下，直接启动 `stellaris` 存在 `SteamAPI_Init()` 非致命警告但进程正常运行；待带 Steam 启动时可进一步复测 Overlay。
4. **TLS 与 `libc++` 布局**：已通过 `lldb` 反汇编实证 `Cygnus v4.5.2 (9776)` `arm64` 的 `CGalacticDistanceCache` / `CEntityPool` / `CGalacticObject` / `CHyperlane` 精确偏移与 Itanium ABI `IsValid()` 虚表槽位（`vtbl[2]`），与 Windows MSVC 版本不同，已全部按实证偏移隔离实现。
