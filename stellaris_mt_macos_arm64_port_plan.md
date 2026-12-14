# TrueMultiThreadingStellaris (`stellaris_mt`) 原生 macOS ARM64（Apple M5 / macOS 27.2.1）移植工程计划文档

**核心结论**：将 `TrueMultiThreadingStellaris` 移植到原生 macOS ARM64（Apple M5，macOS 27.2.1）是高度可行的渐进式工程——仓库内约 70% 的高价值算法内核（CSR 全源最短路、稀疏旁路双向 Dijkstra、LPT 调度、定点 `Sin` 查表、无状态 PRNG、GUI 镜像与帧率状态机）为纯 C++20 跨平台代码，可直接由 Apple Clang 编译复用。移植的核心工作量集中在**重构跨平台抽象层（`pal/`）**、**以 `insert_dylib` + Ad-hoc 重签 + 最小定制 ARM64 W^X Hook 引擎替换 Windows 注入层**、**基于 Apple Silicon 128B 缓存行与 M5 多级 QoS 集群改造调度与 `mimalloc` 接管**，以及**按 M5 实机采样驱动的高 ROI 分阶段逆向（优先 `mimalloc` + `opt_distmatrix` + `opt_ai`）**，而非盲目照搬 Windows 全部 154 个站点。

## 1. 目标平台与架构前提

| 维度 | Windows 现有实现（v4.6.2 `9281`） | macOS ARM64 目标实现（M5 / macOS 27.2.1） |
| :--- | :--- | :--- |
| **宿主二进制** | `stellaris.exe`（PE64 x86-64，MSVC `/MT`） | `stellaris.app/Contents/MacOS/stellaris`（Universal Mach-O，`arm64` 切片，Apple Clang + `libc++`） |
| **注入方式** | `version.dll` 代理导出转发（17/17） | **生产**：`insert_dylib --weak @loader_path/libstellaris_mt.dylib` + 无 Hardened Runtime 的 Ad-hoc 重签；**开发**：`DYLD_INSERT_LIBRARIES` |
| **版本硬门禁** | PE64 `TimeDateStamp` + `SizeOfImage` + `AdvanceTick` 12B | Mach-O `_dyld_get_image_header` + `LC_UUID`（16B）+ `__TEXT` `vmsize` + `arm64`（非 `arm64e`）校验 |
| **Hook 引擎** | 内置 x86-64 解码器 + ±1.5 GiB RWX 跳板池 + `trampoline.asm` | 最小定制 ARM64 重定位器（±128 MiB 4B `B` / 16B `LDR X16+BR`）+ `VM_PROT_COPY` + `MAP_JIT` + `pthread_jit_write_protect_np` + `trampoline_arm64.S` |
| **堆分配器** | 7 个 UCRT RVA Detour → 静态 `mimalloc` v2.2.7 | 内置 `mimalloc` v2.2.7 原生 macOS 接管（双堆安全路由或 `mi_cfree` 补丁，强制 `MI_SKIP_COLLECT_ON_EXIT=1`） |
| **硬件拓扑与调度** | `CPUID` + `SetThreadAffinityMask`（AMD 3D V-Cache CCD0） | `sysctlbyname("hw.perflevel{i}.name")`（识别 M5 `"Super"` + `"Performance"` + `"Efficiency"`）+ `pthread_set_qos_class_self_np` |
| **缓存行与页大小** | 64 B 缓存行 / 4 KiB 内存页 | **128 B 缓存行**（`hw.cachelinesize`）/ **16 KiB 内存页**（`hw.pagesize`） |
| **SIMD 与图形栈** | x86 AVX2（256-bit）/ D3D11 + `USER32.dll` | ARM64 NEON（128-bit 2× 展开）/ OpenGL-on-Metal + SDL2 + Cocoa |

## 2. 仓库代码三层可移植性审计

基于对当前仓库 `mt/src/` 源码的逐文件核验，将全部模块划分为三个重构层级：

### 2.1 Tier A：直接复用的纯 C++20 算法内核（剥离 `<windows.h>` 后直接编译）
只需将各 `opt_*.h` 中的纯算法声明抽离至 `mt/src/kernels/` 并将 `__fastcall` 宏化为 `MTS_FASTCALL`（ARM64 下为空），以下核心资产即可零改动通过 Apple Clang `-std=c++20 -arch arm64` 编译：

- **星系距离矩阵（`opt_distmatrix.h`）**：`CsrEdge`、`CsrGraph`、`build_triangular_row_offsets`、`solve_apsp_csr_parallel`、`compare_distmatrix_snapshots`（全标准 `<thread>/<atomic>/<vector>`）。
- **AI 旁路图与调度（`opt_ai.h` / `opt_s4_ai.h`）**：`GalaxyHyperlaneGraph`、`CountryBypassSnapshot`、`query_portal_weighted`、`query_portal_hops`、`compute_lpt_order`、`compute_tpt1_interactive_order`、`S4AiPlanetModCache`、`S4AiMinHeap`、`s4_ai_stable_sort_by_key`。
- **日更与隐形/星区算法（`opt_daily.h` / `opt_s4_daily.h` / `opt_s5_daily.h`）**：`sector_hop_bfs_core`、`ship_can_regen_hull_quick_check`、`s4_robinhood_drain_u32`、`s4_sector_build_reach_set`、`s5_build_lpt_bucket_order`、`s5_cloak_sparse_merge_pure`。
- **定点数学与微更新（`opt_micro.h` / `opt_s4_micro.h`）**：`fixed_mul_exact`、`sin_quarter_taylor_exact`、`build_sin_quarter_lut`（157,081 项）、`isqrt64_exact`、`s4_crandom_eval_exact`、`s4_murmur3_u32_exact`、`s4_compute_hangar_update_exact`。
- **GUI 镜像与节奏状态机（`opt_s6_render.h` / `opt_scheduler.h`）**：`s6_cull_icons_core`、`s6_collect_render_objects_core`、`S6PaceState`、`s6_should_skip_outer_render`、`MidTickRenderGate`。

### 2.2 Tier B：平台抽象层（`mt/src/pal/`）精确替换清单

| 原模块 / 原语 | Windows 实现 | macOS ARM64 (`pal/`) 目标实现 | 关键工程陷阱 |
| :--- | :--- | :--- | :--- |
| **`mt_module.h`** | `#include <windows.h>`, `HMODULE`, `wchar_t*` | 移除 `<windows.h>`；句柄改 `void*`；环境变量统一 UTF-8 `const char*` | 解除 `<windows.h>` 对全部模块头文件的传递污染 |
| **`config.cpp`** | `CreateFileW` / `GetEnvironmentVariableA` / `GetModuleFileNameW` | `open/fstat/read` + `getenv`/`setenv(..., 0)` + `dladdr()` 定位同级 INI | 严格保留 env-var-wins 优先级与 `config_apply_ini_buffer` 状态机 |
| **`topology.cpp`** | `__cpuid` + `GetLogicalProcessorInformationEx` | `sysctlbyname("hw.nperflevels")` 遍历 `hw.perflevel{i}.name` / `physicalcpu` / `l2cachesize` | **M5 Max 集群命名陷阱**：`perflevel0="Super"`（6 核）+ `perflevel1="Performance"`（12 核），不可硬编码仅取 `perflevel0`，应合并所有非 `"Efficiency"` 集群（参考 [llama.cpp#29782](https://github.com/ggml-org/llama.cpp/issues/29782)） |
| **线程亲和与优先级** | `SetThreadAffinityMask`（7 处） | `pthread_attr_set_qos_class_np` / `pthread_set_qos_class_self_np` | Apple Silicon 不支持 `THREAD_AFFINITY_POLICY`（返回 `KERN_NOT_SUPPORTED`）；渲染/主线程用 `QOS_CLASS_USER_INTERACTIVE`，并行仿真池用 `QOS_CLASS_USER_INITIATED`，探针用 `QOS_CLASS_UTILITY`（参考 [Apple Silicon Tuning](https://developer.apple.com/documentation/apple-silicon/tuning-your-code-s-performance-for-apple-silicon)） |
| **锁与无锁栈** | `SRWLOCK`（168 处）/ `SLIST_HEADER`（15 处） | `os_unfair_lock`（`<os/lock.h>`）+ `pthread_rwlock_t`；128-bit `__atomic_compare_exchange_n`（ARMv8.1 LSE `caspal`）或有界 Vyukov MPMC 环 | `os_unfair_lock` 不可重入且须同线程解锁；所有并发结构对齐由 `alignas(64)` 升至 `alignas(128)`（`MTS_CACHELINE_SIZE=128`）防伪共享 |
| **自旋退避** | `_mm_pause()`（35 处） | `asm volatile("isb" ::: "memory")` → `sched_yield()` | **禁止使用 ARM64 `yield`**：在 Apple Silicon 上退化为 1 周期 NOP 或触发争抢节流；`isb`（同 Rust `spin_loop`）提供 ~15–30 周期无总线污染退避 |
| **高精度计时与 TLS** | `QueryPerformanceCounter` / `__readgsqword(0x58)` / `TlsAlloc` | `clock_gettime_nsec_np(CLOCK_UPTIME_RAW)`；`pthread_key_t`（底层直读 `tpidrro_el0`） | 避开 C++ `thread_local` 在动态库注入期的析构竞态；内核时钟直出纳秒避免 `mach_timebase_info` 乘法溢出 |
| **AVX2 扫描** | `_mm256_cmpeq_epi32` + `_mm256_movemask_epi8`（5 模块共 33 处） | 2× 展开 128-bit NEON（`vceqq_s32` + `vmaxvq_u32` 快速拒绝 + `vmovn_u32/u16` + `__builtin_ctzll(m) >> 3`） | NEON 为 ARM64 强制基线，无需运行时 CPU 检测且无 `zeroupper` 开销 |

### 2.3 Tier C：底层注入、W^X Hook 与 11 模块移植 ROI 排序

#### A. 注入与 W^X 内存机制（基于 Apple 官方文档核验）
1. **注入路径选型**：由于 Steam `%command%` 经过受 SIP 保护的 `/bin/sh`，且 Paradox Launcher 仍可能以 Rosetta 2 派生子进程，`DYLD_INSERT_LIBRARIES` 极易被剥离。生产部署应采用 **[insert_dylib](https://github.com/tyilo/insert_dylib)** 向主二进制注入 `LC_LOAD_WEAK_DYLIB`（`@loader_path/libstellaris_mt.dylib`），并执行**不带 `--options runtime`** 的 `codesign --force --sign -`（仅重签修改的主程序与 dylib，不盲目 `--deep`）。采用 `WEAK` 加载可确保删除 dylib 后游戏仍正常启动。
2. **`__TEXT` 代码修补与 `MAP_JIT` 跳板**：
   - 修补游戏代码段按 16 KiB 页对齐执行：`mach_vm_protect(..., VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)` → 写入跳转指令 → `mach_vm_protect(..., VM_PROT_READ | VM_PROT_EXECUTE)` → `sys_icache_invalidate()`。
   - 动态跳板采用单个预分配的 `mmap(..., PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS|MAP_JIT, -1, 0)` Slab，写入前后配对调用 `pthread_jit_write_protect_np(0)` / `pthread_jit_write_protect_np(1)` 与 `sys_icache_invalidate()`（参考 [Porting JIT Compilers to Apple Silicon](https://developer.apple.com/documentation/apple-silicon/porting-just-in-time-compilers-to-apple-silicon)）。注意 Ad-hoc 重签时**切勿**附加 `com.apple.security.cs.jit-write-allowlist`（该权限会禁用 `pthread_jit_write_protect_np`）。
3. **Hook 引擎选型**：原型期可用 `frida-gum-devkit` 快速跑通，生产版本推荐 **400–600 行自研最小 ARM64 Relocator**：优先尝试 ±128 MiB 内的 4 字节 `B <imm26>` 单指令跳转，超出范围回退 16 字节 `LDR X16, #8; BR X16; .quad target`；精确重定位 7 类 PC 相对指令（`ADRP`、`ADR`、`B/BL`、`B.cond`、`CBZ/CBNZ`、`TBZ/TBNZ`、`LDR literal`），遇未覆盖敏感指令直接 Fail-Fast 拒绝挂钩。
4. **`arm64` vs `arm64e`**：第三方跨平台游戏默认分发标准 `arm64` 切片，且 M5 不支持 macOS 27 为 M6+ 引入的 `arm64e.x1`（参考 [macOS 27 Release Notes](https://developer.apple.com/documentation/macos-release-notes/macos-27-release-notes)）。`libstellaris_mt.dylib` 须严格编译为 `arm64`，门控代码检测到 `CPU_SUBTYPE_ARM64E` 时立即安全透传。

#### B. `mimalloc` v2.2.7 macOS 集成安全策略
仓库内置 `mt/third_party/mimalloc/`（v2.2.7）原生支持 macOS zone 与 `__DATA,__interpose`，但源码审计发现一个关键边界陷阱：当 `MI_OSX_ZONE=1` 与 `MI_OSX_INTERPOSE=1` 同时启用时，`src/alloc-override.c:90` 将 `free` 直接接管为 `mi_free`（而非带归属检查的 `mi_cfree`），在注入含早期 dyld/Cocoa 指针的进程时存在风险。
- **推荐方案**：编译时设 `MI_OVERRIDE=OFF`、`MI_SHARED_LIB`、`MI_SKIP_COLLECT_ON_EXIT=1` 并锁死 `mi_option_destroy_on_exit=false`，在 `opt_allocator_macos.cpp` 中通过自定义 `__DATA,__interpose` 复用 Windows 版的双堆路由逻辑——用 O(1) `mi_is_in_heap_region(ptr)` 分流，外部指针安全透传至 `libsystem_malloc` 原函数（或在启用 `MI_OVERRIDE=ON` 时将 `alloc-override.c:90` 修补为 `mi_cfree`）。

#### C. 11 个 v4.6.2 模块 macOS ARM64 移植 ROI 优先级

| 优先级 | 模块 | 逆向规模（Win 参考） | 移植策略与 M5 预期收益 |
| :---: | :--- | :--- | :--- |
| **P0** | `opt_allocator` | **0 RVA**（原生 zone/interpose） | 近零逆向成本，立即验证多核分配与页错误削减 |
| **P0** | `opt_distmatrix` | **1 Detour** / 14 偏移 | 100% 复用 CSR APSP 内核，立获读档距离矩阵 10×+ 加速 |
| **P1** | `opt_ai` | **7 Detour** / 26 偏移 | 100% 复用稀疏 CSR + LPT，直击 `UpdateAI`（~10×）与 `RecalcCachedData` 热点 |
| **P1** | `opt_scheduler`（裁剪版） | 优先 5–6 Detour（WakeFix + MidTick + QoS） | 放弃 x64 TTAS 补丁，先用 `QOS_CLASS` 替换硬绑核并修复嵌套唤醒 |
| **P2** | `opt_daily` / `opt_s4_ai` | 10 / 13 站点 | 引入 NEON 修正器扫描与 ARM64 简短指令解码器，视 `xctrace` 热点推进 |
| **P2** | `opt_s6_render`（裁剪版） | 仅 `S6R5a/b + S6R7`（3 函数） | 用 SDL2 `SDL_GetWindowFlags` 替代 `USER32`，保留 4 Hz/2 Hz OpenGL-on-Metal 排空下限，工作量减 80% |
| **P3** | `opt_s4_daily` / `opt_s4_micro` / `opt_micro` | 7–12 站点（含内联热桩） | 仅在 M5 实机 `xctrace` 确认仍为 Top 5 热点时逐项移植 |
| **P4** | `opt_s5_daily` | **29 站点 / 105 偏移** | 初期 ROI 最低，等 Phase 2 完成后按实测剩余瓶颈拆分移植 |

## 3. 分阶段实施路线图（Milestones）

### Phase 0：M5 / macOS 27.2.1 实机可行性 PoC 与基线采样（第 1 周）
**目标**：在写任何业务代码前，消除 macOS 27.2.1 安全机制未知项并建立原生 M5 性能基线。
1. **二进制与签名盘点**：在本地对 `stellaris.app/Contents/MacOS/stellaris` 执行 `file`、`otool -hv`、`otool -l | grep -A3 LC_UUID` 及 `codesign -dvv --entitlements -`，核查是否存在 macOS 26/27 Enhanced Security 权限（`dyld-ro`、`hardened-heap`、`checked-allocations`）。
2. **最小注入与 W^X 冒烟测试**：编写 50 行最小 `libpoc.dylib`（`__attribute__((constructor))`），测试：
   - `insert_dylib --weak` + 无 `--options runtime` 的 Ad-hoc 重签后，通过 Steam / Paradox Launcher 拉起游戏与 Steam Overlay 是否正常；
   - 在 SIP 默认开启状态下，对 `__TEXT` 执行 `mach_vm_protect(RW|COPY)` → 写入 4B `NOP` → `RX` → `sys_icache_invalidate`，以及 `MAP_JIT` + `pthread_jit_write_protect_np(0/1)` 是否被 AMFI 拦截。
3. **建立 M5 原生热点基线**：使用 `xcrun xctrace record --template 'Time Profiler'`（与 200 Hz `sample <PID> 30 5`）采集 5,000 星后期存档的读档与 1 年模拟热点，输出前 15 大函数耗时分布，作为 Phase 2–3 的唯一决策依据。

### Phase 1：跨平台架构解耦、CMake 构建与测试基座（第 2–3 周）
**目标**：在不破坏现有 Windows `mt/build.bat` 的前提下，建立 macOS ARM64 原生构建与回归测试体系。
1. **目录重构与 PAL 抽离**：
   - 抽取 `mt/src/kernels/`（零 OS 依赖纯 C++20 算法）与 `mt/src/pal/`（`pal_sync.h`、`pal_thread.h`、`pal_time.h`、`pal_mem.h`、`pal_cpu.h`、`pal_env.h`），实现 `pal_macos.cpp`（128B 缓存行、16 KiB 页、M5 `Super+Performance` 拓扑与 QoS）。
   - 重写 `target_detect_macos.cpp`（Mach-O `LC_UUID` + `__TEXT` + `arm64` 门控）与 `config_macos.cpp`。
2. **CMake + 10 套纯内核单测全绿**：编写 `mt/CMakeLists.txt` 与薄测试辅助层 `mt/test/test_pal.h`，在 M5 上用 Apple Clang 原生编译并跑通 `test_distmatrix`、`test_ai`、`test_daily`、`test_micro`、`test_s4_*`、`test_s5_daily`、`test_s6_render`、`test_allocator` 共 10 个算法套件。
3. **验证工具链双平台化**：
   - 扩展 `mt/verify_all.py` 支持 `--format macho`（采用 `lief.MachO` 解析 `LC_UUID`、`LC_FUNCTION_STARTS`、`__DATA,__thread_vars`，配合 `capstone.CS_ARCH_ARM64` 审计 4B/16B 序言安全与 4B 对齐，并校验 `libstellaris_mt.dylib` 依赖白名单与 Ad-hoc 签名）。
   - 新增 `mt/tools/macos_xray.py` 解析 `xctrace export` XML + `atos` 符号化，复现 `rip_profiler.cpp` 的分阶段热点与并发度报告。

### Phase 2：MVP 上线 —— `mimalloc` + ARM64 Hook 引擎 + `opt_distmatrix`（第 4–5 周）
**目标**：交付首个在 M5 上可实机运行的 `libstellaris_mt.dylib`，实现读档数量级加速与位精确闭环。
1. **ARM64 Hook 引擎落地**：实现 `hook_arm64.cpp`（±128 MiB 近址 `MAP_JIT` 分配、4B/16B Detour、7 类 PC 相对指令重定位、`VM_PROT_COPY` 写入与 `sys_icache_invalidate`），编写并跑通 `test_hook` 与 `test_target_detect` 的 Mach-O/ARM64 单测。
2. **接入 `opt_allocator_macos`**：静态编入 vendored `mimalloc` v2.2.7（双堆安全路由 + `MI_SKIP_COLLECT_ON_EXIT=1`），实机验证长时间运行与正常退出 0 崩溃。
3. **逆向并交付 `opt_distmatrix_macos`**：在 IDA/Ghidra 中定位 `arm64` 版 `RecalcGalacticDistanceMatrix`、全局距离/跳数矩阵与 `CGalacticObject` 超空间边偏移，接入 Tier A `solve_apsp_csr_parallel` 与 `MTS_DISTMATRIX_VERIFY=1` 在线影子校验，确认 0 mismatch 后实测读档加速比。

### Phase 3：核心模拟加速 —— `opt_ai` + `opt_scheduler`（QoS/WakeFix）+ NEON 热点（第 6–8 周）
**目标**：显著提升 M5 后期每日模拟吞吐（`ms/day`），并保持 30 天存档 SHA-256 逐字节一致。
1. **移植 `opt_ai_macos`**：逆向 7 个 AI 入口与 macOS TLV 意见缓存槽，接入 Tier A 稀疏 CSR 双向 Dijkstra 与 LPT 调度，全量开启 `MTS_AI_VERIFY=1` 通过 0 mismatch 验证。
2. **移植 `opt_scheduler_macos`（QoS + WakeFix）**：将 Clausewitz 并行池与自有工作线程映射至 `QOS_CLASS_USER_INITIATED`（M5 `Super` + `Performance` 核），修复嵌套 `ParallelFor` 唤醒风暴并接入 `MidTickRenderGate`。
3. **数据驱动的按需扩展**：重新运行 `macos_xray.py` 采样，仅对剩余排名前列的模拟/渲染热点移植 `opt_daily`（NEON 2× 展开扫描）、`opt_s4_ai`（ARM64 Trigger 求值）或 `opt_s6_render`（3 函数快进限频 + OpenGL-on-Metal 排空下限）。
4. **发布门禁（对标 `PreRelease_Verification_Gate.md`）**：
   - `verify_all.py --format macho` 0 error；
   - `ctest` 全部原生 ARM64 单元测试 PASS；
   - 30 天 `debug_dumpgamestate` 与原版 M5 ARM64 `stellaris` 达到 **SHA-256 逐字节一致**且全量 `MTS_*_VERIFY=1` 0 mismatch。

## 4. 未决事项与风险清单（Unresolved）

以下四项无法仅靠静态代码与公开文档确认，须在 **Phase 0** 的 M5 + macOS 27.2.1 实机上第一时间验证并记录结论：
1. **`stellaris.app` 现网签名与 Enhanced Security 状态**：需实机核验当前 Steam 分发的 v4.6.2 macOS 二进制是否启用了 macOS 26/27 新增的 `dyld-ro`、`hardened-heap` 或 `checked-allocations` 权限。
2. **macOS 27.2.1 默认 SIP 下的 `VM_PROT_COPY` 实机行为**：需实机验证无 Hardened Runtime 的 Ad-hoc 重签进程执行 `mach_vm_protect(RW|COPY)` → `RX` 是否会被 macOS 27.2.1 AMFI 触发 `SIGKILL (Invalid Page)`。
3. **Steam Overlay 与 Paradox Launcher 兼容性**：需验证 `insert_dylib --weak` + Ad-hoc 重签后，Steam Overlay（`gameoverlayrenderer.dylib`）及 Paradox Launcher 拉起 DLC 与联机校验是否完全正常。
4. **macOS Clausewitz 线程局部存储（TLV）与 `libc++` 容器布局**：Apple Clang `libc++` 的 `std::vector` / `std::unordered_map` 内存布局与 MSVC STL 不同，Phase 2–3 逆向时必须逐一实机核验所有内部容器偏移，不可直接套用 Windows 偏移量。
