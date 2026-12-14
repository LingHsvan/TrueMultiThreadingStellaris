# TrueMultiThreadingStellaris (`stellaris_mt`) macOS ARM64 — Phase 3 离线逆向审计报告（`opt_ai_macos` + `opt_scheduler_macos`）

- **审计目标**：Stellaris **Cygnus v4.5.2 (9776)** macOS Universal Mach-O (`arm64` 切片)
- **审计方式**：纯离线静态逆向（`nm -arch arm64`、`otool -l -arch arm64`、`lief.MachO`、`capstone.CS_ARCH_ARM64`），未启动游戏进程、未修改 Steam 目录文件
- **目标主二进制**：`$MTS_TEST_STELLARIS_BIN` 或 `~/Library/Application Support/Steam/steamapps/common/Stellaris/stellaris.app/Contents/MacOS/stellaris.orig`
- **构建/运行时门禁标识**：
  - `CPU_TYPE_ARM64` / `CPU_SUBTYPE_ARM64_ALL (0x00)`（非 `arm64e`）
  - `LC_UUID` = `E648CE69-03FA-3458-BC95-434D578F36A9`
  - `__TEXT`：`vmaddr = 0x100000000`，`vmsize = 0x02ff8000`
  - `__DATA,__thread_vars`：`addr = 0x1032c8c58`，`size = 0x408`
  - `__DATA,__thread_ptrs`：`addr = 0x1032c9060`，`size = 0xa0`

> [!IMPORTANT]
> 本报告对应的 `opt_ai_macos` 与 `opt_scheduler_macos` 目前仅完成离线逆向、编译与单元测试，**尚未完成真机影子校验，建议首次实机测试时先开启 `MTS_AI_VERIFY=1`（及 `MTS_DISTMATRIX_VERIFY=1`）**。所有新增模块在 `stellaris_mt.ini` 与环境变量未显式配置时均保持**默认关闭（`false` / `-1`）**。

---

## 1. `opt_ai_macos` 离线逆向审计结论

### 1.1 实证 Hook 站点（7 个 Detour，全部位于 `LC_FUNCTION_STARTS`、4B 对齐、无 `ret`、无 PC 相对指令）

| # | 站点名称 | 相对 `__TEXT` RVA | 虚拟地址 (VA) | 符号名（`c++filt`） | 16 字节序言签名（`0x00..0x0f`） | 4 条序言指令（Capstone ARM64） |
|---:|---|---:|---:|---|---|---|
| 1 | `GetBypassDistWeighted` | `0x002a56d8` | `0x1002a56d8` | `SDistanceJumpInfo CCountry::GetBypassPathInfoInternal<SCountryBypassValidator, SAStarHyperlaneWithBypassCostFuncBase, false>(CGalacticObject const*, CGalacticObject const*, EBypassPathType) const` | `ff 83 02 d1 fa 67 05 a9 f8 5f 06 a9 f6 57 07 a9` | `sub sp, sp, #0xa0; stp x26, x25, [sp, #0x50]; stp x24, x23, [sp, #0x60]; stp x22, x21, [sp, #0x70]` |
| 2 | `GetBypassDistHops` | `0x002a59a0` | `0x1002a59a0` | `SDistanceJumpInfo CCountry::GetBypassPathInfoInternal<SCountryBypassValidator, SAStarHyperlaneWithBypassStaticCostFunc, false>(CGalacticObject const*, CGalacticObject const*, EBypassPathType) const` | `ff 83 02 d1 fa 67 05 a9 f8 5f 06 a9 f6 57 07 a9` | `sub sp, sp, #0xa0; stp x26, x25, [sp, #0x50]; stp x24, x23, [sp, #0x60]; stp x22, x21, [sp, #0x70]` |
| 3 | `GetBypassDistAlwaysBp` | `0x002a5f30` | `0x1002a5f30` | `SDistanceJumpInfo CCountry::GetBypassPathInfoInternal<SCountryClaimBypassValidator, SAStarHyperlaneWithBypassStaticCostFunc, false>(CGalacticObject const*, CGalacticObject const*, EBypassPathType) const` | `ff 83 02 d1 fa 67 05 a9 f8 5f 06 a9 f6 57 07 a9` | `sub sp, sp, #0xa0; stp x26, x25, [sp, #0x50]; stp x24, x23, [sp, #0x60]; stp x22, x21, [sp, #0x70]` |
| 4 | `ComputeNearestBypass` | `0x00577690` | `0x100577690` | `(anonymous namespace)::CreateDistanceToBypassCache<...>` | `fc 6f ba a9 fa 67 01 a9 f8 5f 02 a9 f6 57 03 a9` | `stp x28, x27, [sp, #-0x60]!; stp x26, x25, [sp, #0x10]; stp x24, x23, [sp, #0x20]; stp x22, x21, [sp, #0x30]` |
| 5 | `UpdateAIParallel` | `0x00f2d884` | `0x100f2d884` | `UpdateAIParallel(CCountryAI**, int)` | `ff 43 02 d1 f8 5f 05 a9 f6 57 06 a9 f4 4f 07 a9` | `sub sp, sp, #0x90; stp x24, x23, [sp, #0x50]; stp x22, x21, [sp, #0x60]; stp x20, x19, [sp, #0x70]` |
| 6 | `AiParallelRenderTpt1` | `0x00f2ed60` | `0x100f2ed60` | `void NThreadUtil::TaskParallelForRenderFrameIfNeeded<CUpdateAIFunctor>(CPdxParallelForDescriptor const&, CUpdateAIFunctor const&, PdxStd::source_location)` | `fa 67 bb a9 f8 5f 01 a9 f6 57 02 a9 f4 4f 03 a9` | `stp x26, x25, [sp, #-0x50]!; stp x24, x23, [sp, #0x10]; stp x22, x21, [sp, #0x20]; stp x20, x19, [sp, #0x30]` |
| 7 | `DiploParallelChunk` | `0x00f29e6c` | `0x100f29e6c` | `MakeAIDiplomaticAction(CCountry const*, CCountryAI*)::$_3::operator()(NExperimental::CPdxRange<...> const&) const` | `ff c3 01 d1 fc 6f 01 a9 fa 67 02 a9 f8 5f 03 a9` | `sub sp, sp, #0x70; stp x28, x27, [sp, #0x10]; stp x26, x25, [sp, #0x20]; stp x24, x23, [sp, #0x30]` |

#### AAPCS64 调用约定关键差异（与 Windows x64 对比）
1. **16 字节 `SDistanceJumpInfo` (`AiDistResult`) 按值返回**：
   - 外层包装 `CCountry::GetBypassPathDistanceInfo` (`0x002a56d0`) 仅 8 字节（`mov w3, #0; b 0x1002a56d8`），不足 16B Far Detour 窗口；`GetBypassPathJumpsCount` (`0x002a5984`) / `GetBypassPathClaimJumpsCount` (`0x002a5f14`) 尾调用对应内层模板实例。
   - 因此直接挂钩三个内层函数 `0x002a56d8`、`0x002a59a0`、`0x002a5f30`：参数为 `(x0=country, x1=src, x2=dst, w3=path_type)`，返回值为 16 字节复合类型，**按 AAPCS64 规则通过 `(x0=dist, x1=hops)` 寄存器对按值返回**（`0x002a590c: mov x0, x21; mov x1, x22; ret`），而非通过隐式 `sret` 指针。
2. **`UpdateAIParallel` 单入口合并**：
   - Cygnus v4.5.2 中 `CGameState::ProcessAI()` (`0x0071c324`) 仅通过唯一入口 `UpdateAIParallel(CCountryAI** arr, int count)` (`0x00f2d884`) 分发 AI 国家并行更新，内部再视 `NAIUtil::IsDebugEnabled()` 与 `_g_nTicksPerTurn == 1` 调用 `ParallelFor` 或 `TaskParallelForRenderFrameIfNeeded<CUpdateAIFunctor>` (`0x00f2ed60`)。
   - `0x00f2ed60` 接收 `(x0=CPdxParallelForDescriptor*, x1=CUpdateAIFunctor*, x2=source_location*)`，其中 `CPdxParallelForDescriptor` 为 32 字节结构（`0x02569f10` 实证：`+0x00 scheduler`, `+0x08 prio`, `+0x0c begin`, `+0x10 end`, `+0x14 max_tasks`, `+0x18 grain_size`, `+0x1c mode`）。
3. **`DiploParallelChunk` 参数签名**：
   - 调用点 `0x00f2ac00..0x00f2ac0c`（`operator()()`）将 `PdxMakeParallelForIndexRange(int, int)` 返回的打包 `(begin | (uint64_t)end << 32)` 拆分为 `(x0=functor_this, w1=begin, w2=end)` 后调用 `0x00f29e6c`。

### 1.2 `opt_ai_macos` 全局地址、TLV 布局与 `libc++` 结构体偏移实证

#### 全局变量与辅助函数 RVA
| 符号 / 用途 | RVA | 逆向证据 |
|---|---:|---|
| `TPdxRef<CGalacticObject>::_pDatabase` | `0x032a2768` | `nm` + `0x002edf58` (`0x0102ffff28` GOT/指针槽) + `0x00576dd0` |
| `TPdxNullObject<CGalacticObject>::_pInstance` | `0x032a2680` | `nm` + `0x00576dd0` |
| `TPdxRef<CBypass>::_pDatabase` | `0x032a2f40` | `nm` + `0x002453c4` |
| `TPdxNullObject<CBypass>::_pInstance` | `0x032a2f48` | `nm` + `0x002453cc` |
| `TPdxRef<CCountry>::_pDatabase` | `0x032a1f00` | `nm` + `0x00dfa92c` |
| `TPdxNullObject<CCountry>::_pInstance` | `0x032a1f08` | `nm` + `0x00dfa96c` |
| `_g_CurrentGameState` | `0x032ed460` | `nm` + `0x00f2d8d8` / `0x0057d4d0` |
| `CGalacticMapCache::_Distances` (`+0x18` 为 `dist_mat`) | `0x032a79a0` | `CGalacticMapCache::Init()` (`0x0057d4e0`) 与 `Update()` (`0x0057d554`) |
| `NDefines::NShip::HYPERLANE_WINDUP` | `0x032ebf18` | `SAStarHyperlaneWithBypassCostFuncBase::Eval` (`0x002edee0`, `int64_t`) |
| `NDefines::NShip::HYPERDRIVE_INTERSTELLAR_TRAVEL_SPEED` | `0x032ebf38` | `SAStarHyperlaneWithBypassCostFuncBase::Eval` (`0x002edef0`, `int64_t`) |
| `NOpinionCache::g_pSharedCache` | `0x03329218` | `NOpinionCache::GetActiveCache()` (`0x009bebac..0x009bebb0`) |
| `_g_nTicksPerTurn` / `_g_bFrameSmoothing` | `0x032aa344` / `0x032aa348` | `RenderFrameInParallelFor` (`0x00707df8..0x00707e00`) & `UpdateAIParallel` (`0x00f2d98c`) |
| `GetNumTaskThreads()` / `NThreads::IsMainThread()` | `0x0256a8c8` / `0x02570b10` | `TaskParallelForRenderFrameIfNeeded` (`0x00f2ed98`, `0x00f2eff8`) |

#### Mach-O 意见缓存 TLV（`__DATA,__thread_vars` + `__DATA,__thread_ptrs`）
Apple Clang 对 `thread_local` 变量生成 Mach-O TLV 描述符 `{ void* (*thunk)(TlvDesc*); uintptr_t key; uintptr_t offset; }`：
- `NOpinionCache::CPdxThreadLocal_g_SharedCacheEnabled_::Get()::_Data`：
  - `__DATA,__thread_vars` 描述符 RVA = `0x032c8d60`
  - `__DATA,__thread_ptrs` 指针槽 RVA = `0x032c9088`（`0x009beb98..0x009beba8` 与 `0x009bedd0..0x009bede8` 实证：加载指针后 `blr [x0]`，返回当前线程 `uint8_t*`）
- `NOpinionCache::CPdxThreadLocal_g_pThreadCache_::Get()::_Data`：
  - `__DATA,__thread_vars` 描述符 RVA = `0x032c8d78`
  - `__DATA,__thread_ptrs` 指针槽 RVA = `0x032c9090`

#### `libc++` 结构体偏移实证（Apple Clang vs MSVC）
| 结构体 | 字段 | macOS ARM64 偏移 | Win v4.6.2 参考 | 反汇编证据 |
|---|---|---:|---:|---|
| `CGalacticDistanceCache` | `dist_mat.values.data` / `.size` | `+0x20` / `+0x2c` | — | `0x00576844` (`[x0,#0x2c]`), `0x0057690c` (`[x19,#0x20]`) |
| `CGalacticObject` | `handle` | `+0x08` | `+0x08` | `0x005768d8` |
| `CGalacticObject` | `hyperlanes.data` / `.size` | `+0x588` / `+0x594` | `+0x650` / `+0x65c` | `0x002edecc`, `0x002edef8` |
| `CGalacticObject` | `bypasses.data` / `.size` | `+0x5a8` / `+0x5b4` | `+0x670` / `+0x67c` | `0x002ed18c`, `0x002ed194` |
| `CBypass` | `handle` / `conn.data` / `conn.size` / `type` / `system` | `+0x08` / `+0x40` / `+0x4c` / `+0x50` / `+0x78` | 相同 | `0x000f6b60..0x000f6b78`, `0x002edfac`, `0x000f612c` |
| `CBypassType` | `windup` / `winddown` | `+0x528` / `+0x52c` | `+0x640` / `+0x644` | `0x000fc8e0`, `0x000fee70` |
| `CBypassType` | `always_active` | `+0x54e` | `+0x666` | `0x002f1a84` (`ldrb w8, [x8, #0x54e]`) |
| `CGameState` | `all_bypasses.data` / `.size` | `+0x758` / `+0x764` | `+0x578` / `+0x584` | `0x002453ac`, `0x002453b8` |
| `CCountryAI` | `country_handle` | `+0x3a0` | `+0x3a0` | `0x00dfa938` (`CCountryAI::GetCountry()`) |
| `CCountry` | `handle` | `+0x20` | `+0x20` | `0x00dfa95c` |
| `CCountry` | `owned_colonies.size` | `+0x2604` | `+0x2b8c` | `0x0029b0c4` (`CCountry::GetColoniesAmount()`) |
| `CCountry` | `wars.size` | `+0x2a9c` | `+0x307c` | `0x00238480` (`CCountry::IsInAnyWar()`) |
| `CCountry` | `owned_fleets.data` / `.size` | `+0x2b78+0x08` / `+0x2b8c` | `+0x3158` / `+0x316c` | `0x012400ec..0x012400f0`, `0x012401f8` (`CAlertFleetSubmanager`) |
| `CCountry` | `usable_bypasses.data` / `.size` | `+0x33a8` / `+0x33b4` | `+0x3978` / `+0x3984` | `0x002a56f4`, `0x002ed210..0x002ed214` |

### 1.3 暂缓 / 跳过的 AI 站点（Fail-Fast 说明）
- **`CCountry::GetBypassPathJumpsCountWithoutHyperRelay` (`0x002a5c68`)**：反汇编（`0x002f07e4..0x002f0804`）证实其语义为过滤掉 `CBypassType` 等于数据库默认超空间中继器类型的旁路（`[bp->type + 0x10] == [default_hyperrelay_type + 0x10]`），而非 `always_active`。为避免语义偏差，暂缓挂钩并保持原版路径。
- **`CGameState::RecalculateCachedData` (`0x00737848`)**：Cygnus v4.5.2 中该函数为读档/观察者回调聚合入口，并非逐日 AI 热路径；保留原版，仅文档记录。

---

## 2. `opt_scheduler_macos`（裁剪版：QoS + WakeFix + MidTickRenderGate）逆向审计结论

### 2.1 实证 Hook 站点（14 个 Detour，全部位于 `LC_FUNCTION_STARTS`、4B 对齐、无 `ret`）

| 子系统 | # | 站点名称 | RVA | 符号名（`c++filt`） | 16 字节序言签名 | PC 相对重定位检查 |
|---|---:|---|---:|---|---|---|
| **QoS / 线程** | 1 | `Sched_TaskThreadRun` | `0x0256c188` | `NPdxTaskSchedulerDetail::CTaskThread::Run(void*)` | `ff c3 00 d1 f4 4f 01 a9 fd 7b 02 a9 fd 83 00 91` | 无 |
| **QoS / 线程** | 2 | `Sched_SetMainThread` | `0x02570a70` | `NThreads::SetMainThread()` | `fd 7b bf a9 fd 03 00 91 2a 00 80 52 28 6c 00 90` | 第 4 条为 `adrp`（`hook_arm64.cpp` 类 5 已支持） |
| **QoS / 线程** | 3 | `Sched_SetRenderThread` | `0x02570bc0` | `NThreads::SetRenderThread()` | `fd 7b bf a9 fd 03 00 91 c9 6a 00 b0 29 71 40 f9` | 第 3 条为 `adrp`（`hook_arm64.cpp` 类 5 已支持） |
| **QoS / 线程** | 4 | `Sched_GetNumUsable` | `0x02570ee0` | `NThreads::GetNumUsableThreads()` | `ff 43 03 d1 f4 4f 0b a9 fd 7b 0c a9 fd 03 03 91` | 无 |
| **QoS / 线程** | 5 | `Sched_CreateTaskThreads` | `0x0256dd28` | `CPdxTaskScheduler::CreateTaskThreads(int, NThreads::EPriority)` | `ff c3 04 d1 fc 6f 0d a9 fa 67 0e a9 f8 5f 0f a9` | 无 |
| **WakeFix** | 6 | `Sched_NotifyOne` | `0x0256a570` | `CPdxSimpleSignalQueue::Notify(ENotify)` | `f8 5f bc a9 f6 57 01 a9 f4 4f 02 a9 fd 7b 03 a9` | 无 |
| **WakeFix** | 7 | `Sched_NotifyCount` | `0x0256a4ac` | `CPdxSimpleSignalQueue::Notify(int)` | `fa 67 bb a9 f8 5f 01 a9 f6 57 02 a9 f4 4f 03 a9` | 无 |
| **WakeFix** | 8 | `Sched_CleanupFinished4k` | `0x00012ee0` | `NPdxTaskSchedulerDetail::CleanupFinishedTasks<4096, ...>` | `f8 5f bc a9 f6 57 01 a9 f4 4f 02 a9 fd 7b 03 a9` | 无 |
| **WakeFix** | 9 | `Sched_TaskArrayAppend` | `0x0256af74` | `NExperimental::CPdxArray<CPdxPtr<CTask>, int>::Append(...)` | `f8 5f bc a9 f6 57 01 a9 f4 4f 02 a9 fd 7b 03 a9` | 无 |
| **WakeFix** | 10 | `Sched_JobWait` | `0x0256b308` | `CJob::Wait()` | `f6 57 bd a9 f4 4f 01 a9 fd 7b 02 a9 fd 83 00 91` | 无 |
| **WakeFix** | 11 | `Sched_JobWaitAndClear` | `0x0256b470` | `CJob::WaitAndClear()` | `f6 57 bd a9 f4 4f 01 a9 fd 7b 02 a9 fd 83 00 91` | 无 |
| **WakeFix** | 12 | `Sched_TaskWait` | `0x0001a33c` | `CTask::Wait() const` | `f4 4f be a9 fd 7b 01 a9 fd 43 00 91 f3 03 00 aa` | 无 |
| **MidTickGate** | 13 | `Sched_IsRenderNeeded` | `0x00707e60` | `CGameState::IsRenderFrameNeeded(bool, double) const` | `f6 57 bd a9 f4 4f 01 a9 fd 7b 02 a9 fd 83 00 91` | 无 |
| **MidTickGate** | 14 | `Sched_RenderFrame` | `0x00707f2c` | `CGameState::RenderFrame(char const*, int)` | `fc 6f ba a9 fa 67 01 a9 f8 5f 02 a9 f6 57 03 a9` | 无 |

### 2.2 macOS 调度器与 `libc++` 同步原语布局实证
1. **`NThreads::SetCurrentThreadPriority` (`0x02570fb4`) 为空操作**：
   - 反汇编仅 1 条指令：`c0 03 5f d6`（`ret`）。原版 Stellaris 在 macOS 上完全未对游戏线程设置 QoS 等级，全部线程默认同一优先级。
   - `opt_scheduler_macos` 通过挂接 `CTaskThread::Run`（读取 `[worker+0x44]` 优先级并调用 `pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0)`）及 `SetMainThread` / `SetRenderThread`（设置 `QOS_CLASS_USER_INTERACTIVE`），引导 macOS 调度器将主/渲染线程与工作线程调度到全部非 `"Efficiency"` 集群（如 M5 的 `"Super"` + 任何 `"Performance"` 集群），避免被降频到能效核。
2. **`CPdxSignal` (`libc++`) 与 MSVC CRT 内存布局差异**：
   - 通过 `CPdxSimpleSignalQueue::Notify(int)` (`0x0256a4ac`)、`Notify(ENotify)` (`0x0256a570`) 与 `CPdxSignal::ClearAndWaitForSignal()` (`0x0256a414`) 实证：
     - `CPdxSignal` 步长 = **`0x78` (120 字节)**（Windows MSVC 为 `0xa0` 字节，`lsl x9, x8, #7; sub x23, x9, x8, lsl #3` = `128*N - 8*N = 120*N`）。
     - `+0x00`: `std::__1::mutex`（64B），加锁/解锁分别调用宿主 `__stubs` `0x029982bc` (`std::__1::mutex::lock()`) 与 `0x029982c8` (`std::__1::mutex::unlock()`)。
     - `+0x40`: `std::__1::condition_variable`（48B），唤醒调用宿主 `__stubs` `0x02998250` (`std::__1::condition_variable::notify_all()`)。
     - `+0x70`: `uint8_t state`（`0=idle, 1=sleeping, 2=woken`）。
3. **`CPdxTaskScheduler::STaskThreads` 与工作线程 TLS**：
   - 由 `0x0256e6bc` (`RunTasks`)、`0x0256ec9c` (`IsOwnThread`)、`0x0256d3cc` (`GetNumThreads`)、`0x0256e5bc` (`SetNumThreads`) 实证：
     - `STaskThreads` 步长 `0x300`：在 `CPdxTaskScheduler` 中偏移 `+0x100` (`EPriority::AN=2`)、`+0x400` (`N=1`)、`+0x700` (`BN=0`)。
     - `STaskThreads` 内部布局：`+0x00 slots`、`+0x18 num_signals`、`+0xc8 workers[i]`、`+0x2c8 num_threads`（故 BN 计数在 `pool+0x9c8`）、`+0x2d8 shared_ring`（`write_idx=+0x80`, `read_idx=+0xc0`）。
     - `CTaskThread` 布局：`+0x00 pool`、`+0x14 is_busy`、`+0x40 worker_idx`、`+0x44 prio`（`0=BN, 1=N, 2=AN`）。
     - 工作线程元数据 TLV：`(anonymous namespace)::CPdxThreadLocal_TaskThreadMetaData_::Get()::_Data` 描述符 RVA = `0x032c8ef8`（`0x025709e4` 实证：`+0x00 uint8_t is_worker`, `+0x04 int32_t worker_idx`, `+0x08 CTaskThread*`）。
4. **ARM64 弱内存序补充防护**：
   - `CPdxSimpleSignalQueue::Notify(ENotify)` 原版（`0x0256a60c`）仅扫 1 个睡眠槽或全量持锁遍历；在 `wake_subqueue_smart_impl` 中移植到 ARM64 时，必须在无锁扫描 `slot + 0x70` 之前显式执行 `std::atomic_thread_fence(std::memory_order_seq_cst)`（`dmb ish`）并使用 `__atomic_load_n(..., __ATOMIC_ACQUIRE)` 读取状态，防止与工作线程 `ClearAndWaitForSignal()` 之间出现 Load-Store 乱序导致的丢唤醒。

### 2.3 放弃 / 暂缓的调度器子特性（Fail-Fast 说明）
- **x64 内联 TTAS 自旋锁补丁（`MTS_OPT_TTAS`）**：ARM64 采用 LL/SC (`ldaxr/stlxr`) 与 LSE (`casal/swpal`) 原子指令，不存在 x86 `lock bts` 总线风暴问题，按设计彻底放弃，不强搬。
- **`TaskSlab`（`MTS_OPT_TASKSLAB`）**：macOS 已由 `opt_allocator_macos` 通过 `DYLD_INTERPOSE` + `mimalloc` v2.2.7 统一接管全部跨线程小对象分配与释放，无需重复堆层。
- **`SpinWaitTask`（`MTS_OPT_ZEN_SPIN`）**：Cygnus v4.5.2 采用 `CTask::Wait()` + `CPdxSignal` 条件变量而非 x86 Zen PAUSE 自旋等待（仅保留跨平台 `zen_spin_wait_state` 内核供单测覆盖）。

---

## 3. 后续实机一次性验收清单（Phase 3 Live Verification Checklist）

> 以下步骤需在实机环境人工授权后执行（本轮离线实施**未启动游戏、未修改 Steam 目录**）。

1. **注入、重签与 Steam Overlay 兼容性检查**：
   - 确认目标文件已备份：`stellaris.orig` SHA-256 = `c621723d9c8e0c1cd153319208d30a9dfbb9e63675be86f9d0ae7debeaa7fe1b`。
   - 将编译产物 `mt/build_macos/libstellaris_mt.dylib` 拷至 `stellaris.app/Contents/MacOS/libstellaris_mt.dylib`（与按需注入 `@loader_path/libstellaris_mt.dylib` 的 `stellaris` 同级；并在 `/tmp` 脱包完成无 `--options runtime` 的 Ad-hoc `codesign --force --sign -` 后移回）。
   - 通过 **Steam 客户端 + Paradox Launcher** 启动游戏，确认：
     - Steam Overlay（`gameoverlayrenderer.dylib`）快捷键呼出正常、成就/DLC 状态正常；
     - `stellaris_mt.log` 中 `Target detect: Cygnus v4.5.2 (9776) macOS ARM64` 且 `allocator`、`scheduler`、`distmatrix`、`opt_ai` 全部 `installed=1 hooks_failed=0`。
2. **首次实机开启全量影子校验（`VERIFY=1`）**：
   - 在环境或同级 `stellaris_mt.ini` 中配置：
     ```ini
     MTS_OPT_ALLOCATOR=1
     MTS_OPT_DISTMATRIX=1
     MTS_DISTMATRIX_VERIFY=1
     MTS_OPT_AI=1
     MTS_AI_VERIFY=1
     MTS_OPT_SCHEDULER=1
     MTS_MIDTICK_RENDER_HZ=20
     ```
   - 加载中后期存档运行 1 个游戏月（30 天），检查 `stellaris_mt.log` 关机 JSON：
     - `DISTMATRIX VERIFY [PASS]` 且 `dist_mismatches=0, hop_mismatches=0, bypass_mismatches=0`；
     - `opt_ai` 统计中 `verify_mismatches=0`、`queries_fallback=0`、`verify_checked > 0`；
     - `scheduler` 统计中 `qos_workers > 0`、`wakefix.calls > 0`、`midtick.allowed > 0`。
3. **30 天 `debug_dumpgamestate` SHA-256 位精确一致验证**：
   - **对照组（原版）**：恢复 `stellaris.orig`（或设置 `MTS_OPT_DISTMATRIX=0 MTS_OPT_AI=0 MTS_OPT_SCHEDULER=0` 关闭优化但保留日志或纯原版），读同一初始存档，控制台执行 `ticks_per_turn 1`（或固定速度）推进整 30 天，运行 `debug_dumpgamestate`，记录输出文件 SHA-256。
   - **实验组（开启 Phase 2+3 优化）**：关闭 `VERIFY`（`MTS_DISTMATRIX_VERIFY=0 MTS_AI_VERIFY=0`），读同一初始存档推进相同 30 天并执行 `debug_dumpgamestate`。
   - 对比两份 gamestate dump 的 `shasum -a 256`：**必须 100% 逐字节一致**。
4. **退出清理与回归**：
   - 从主菜单正常退出游戏及直接退出桌面均 0 崩溃、`SHUTDOWN` 汇总日志完整输出。
