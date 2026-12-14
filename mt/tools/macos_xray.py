#!/usr/bin/env python3
"""
macOS Apple Silicon X-Ray hotspot profiler analyzer for Stellaris.

Parses macOS `/usr/bin/sample` text reports and `xcrun xctrace export` XML files,
computes inclusive and exclusive hotspots across threads, and groups hot symbols
by Clausewitz subsystem (DailyUpdate, DistanceMatrix, Render/GUI, Allocator,
Threading, VFS/Init/Loc).
"""
import argparse
import os
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import defaultdict


SUBSYSTEM_RULES = [
    ("DistanceMatrix", re.compile(r"DistanceCache|BuildHyperlane|BypassCache|ShortestPath|AStar", re.I)),
    ("DailyUpdate", re.compile(r"DailyUpdate|CSectorManager|CCountry::|CFleet::|CShip::|CPlanet::|CPop|CModifier", re.I)),
    ("Render/GUI", re.compile(r"Render|CGraphics|CMapIcon|CGui|Metal|MTL|Quartz|OpenGL|Shader|Mesh|Texture|Draw", re.I)),
    ("Allocator", re.compile(r"malloc|free|realloc|calloc|nanov2|szone|mimalloc|mi_|operator new|operator delete", re.I)),
    ("Threading", re.compile(r"__psynch|__workq|pthread|NThreadUtil|TaskThread|Worker|semaphore|cond_wait|sched_yield", re.I)),
    ("VFS/Init/Loc", re.compile(r"PHYSFS|VFS|Localization|SLanguage|CGameApplication::Init", re.I)),
    # Case-sensitive word-boundary match for POSIX I/O symbols so `CGameState`/`ThreadPool` don't misclassify.
    ("VFS/Init/Loc", re.compile(r"\b(?:fopen|fread|pread|read|write|stat|fstat|lstat|access)\b")),
]

IDLE_PATS = re.compile(r"__psynch_cvwait|__workq_kernreturn|mach_msg2_trap|kevent|__ulock_wait|semaphore_wait")


def classify_symbol(sym: str) -> str:
    for name, pat in SUBSYSTEM_RULES:
        if pat.search(sym):
            return name
    return "Other/Engine"


def _strip_frame_addr(func: str) -> str:
    cleaned = re.sub(r"\s+\+\s+\d+(?:,\d+)*\s+\[0x[0-9a-fA-F]+\]$", "", func)
    cleaned = re.sub(r"\s+\[0x[0-9a-fA-F]+\]$", "", cleaned)
    return cleaned.strip()


def parse_sample_file(path: str):
    """
    Parse macOS `/usr/bin/sample` Call graph + Sort by top of stack sections.
    """
    inclusive = defaultdict(int)
    exclusive = defaultdict(int)
    top_stack_counts = defaultdict(int)
    subsystems = defaultdict(int)
    thread_totals = {}
    in_call_graph = False
    in_top_stack = False

    # Call graph examples:
    #   2273 Thread_2957285: Main Thread   DispatchQueue_<multiple>
    #   853 Thread_4201581   DispatchQueue_1: com.apple.main-thread  (serial)
    thread_re = re.compile(r"^\s+(\d+)\s+(Thread_\d+(?::|\s|$).*)$")
    frame_re = re.compile(r"^([\s+|!:]+?)(\d+)\s+(.+?)(?:\s+\(in\s+([^)]+)\).*)?$")
    # Top-of-stack examples:
    #   CCountry::DailyUpdate  (in stellaris)        60
    #   ???  (in sample_cpp_test)  load address 0x100d70000 + 0x428  [0x100d70428]        62
    top_re = re.compile(r"^\s+(.+?)\s+\(in\s+([^)]+)\)(?:\s+.*?)?\s+(\d+)\s*$")

    # stack entries: [depth, count, func_label, children_sum]
    stack = []

    def flush_stack(target_depth: int):
        while stack and stack[-1][0] >= target_depth:
            _, cnt, lbl, children_sum = stack.pop()
            self_cnt = cnt - children_sum
            if self_cnt > 0:
                exclusive[lbl] += self_cnt

    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            line = raw_line.rstrip("\r\n")
            if line.strip() == "Call graph:":
                in_call_graph = True
                in_top_stack = False
                continue
            if line.startswith("Total number in stack"):
                flush_stack(-1)
                in_call_graph = False
                continue
            if line.startswith("Sort by top of stack"):
                in_top_stack = True
                in_call_graph = False
                continue
            if line.startswith("Binary Images:"):
                in_top_stack = False
                in_call_graph = False
                break

            if in_call_graph:
                tm = thread_re.match(line)
                if tm:
                    flush_stack(-1)
                    t_cnt = int(tm.group(1))
                    t_name = tm.group(2).strip()
                    thread_totals[t_name] = t_cnt
                    continue
                fm = frame_re.match(line)
                if fm:
                    prefix, cnt_s, func, mod = fm.groups()
                    depth = len(prefix)
                    cnt = int(cnt_s)
                    clean_func = _strip_frame_addr(func)
                    label = f"{clean_func} ({mod})" if mod else clean_func
                    flush_stack(depth)
                    if stack:
                        stack[-1][3] += cnt
                    # Deduplicate recursive/split nodes in the active call stack
                    if not any(frame[2] == label for frame in stack):
                        inclusive[label] += cnt
                    stack.append([depth, cnt, label, 0])
            elif in_top_stack:
                tm = top_re.match(line)
                if tm:
                    func, mod, cnt_s = tm.groups()
                    clean_func = _strip_frame_addr(func)
                    label = f"{clean_func} ({mod})"
                    top_stack_counts[label] += int(cnt_s)

    flush_stack(-1)
    for label, cnt in top_stack_counts.items():
        if cnt > exclusive.get(label, 0):
            exclusive[label] = cnt

    for label, cnt in exclusive.items():
        subsystems[classify_symbol(label)] += cnt

    return {
        "threads": thread_totals,
        "inclusive": inclusive,
        "exclusive": exclusive,
        "subsystems": subsystems,
    }


def _resolve_weight(w_el, weights_by_id: dict) -> int:
    if w_el is None:
        return 1
    ref = w_el.attrib.get("ref")
    if ref and not (w_el.text and w_el.text.strip()):
        return weights_by_id.get(ref, 1)
    val = 1
    if w_el.text and w_el.text.strip():
        try:
            val = int(float(w_el.text.strip()))
        except ValueError:
            val = 1
    wid = w_el.attrib.get("id")
    if wid:
        weights_by_id[wid] = val
    return val


def parse_xctrace_xml(path: str):
    """
    Parse `xcrun xctrace export --input trace.trace --xpath ...` XML table export,
    resolving `id`/`ref` deduplication across `<frame>`, `<backtrace>`, and `<weight>`.
    """
    inclusive = defaultdict(int)
    exclusive = defaultdict(int)
    subsystems = defaultdict(int)

    tree = ET.parse(path)
    root = tree.getroot()
    frames_by_id = {}
    backtraces_by_id = {}
    weights_by_id = {}

    for elem in root.iter("frame"):
        fid = elem.attrib.get("id")
        name = elem.attrib.get("name", "")
        if fid and name:
            frames_by_id[fid] = name

    for row in root.iter("row"):
        bt = row.find("backtrace")
        if bt is None:
            continue
        bt_ref = bt.attrib.get("ref")
        if bt_ref and bt.find("frame") is None:
            frames = backtraces_by_id.get(bt_ref, [])
        else:
            frames = []
            for f in bt.findall("frame"):
                ref = f.attrib.get("ref")
                name = frames_by_id.get(ref, f.attrib.get("name", ""))
                if not name and f.attrib.get("id"):
                    name = frames_by_id.get(f.attrib["id"], "")
                if name:
                    frames.append(name)
            bt_id = bt.attrib.get("id")
            if bt_id and frames:
                backtraces_by_id[bt_id] = frames
        if not frames:
            continue

        weight = _resolve_weight(row.find("weight"), weights_by_id)
        exclusive[frames[0]] += weight
        subsystems[classify_symbol(frames[0])] += weight
        seen = set()
        for sym in frames:
            if sym not in seen:
                inclusive[sym] += weight
                seen.add(sym)

    return {
        "threads": {},
        "inclusive": inclusive,
        "exclusive": exclusive,
        "subsystems": subsystems,
    }


def print_report(data: dict, top_n: int, exclude_idle: bool):
    excl = dict(data["exclusive"])
    incl = dict(data["inclusive"])
    subs = dict(data["subsystems"])

    if exclude_idle:
        excl = {k: v for k, v in excl.items() if not IDLE_PATS.search(k)}
        incl = {k: v for k, v in incl.items() if not IDLE_PATS.search(k)}
        subs = defaultdict(int)
        for k, v in excl.items():
            subs[classify_symbol(k)] += v

    raw_total_excl = sum(excl.values())
    denom = raw_total_excl or 1
    print(f"=== Stellaris macOS X-Ray Hotspot Report (total_exclusive_samples={raw_total_excl}) ===")
    if data["threads"]:
        top_threads = sorted(data["threads"].items(), key=lambda x: -x[1])[:5]
        print("Top Threads:")
        for tname, tcnt in top_threads:
            print(f"  {tcnt:7d}  {tname}")

    print("\nSubsystem Breakdown (Exclusive Samples):")
    for sname, scnt in sorted(subs.items(), key=lambda x: -x[1]):
        pct = 100.0 * scnt / denom
        print(f"  {sname:<18s} {scnt:8d} ({pct:5.1f}%)")

    print(f"\nTop {top_n} Exclusive Hotspots:")
    for sym, cnt in sorted(excl.items(), key=lambda x: -x[1])[:top_n]:
        pct = 100.0 * cnt / denom
        print(f"  {cnt:8d} ({pct:5.1f}%)  {sym}")

    print(f"\nTop {top_n} Inclusive Call-Tree Frames:")
    top_incl_total = max(incl.values()) if incl else 1
    for sym, cnt in sorted(incl.items(), key=lambda x: -x[1])[:top_n]:
        pct = 100.0 * cnt / top_incl_total
        print(f"  {cnt:8d} ({pct:5.1f}% of peak)  {sym}")


def run_selftest() -> int:
    assert classify_symbol("CGameState::Update (stellaris)") == "Other/Engine"
    assert classify_symbol("ThreadPool::Run (stellaris)") == "Other/Engine"
    assert classify_symbol("read (libsystem_kernel.dylib)") == "VFS/Init/Loc"
    assert classify_symbol("PHYSFS_openRead (stellaris)") == "VFS/Init/Loc"

    sample_text = """Call graph:
    100 Thread_4201581   DispatchQueue_1: com.apple.main-thread  (serial)
    + 100 main  (in stellaris) + 72  [0x100001000]
    +   80 builtin_sum  (in stellaris) + 12  [0x100002000]
    +     60 builtin_sum  (in stellaris) + 24,36  [0x100002010]
    +   20 ???  [0x100003000]
Total number in stack (recursive counted multiple, when >=5):
Sort by top of stack, same collapsed (when >= 5):
        ???  (in stellaris)  load address 0x100000000 + 0x428  [0x100000428]        15
        ???  (in stellaris)  load address 0x100000000 + 0x500  [0x100000500]         5
Binary Images:
"""
    xctrace_xml = """<trace-query-result>
<node>
  <row>
    <weight id="1" fmt="1.00 ms">1000000</weight>
    <backtrace id="10">
      <frame id="100" name="CCountry::DailyUpdate"/>
      <frame id="101" name="main"/>
    </backtrace>
  </row>
  <row>
    <weight ref="1"/>
    <backtrace ref="10"/>
  </row>
  <row>
    <weight ref="1"/>
    <backtrace id="11">
      <frame ref="100"/>
      <frame ref="101"/>
    </backtrace>
  </row>
</node>
</trace-query-result>
"""
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as sf:
        sf.write(sample_text)
        sp = sf.name
    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as xf:
        xf.write(xctrace_xml)
        xp = xf.name
    try:
        sdata = parse_sample_file(sp)
        assert len(sdata["threads"]) == 1, sdata["threads"]
        # Recursive split node must NOT double-count inclusive samples (must stay 80, not 140)
        assert sdata["inclusive"]["builtin_sum (stellaris)"] == 80, sdata["inclusive"]
        # Frame without `(in ...)` must be parsed
        assert sdata["exclusive"]["???"] == 20, sdata["exclusive"]
        # Stripped top-of-stack lines with `load address` must accumulate
        assert sdata["exclusive"]["??? (stellaris)"] == 20, sdata["exclusive"]

        xdata = parse_xctrace_xml(xp)
        assert xdata["exclusive"]["CCountry::DailyUpdate"] == 3000000, xdata["exclusive"]
        assert xdata["inclusive"]["main"] == 3000000, xdata["inclusive"]
        assert xdata["subsystems"]["DailyUpdate"] == 3000000, xdata["subsystems"]
    finally:
        os.unlink(sp)
        os.unlink(xp)

    print("[PASS] macos_xray.py selftest passed")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="macOS Apple Silicon X-Ray profiler analyzer")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--sample", help="Path to /usr/bin/sample text report")
    group.add_argument("--xctrace", help="Path to xcrun xctrace XML export")
    group.add_argument("--selftest", action="store_true", help="Run built-in parser & classifier self-tests")
    parser.add_argument("--top", type=int, default=15, help="Number of top functions to print")
    parser.add_argument("--include-idle", action="store_true", help="Include kernel idle waits (__psynch_cvwait etc.)")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()
    if args.sample:
        data = parse_sample_file(args.sample)
    else:
        data = parse_xctrace_xml(args.xctrace)

    print_report(data, args.top, exclude_idle=not args.include_idle)
    return 0


if __name__ == "__main__":
    sys.exit(main())
