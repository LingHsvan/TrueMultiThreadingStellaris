#!/usr/bin/env python3
"""
macOS Apple Silicon X-Ray hotspot profiler analyzer for Stellaris.

Parses macOS `/usr/bin/sample` text reports and `xcrun xctrace export` XML files,
computes inclusive and exclusive hotspots across threads, and groups hot symbols
by Clausewitz subsystem (DailyUpdate, DistanceMatrix, Render/GUI, Allocator,
Threading, VFS/Localization/Init).
"""
import argparse
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict


SUBSYSTEM_RULES = [
    ("DistanceMatrix", re.compile(r"DistanceCache|BuildHyperlane|BypassCache|ShortestPath|AStar", re.I)),
    ("DailyUpdate", re.compile(r"DailyUpdate|CSectorManager|CCountry::|CFleet::|CShip::|CPlanet::|CPop|CModifier", re.I)),
    ("Render/GUI", re.compile(r"Render|CGraphics|CMapIcon|CGui|Metal|MTL|Quartz|OpenGL|Shader|Mesh|Texture|Draw", re.I)),
    ("Allocator", re.compile(r"malloc|free|realloc|calloc|nanov2|szone|mimalloc|mi_|operator new|operator delete", re.I)),
    ("Threading", re.compile(r"__psynch|__workq|pthread|NThreadUtil|TaskThread|Worker|semaphore|cond_wait|sched_yield", re.I)),
    ("VFS/Init/Loc", re.compile(r"PHYSFS|VFS|Localization|SLanguage|CGameApplication::Init|fopen|read|stat|access", re.I)),
]


def classify_symbol(sym: str) -> str:
    for name, pat in SUBSYSTEM_RULES:
        if pat.search(sym):
            return name
    return "Other/Engine"


def parse_sample_file(path: str):
    """
    Parse macOS `/usr/bin/sample` Call graph + Sort by top of stack sections.
    """
    inclusive = defaultdict(int)
    exclusive = defaultdict(int)
    subsystems = defaultdict(int)
    thread_totals = {}
    in_call_graph = False
    in_top_stack = False

    # Call graph line examples:
    #   +   2273 main  (in stellaris) + 72  [0x10280d6a0]
    #   2273 Thread_2957285: Main Thread   DispatchQueue_<multiple>
    thread_re = re.compile(r"^\s+(\d+)\s+(Thread_\d+:\s+.*)$")
    frame_re = re.compile(r"^([\s+|!:]+?)(\d+)\s+(.+?)\s+(?:\(in\s+([^)]+)\)|$)")
    top_re = re.compile(r"^\s+(.+?)\s+\(in\s+([^)]+)\)\s+(\d+)\s*$")

    stack = []  # list of (depth, count, func_label, had_children)

    def flush_stack(target_depth: int):
        while stack and stack[-1][0] >= target_depth:
            _, cnt, lbl, has_child = stack.pop()
            if not has_child:
                exclusive[lbl] += cnt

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
                    clean_func = re.sub(r"\s+\+\s+\d+\s+\[0x[0-9a-fA-F]+\]$", "", func).strip()
                    label = f"{clean_func} ({mod})" if mod else clean_func
                    flush_stack(depth)
                    if stack:
                        stack[-1][3] = True
                    inclusive[label] += cnt
                    stack.append([depth, cnt, label, False])
            elif in_top_stack:
                tm = top_re.match(line)
                if tm:
                    func, mod, cnt_s = tm.groups()
                    label = f"{func.strip()} ({mod})"
                    cnt = int(cnt_s)
                    # Top-of-stack section is authoritative if Call graph had collapsed/uncounted nodes
                    if label not in exclusive or cnt > exclusive[label]:
                        exclusive[label] = cnt

    flush_stack(-1)
    for label, cnt in exclusive.items():
        subsystems[classify_symbol(label)] += cnt

    return {
        "threads": thread_totals,
        "inclusive": inclusive,
        "exclusive": exclusive,
        "subsystems": subsystems,
    }


def parse_xctrace_xml(path: str):
    """
    Parse `xcrun xctrace export --input trace.trace --xpath ...` XML table export.
    """
    inclusive = defaultdict(int)
    exclusive = defaultdict(int)
    subsystems = defaultdict(int)

    tree = ET.parse(path)
    root = tree.getroot()
    frames_by_id = {}

    for elem in root.iter("frame"):
        fid = elem.attrib.get("id")
        name = elem.attrib.get("name", "")
        if fid and name:
            frames_by_id[fid] = name

    for row in root.iter("row"):
        bt = row.find("backtrace")
        if bt is None:
            continue
        frames = []
        for f in bt.findall("frame"):
            ref = f.attrib.get("ref")
            name = frames_by_id.get(ref, f.attrib.get("name", ""))
            if name:
                frames.append(name)
        if not frames:
            continue
        weight = 1
        w_el = row.find("weight")
        if w_el is not None and w_el.text:
            try:
                weight = int(float(w_el.text))
            except ValueError:
                weight = 1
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

    idle_pats = re.compile(r"__psynch_cvwait|__workq_kernreturn|mach_msg2_trap|kevent|__ulock_wait|semaphore_wait")
    if exclude_idle:
        excl = {k: v for k, v in excl.items() if not idle_pats.search(k)}
        incl = {k: v for k, v in incl.items() if not idle_pats.search(k)}
        subs = defaultdict(int)
        for k, v in excl.items():
            subs[classify_symbol(k)] += v

    total_excl = sum(excl.values()) or 1
    print(f"=== Stellaris macOS X-Ray Hotspot Report (total_exclusive_samples={total_excl}) ===")
    if data["threads"]:
        top_threads = sorted(data["threads"].items(), key=lambda x: -x[1])[:5]
        print("Top Threads:")
        for tname, tcnt in top_threads:
            print(f"  {tcnt:7d}  {tname}")

    print("\nSubsystem Breakdown (Exclusive Samples):")
    for sname, scnt in sorted(subs.items(), key=lambda x: -x[1]):
        pct = 100.0 * scnt / total_excl
        print(f"  {sname:<18s} {scnt:8d} ({pct:5.1f}%)")

    print(f"\nTop {top_n} Exclusive Hotspots:")
    for sym, cnt in sorted(excl.items(), key=lambda x: -x[1])[:top_n]:
        pct = 100.0 * cnt / total_excl
        print(f"  {cnt:8d} ({pct:5.1f}%)  {sym}")

    print(f"\nTop {top_n} Inclusive Call-Tree Frames:")
    top_incl_total = max(incl.values()) if incl else 1
    for sym, cnt in sorted(incl.items(), key=lambda x: -x[1])[:top_n]:
        pct = 100.0 * cnt / top_incl_total
        print(f"  {cnt:8d} ({pct:5.1f}% of peak)  {sym}")


def main() -> int:
    parser = argparse.ArgumentParser(description="macOS Apple Silicon X-Ray profiler analyzer")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--sample", help="Path to /usr/bin/sample text report")
    group.add_argument("--xctrace", help="Path to xcrun xctrace XML export")
    parser.add_argument("--top", type=int, default=15, help="Number of top functions to print")
    parser.add_argument("--include-idle", action="store_true", help="Include kernel idle waits (__psynch_cvwait etc.)")
    args = parser.parse_args()

    if args.sample:
        data = parse_sample_file(args.sample)
    else:
        data = parse_xctrace_xml(args.xctrace)

    print_report(data, args.top, exclude_idle=not args.include_idle)
    return 0


if __name__ == "__main__":
    sys.exit(main())
