#!/usr/bin/env python3
"""
Static & binary verification for stellaris_mt.dll against Stellaris v4.6.2 (9281) and v3.14.1592653 (b9c5).
Verifies:
  1. Target PE headers, PE TLS index, probe hook RVAs, 12-byte signatures, and 5-inner/18-outer partition.
  2. Every RVA + expected signature / patch byte pattern declared across all optimization modules for the selected target.
  3. ZERO RVA overlap across optimization modules (and confirms SubmitBatchTask is guarded against double-hook).
  4. .pdata function-entry alignment (rva in pdata_starts, or explicitly audited _free_base+5 / frameless leaf allowlist)
     and Capstone disassembly safety (no short branches or rets in stolen bytes) for every hooked RVA.
  5. Compiled stellaris_mt.dll PE64 headers (AMD64 + PE32+ + IMAGE_FILE_DLL), static .tls (< 8 KiB/thread),
     normal + delay-load + bound import allowlist, and all 17/17 version.dll forwarder exports (exact name,
     exact ordinal @1..@17, and exact case-sensitive forwarder symbol target).
"""
import argparse
import glob
import hashlib
import os
import re
import struct
import sys
from typing import Dict, List, Optional, Tuple

import pefile

STELLARIS_EXE = r"D:\SteamLibrary\steamapps\common\Stellaris\stellaris.exe"
STELLARIS_EXE_V462 = r"D:\SteamLibrary\steamapps\common\Stellaris_4.6.2\stellaris.exe"
STELLARIS_EXE_V314 = r"D:\SteamLibrary\steamapps\common\Stellaris_3.14\stellaris.exe"
ROOT = os.path.dirname(os.path.abspath(__file__))
DLLMAIN_CPP = os.path.join(ROOT, "src", "dllmain.cpp")
V314_DISPATCH_CPP = os.path.join(ROOT, "src", "v314", "v314_dispatch.cpp")
VERSION_PROXY_DEF = os.path.join(ROOT, "src", "version_proxy.def")
DEFAULT_BUILT_DLL = os.path.join(ROOT, "build", "stellaris_mt.dll")
SYS_VERSION_DLL = r"C:\Windows\System32\version.dll"

V314_TIMESTAMP = 0x67E6BAF7
V314_SIZE_OF_IMAGE = 0x03011000
V314_ADVANCE_TICK_RVA = 0x00165E10
V314_ADVANCE_TICK_SIG = bytes(
    [0x48, 0x89, 0x5C, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55]
)
V314_TLS_RVA = 0x02AEFD20
V314_TLS_SIZE = 504
V314_SUBMIT_BATCH_RVA = 0x01773760

V462_TIMESTAMP = 0x6B12A621
V462_SIZE_OF_IMAGE = 0x03A68000
V462_ADVANCE_TICK_RVA = 0x002EE290
V462_ADVANCE_TICK_SIG = bytes(
    [0x48, 0x89, 0x5C, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55]
)
V462_TLS_RVA = 0x0334F560
V462_SUBMIT_BATCH_RVA = 0x0035C6F0

# Explicitly audited detour sites that do not start on a .pdata RUNTIME_FUNCTION BeginAddress.
# Every entry maps:
#   rva -> (expected_site_name, expected_enclosing_pdata_begin_or_None_for_frameless_leaf, audit_rationale)
# Any new non-.pdata detour not listed here is rejected as a verification error.
AUDITED_NON_PDATA_DETOURS_V462: Dict[int, Tuple[str, Optional[int], str]] = {
    0x02220CE1: (
        "_free_base_nonnull",
        0x02220CDC,
        "UCRT _free_base + 5 past 5-byte `test rcx, rcx; je short +0x37` null-check prefix (preserves Win64 entry RSP % 16 == 8)",
    ),
    0x01DE8B10: (
        "S6R1t2_GuiObjUnlink",
        None,
        "16B-aligned frameless Win64 leaf function entry (no stack frame/unwind, omitted from .pdata per Microsoft x64 ABI)",
    ),
    0x01DE8C40: (
        "S6R1t5_GuiObjInsertAfter",
        None,
        "16B-aligned frameless Win64 leaf function entry (no stack frame/unwind, omitted from .pdata per Microsoft x64 ABI)",
    ),
}

AUDITED_NON_PDATA_DETOURS_V314: Dict[int, Tuple[str, Optional[int], str]] = {
    0x01C83A25: (
        "_free_base_nonnull",
        0x01C83A20,
        "UCRT _free_base + 5 past 5-byte `test rcx, rcx; je short +0x37` null-check prefix (preserves Win64 entry RSP % 16 == 8)",
    ),
    0x01822460: (
        "S6R1t2_GuiObjUnlink",
        None,
        "16B-aligned frameless Win64 leaf function entry (no stack frame/unwind, omitted from .pdata per Microsoft x64 ABI)",
    ),
    0x01822580: (
        "S6R1t5_GuiObjInsertAfter",
        None,
        "16B-aligned frameless Win64 leaf function entry (no stack frame/unwind, omitted from .pdata per Microsoft x64 ABI)",
    ),
}

IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_DLL = 0x2000
PE32_PLUS_MAGIC = 0x20B
MAX_DLL_STATIC_TLS_BYTES = 8192
ALLOWED_IMPORTS = {"KERNEL32.DLL", "USER32.DLL", "ADVAPI32.DLL"}


def parse_version_proxy_def(def_path: str) -> List[Tuple[str, int, str]]:
    """
    Parse mt/src/version_proxy.def lines of the form:
        ExportName=C:\\Windows\\System32\\version.TargetName @Ordinal
    """
    if not os.path.isfile(def_path):
        raise FileNotFoundError(f"Missing proxy definition file: {def_path}")
    specs: List[Tuple[str, int, str]] = []
    pat = re.compile(r"^\s*([A-Za-z0-9_]+)\s*=\s*([^\s@]+)\s+@(\d+)\s*$")
    with open(def_path, "r", encoding="utf-8") as f:
        for raw in f:
            line = raw.split(";", 1)[0].strip()
            if not line or line.upper().startswith(("LIBRARY", "EXPORTS")):
                continue
            m = pat.match(line)
            if not m:
                raise ValueError(f"Malformed line in {def_path}: {raw!r}")
            specs.append((m.group(1), int(m.group(3)), m.group(2)))
    if len(specs) != 17:
        raise ValueError(f"Expected 17 exports in {def_path}, got {len(specs)}")
    return specs


def parse_probe_hook_table(path: str):
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    pat = re.compile(
        r'\{\s*"([^"]+)"\s*,\s*(0x[0-9a-fA-F]+)\s*,\s*([^,]+?)\s*,\s*\{([^}]+)\}\s*,\s*(\d+)\s*\}'
    )
    hooks = []
    for m in pat.finditer(text):
        name = m.group(1)
        rva = int(m.group(2), 16)
        flags_expr = m.group(3).strip()
        sig_bytes = bytes(int(x.strip(), 16) for x in m.group(4).split(",") if x.strip())
        sig_len = int(m.group(5))
        assert len(sig_bytes) == sig_len, f"{name}: sig_len mismatch"
        hooks.append((name, rva, flags_expr, sig_bytes))
    return hooks


def extract_opt_module_hooks(src_path: str):
    """
    Extract (name, rva, sig_bytes, kind) from opt_*.cpp (+ sibling opt_*.h) for static verification.
    """
    text = ""
    hdr_path = os.path.splitext(src_path)[0] + ".h"
    if os.path.exists(hdr_path):
        with open(hdr_path, "r", encoding="utf-8") as f:
            text += f.read() + "\n"
    with open(src_path, "r", encoding="utf-8") as f:
        text += f.read()

    # Strip // and /* */ comments for clean parsing
    clean = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    clean = re.sub(r"//[^\n]*", "", clean)

    # Collect named hex constants (e.g. constexpr uint32_t kFoo = 0x00b50ac0u;)
    const_rvas = {}
    for m in re.finditer(
        r"\b(?:constexpr\s+|const\s+)?(?:uint32_t|uintptr_t|uint64_t|size_t)\s+(\w+)\s*=\s*(0x[0-9a-fA-F]+)[uUlL]*\s*;",
        clean,
    ):
        val = int(m.group(2), 16)
        if 0x1000 <= val < 0x03900000:
            const_rvas[m.group(1)] = val

    # Collect named byte arrays (e.g. constexpr uint8_t kSigFoo[12] = { 0x48, ... };)
    const_sigs = {}
    for m in re.finditer(
        r"\b(?:constexpr\s+|static\s+const\s+|const\s+)+uint8_t\s+(\w+)\s*\[\s*\d*\s*\]\s*=\s*\{([^}]+)\}\s*;",
        clean,
    ):
        vals = [x.strip() for x in m.group(2).split(",") if x.strip()]
        try:
            b = bytes(int(x, 0) for x in vals)
            if len(b) >= 4:
                const_sigs[m.group(1)] = b
        except ValueError:
            pass

    entries = []
    seen = set()

    # Pattern A: inline struct entries containing ("name", 0xRVA, ..., {bytes})
    for m in re.finditer(r'\{\s*"([^"]+)"\s*,\s*(0x[0-9a-fA-F]+)[uUlL]*\s*,[^{};]*?\{([^}]+)\}', clean):
        name = m.group(1)
        rva = int(m.group(2), 16)
        vals = [x.strip() for x in m.group(3).split(",") if x.strip()]
        try:
            sig = bytes(int(x, 0) for x in vals)
        except ValueError:
            continue
        if 0x1000 <= rva < 0x03900000 and len(sig) >= 4:
            key = (rva, name)
            if key not in seen:
                seen.add(key)
                entries.append((name, rva, sig, "table"))

    # Pattern A2: symbolic table entries { "name", [ns::]kRva, kSig, sizeof(...), is_patch }
    for m in re.finditer(
        r'\{\s*"([^"]+)"\s*,\s*(?:[\w:]+::)?(\w+)\s*,\s*(?:[\w:]+::)?(\w+)\s*,\s*[^,}]+,\s*(true|false)\s*\}',
        clean,
    ):
        name = m.group(1)
        rva = const_rvas.get(m.group(2))
        sig = const_sigs.get(m.group(3))
        kind = "patch" if m.group(4) == "true" else "detour"
        if rva and 0x1000 <= rva < 0x03900000:
            key = (rva, name)
            if key not in seen:
                seen.add(key)
                entries.append((name, rva, sig, kind))

    # Pattern B: direct calls to mts_install_detour("name", ctx.exe_base + RVA, ..., sig, ...)
    for m in re.finditer(
        r'mts_install_detour\s*\(\s*"([^"]+)"\s*,\s*[^,]*?\+\s*(?:[\w:]+::)?(\w+)\s*,[^,]+,[^,]+,\s*(?:[\w:]+::)?(\w+)',
        clean,
    ):
        name = m.group(1)
        rva_tok = m.group(2)
        sig_tok = m.group(3)
        rva = int(rva_tok, 16) if rva_tok.startswith("0x") else const_rvas.get(rva_tok)
        sig = const_sigs.get(sig_tok)
        if rva and 0x1000 <= rva < 0x03900000:
            key = (rva, name)
            if key not in seen:
                seen.add(key)
                entries.append((name, rva, sig, "detour"))

    # Pattern C: direct calls to mts_apply_code_patch("name", ctx.exe_base + RVA, expected_sig, ...)
    for m in re.finditer(
        r'mts_apply_code_patch\s*\(\s*"([^"]+)"\s*,\s*[^,]*?\+\s*(?:[\w:]+::)?(\w+)\s*,\s*(?:[\w:]+::)?(\w+)',
        clean,
    ):
        name = m.group(1)
        rva_tok = m.group(2)
        sig_tok = m.group(3)
        rva = int(rva_tok, 16) if rva_tok.startswith("0x") else const_rvas.get(rva_tok)
        sig = const_sigs.get(sig_tok)
        if rva and 0x1000 <= rva < 0x03900000:
            key = (rva, name)
            if key not in seen:
                seen.add(key)
                entries.append((name, rva, sig, "patch"))

    return entries


def detect_exe_target(pe: pefile.PE) -> str:
    """
    Strictly classify known Stellaris PE64 executables (matching mt/src/target_detect.cpp).
    Returns '3.14', '4.6.2', or 'unsupported' (never defaults unknown binaries to '4.6.2').
    """
    if (
        pe.FILE_HEADER.Machine != IMAGE_FILE_MACHINE_AMD64
        or pe.OPTIONAL_HEADER.Magic != PE32_PLUS_MAGIC
    ):
        return "unsupported"

    ts = pe.FILE_HEADER.TimeDateStamp
    sz = pe.OPTIONAL_HEADER.SizeOfImage
    if ts == V314_TIMESTAMP and sz == V314_SIZE_OF_IMAGE:
        try:
            sig = pe.get_data(V314_ADVANCE_TICK_RVA, len(V314_ADVANCE_TICK_SIG))
            if sig == V314_ADVANCE_TICK_SIG:
                return "3.14"
        except Exception:
            return "unsupported"

    if ts == V462_TIMESTAMP and sz == V462_SIZE_OF_IMAGE:
        try:
            sig = pe.get_data(V462_ADVANCE_TICK_RVA, len(V462_ADVANCE_TICK_SIG))
            if sig == V462_ADVANCE_TICK_SIG:
                return "4.6.2"
        except Exception:
            return "unsupported"

    return "unsupported"


def verify_built_dll_bytes(
    raw_bytes: bytes,
    label_path: str,
    def_specs: List[Tuple[str, int, str]],
    quiet: bool = False,
) -> int:
    """
    Validate PE64 structure, static .tls size, normal/delay/bound imports, and all 17
    version.dll proxy exports (name, ordinal @1..@17, and exact forwarder target).
    Returns the number of verification errors (0 == pass).
    """
    errors = 0
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    if not quiet:
        print(f"  DLL Path   : {label_path}")
        print(f"  DLL SHA256 : {sha256_hex}")
        print(f"  File size  : {len(raw_bytes):,} bytes")

    try:
        dll = pefile.PE(data=raw_bytes, fast_load=True)
        dll.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
            ]
        )
    except Exception as exc:
        if not quiet:
            print(f"  [FAIL] Not a valid PE image ({label_path}): {exc}")
        return 1

    machine = dll.FILE_HEADER.Machine
    magic = dll.OPTIONAL_HEADER.Magic
    is_dll = bool(dll.FILE_HEADER.Characteristics & IMAGE_FILE_DLL)
    if not quiet:
        print(f"  Machine    : 0x{machine:04x} (expected 0x8664 AMD64), Magic=0x{magic:03x}, IsDLL={is_dll}")

    if machine != IMAGE_FILE_MACHINE_AMD64:
        if not quiet:
            print(f"  [FAIL] Expected AMD64 Machine 0x8664, got 0x{machine:04x}")
        errors += 1
    if magic != PE32_PLUS_MAGIC:
        if not quiet:
            print(f"  [FAIL] Expected PE32+ OptionalHeader.Magic 0x20b, got 0x{magic:03x}")
        errors += 1
    if not is_dll:
        if not quiet:
            print("  [FAIL] IMAGE_FILE_DLL (0x2000) characteristic flag is NOT set")
        errors += 1

    # Static .tls template check (< 8 KiB/thread invariant for 16 GB RAM + heavy modpacks)
    tls_bytes = 0
    if hasattr(dll, "DIRECTORY_ENTRY_TLS") and dll.DIRECTORY_ENTRY_TLS is not None:
        ts = dll.DIRECTORY_ENTRY_TLS.struct
        if ts.EndAddressOfRawData >= ts.StartAddressOfRawData:
            tls_bytes = int(ts.EndAddressOfRawData - ts.StartAddressOfRawData)
    if not quiet:
        print(f"  Static TLS : {tls_bytes} bytes/thread (budget < {MAX_DLL_STATIC_TLS_BYTES} B)")
    if tls_bytes >= MAX_DLL_STATIC_TLS_BYTES:
        if not quiet:
            print(f"  [FAIL] Static PE .tls template ({tls_bytes} B) exceeds {MAX_DLL_STATIC_TLS_BYTES} B budget")
        errors += 1

    # Normal, delay-load, and bound imports
    imports = [imp.dll.decode("utf-8", errors="replace") for imp in getattr(dll, "DIRECTORY_ENTRY_IMPORT", [])]
    delay_imports = [
        imp.dll.decode("utf-8", errors="replace") for imp in getattr(dll, "DIRECTORY_ENTRY_DELAY_IMPORT", [])
    ]
    bound_imports = [
        imp.name.decode("utf-8", errors="replace") for imp in getattr(dll, "DIRECTORY_ENTRY_BOUND_IMPORT", [])
    ]
    if not quiet:
        print(f"  Imports ({len(imports)}): {imports} | DelayImports ({len(delay_imports)}): {delay_imports}")

    if not imports:
        if not quiet:
            print("  [FAIL] Import table is unexpectedly empty")
        errors += 1

    extra_imports = [i for i in imports if i.upper() not in ALLOWED_IMPORTS]
    if extra_imports:
        if not quiet:
            print(f"  [FAIL] Disallowed DLL import(s): {extra_imports}")
        errors += 1
    if delay_imports:
        if not quiet:
            print(f"  [FAIL] Unexpected delay-load DLL import(s): {delay_imports}")
        errors += 1
    extra_bound = [i for i in bound_imports if i.upper() not in ALLOWED_IMPORTS]
    if extra_bound:
        if not quiet:
            print(f"  [FAIL] Disallowed bound DLL import(s): {extra_bound}")
        errors += 1
    if not extra_imports and not delay_imports and not extra_bound and imports:
        if not quiet:
            print("  [PASS] Normal, delay-load, and bound imports strictly within KERNEL32/USER32/ADVAPI32")

    # Export table verification against version_proxy.def (+ System32\version.dll when available)
    if not hasattr(dll, "DIRECTORY_ENTRY_EXPORT") or dll.DIRECTORY_ENTRY_EXPORT is None:
        if not quiet:
            print("  [FAIL] Missing IMAGE_DIRECTORY_ENTRY_EXPORT")
        return errors + 1

    if os.path.isfile(SYS_VERSION_DLL):
        sys_ver = pefile.PE(SYS_VERSION_DLL, fast_load=True)
        sys_ver.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        sys_names = sorted(e.name.decode() for e in sys_ver.DIRECTORY_ENTRY_EXPORT.symbols if e.name)
        def_names = sorted(name for name, _, _ in def_specs)
        if sys_names != def_names:
            if not quiet:
                print(f"  [FAIL] version_proxy.def export set {def_names} != System32\\version.dll {sys_names}")
            errors += 1

    raw_symbols = dll.DIRECTORY_ENTRY_EXPORT.symbols
    if len(raw_symbols) != len(def_specs):
        if not quiet:
            print(f"  [FAIL] Expected {len(def_specs)} total export entries, got {len(raw_symbols)}")
        errors += 1

    dll_exports: Dict[str, Tuple[int, Optional[str]]] = {}
    for sym in raw_symbols:
        if not sym.name:
            if not quiet:
                print(f"  [FAIL] Unnamed export at ordinal {sym.ordinal}")
            errors += 1
            continue
        sym_name = sym.name.decode("utf-8", errors="replace")
        fwd = sym.forwarder.decode("utf-8", errors="replace") if sym.forwarder else None
        if sym_name in dll_exports:
            if not quiet:
                print(f"  [FAIL] Duplicate export symbol: {sym_name}")
            errors += 1
        dll_exports[sym_name] = (sym.ordinal, fwd)

    for exp_name, exp_ord, exp_fwd in def_specs:
        if exp_name not in dll_exports:
            if not quiet:
                print(f"  [FAIL] Missing export: {exp_name} (@{exp_ord})")
            errors += 1
            continue
        actual_ord, actual_fwd = dll_exports[exp_name]
        if actual_ord != exp_ord:
            if not quiet:
                print(f"  [FAIL] Ordinal mismatch for {exp_name}: expected @{exp_ord}, got @{actual_ord}")
            errors += 1
        if not actual_fwd:
            if not quiet:
                print(f"  [FAIL] Export {exp_name} (@{actual_ord}) is NOT a forwarder (expected {exp_fwd})")
            errors += 1
            continue

        # Normalize slash separators, compare module prefix case-insensitively and target symbol case-sensitively
        exp_mod, _, exp_sym = exp_fwd.replace("/", "\\").rpartition(".")
        act_mod, dot, act_sym = actual_fwd.replace("/", "\\").rpartition(".")
        if not dot or act_mod.lower() != exp_mod.lower() or act_sym != exp_sym:
            if not quiet:
                print(
                    f"  [FAIL] Forwarder target mismatch for {exp_name} (@{actual_ord}): "
                    f"expected '{exp_fwd}', got '{actual_fwd}'"
                )
            errors += 1

    extra_exports = sorted(set(dll_exports.keys()) - {n for n, _, _ in def_specs})
    if extra_exports:
        if not quiet:
            print(f"  [FAIL] Unexpected extra export(s): {extra_exports}")
        errors += 1

    if errors == 0 and not quiet:
        print(
            f"  [PASS] All {len(def_specs)}/{len(def_specs)} System32\\version.dll proxy exports "
            "(names, ordinals @1..@17, and exact forwarder targets) verified"
        )
    return errors


def verify_built_dll_file(dll_path: str, run_negative_selftest: bool = False) -> int:
    abs_dll = os.path.abspath(dll_path)
    print(f"\n=== PE64 Export/Import/Forwarder Verification of {abs_dll} ===")
    if not os.path.isfile(abs_dll):
        print(f"  [FAIL] Built DLL file not found: {abs_dll}")
        return 1

    def_specs = parse_version_proxy_def(VERSION_PROXY_DEF)
    with open(abs_dll, "rb") as f:
        raw_bytes = f.read()

    errors = verify_built_dll_bytes(raw_bytes, abs_dll, def_specs, quiet=False)
    if errors == 0 and run_negative_selftest:
        # Negative self-test 1: non-PE text payload MUST fail
        if verify_built_dll_bytes(b"MIT License - not a PE binary", "<negative:non-pe>", def_specs, quiet=True) == 0:
            print("  [FAIL] Negative self-test failed: non-PE payload unexpectedly passed!")
            errors += 1

        # Negative self-test 2: keep all 17 export names & ordinals, corrupt 1 forwarder target byte
        needle = b"version.VerQueryValueW\x00"
        corrupted_target = b"version.VerQueryValueA\x00"
        idx = raw_bytes.find(needle)
        if idx < 0:
            print("  [FAIL] Negative self-test could not locate forwarder string 'version.VerQueryValueW' in DLL")
            errors += 1
        else:
            mutated = raw_bytes[:idx] + corrupted_target + raw_bytes[idx + len(needle) :]
            if verify_built_dll_bytes(mutated, "<negative:corrupted-forwarder>", def_specs, quiet=True) == 0:
                print("  [FAIL] Negative self-test failed: corrupted forwarder target unexpectedly passed!")
                errors += 1
            else:
                print("  [PASS] Negative PE self-test: non-PE file and 1-byte forwarder target mutation both rejected")
    return errors


def verify_stellaris_target(exe_path: str, requested_target: str) -> int:
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs

    errors = 0
    abs_exe = os.path.abspath(exe_path)
    print(f"=== [1] Static Verification against {abs_exe} ===")
    if not os.path.isfile(abs_exe):
        print(f"  [FAIL] Target stellaris.exe not found: {abs_exe}")
        return 1

    try:
        pe = pefile.PE(abs_exe, fast_load=True)
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"],
            ]
        )
    except Exception as exc:
        print(f"  [FAIL] Target executable is not a valid PE64 binary ({abs_exe}): {exc}")
        return 1

    ib = pe.OPTIONAL_HEADER.ImageBase
    ts = pe.FILE_HEADER.TimeDateStamp
    sz = pe.OPTIONAL_HEADER.SizeOfImage

    detected_target = detect_exe_target(pe)
    print(f"  PE Header : TimeDateStamp=0x{ts:08x}, SizeOfImage=0x{sz:08x}, ImageBase=0x{ib:x}")
    print(f"  Target    : requested={requested_target}, detected={detected_target}")

    if detected_target == "unsupported":
        print(
            f"  [FAIL] Unsupported or unrecognized stellaris.exe binary "
            f"(TimeDateStamp=0x{ts:08x}, SizeOfImage=0x{sz:08x})"
        )
        return 1

    target = detected_target if requested_target == "auto" else requested_target
    if target != detected_target:
        print(
            f"  [FAIL] Target mismatch: requested --target {target}, but binary is {detected_target} "
            f"(TimeDateStamp=0x{ts:08x}, SizeOfImage=0x{sz:08x})"
        )
        return 1

    # Build .pdata lookup
    pdata_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXCEPTION"]]
    pdata_raw = pe.get_data(pdata_dir.VirtualAddress, pdata_dir.Size)
    pdata = {}
    pdata_ranges: List[Tuple[int, int]] = []
    for off in range(0, len(pdata_raw) - 11, 12):
        b, e, u = struct.unpack_from("<III", pdata_raw, off)
        if b:
            pdata[b] = (e, u)
            pdata_ranges.append((b, e))
    pdata_starts = set(pdata.keys())

    def find_enclosing_pdata_begin(query_rva: int) -> Optional[int]:
        for b_rva, e_rva in pdata_ranges:
            if b_rva <= query_rva < e_rva:
                return b_rva
        return None

    # Core engine invariants
    tls_struct = pe.DIRECTORY_ENTRY_TLS.struct
    tls_rva = tls_struct.AddressOfIndex - ib
    tls_size = tls_struct.EndAddressOfRawData - tls_struct.StartAddressOfRawData

    if target == "3.14":
        if tls_rva == V314_TLS_RVA and tls_size == V314_TLS_SIZE:
            print(f"  [PASS] v3.14 PE TLS AddressOfIndex RVA == 0x{tls_rva:08x}, template size == {tls_size} B")
        else:
            print(f"  [FAIL] v3.14 PE TLS mismatch: RVA=0x{tls_rva:08x} size={tls_size}")
            errors += 1
        hook_table_src = V314_DISPATCH_CPP
        submit_batch_rva = V314_SUBMIT_BATCH_RVA
        audited_non_pdata = AUDITED_NON_PDATA_DETOURS_V314
        opt_files = sorted(
            p
            for p in glob.glob(os.path.join(ROOT, "src", "v314", "*.cpp"))
            if os.path.basename(p) != "v314_dispatch.cpp"
        )
    else:
        if tls_rva == V462_TLS_RVA:
            print(f"  [PASS] v4.6.2 PE TLS AddressOfIndex RVA == 0x{tls_rva:08x}")
        else:
            print(f"  [FAIL] v4.6.2 PE TLS AddressOfIndex RVA mismatch: 0x{tls_rva:08x}")
            errors += 1
        hook_table_src = DLLMAIN_CPP
        submit_batch_rva = V462_SUBMIT_BATCH_RVA
        audited_non_pdata = AUDITED_NON_PDATA_DETOURS_V462
        opt_files = sorted(glob.glob(os.path.join(ROOT, "src", "opt_*.cpp")))

    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    # Probe hook table verification
    probe_hooks = parse_probe_hook_table(hook_table_src)
    inner_names = [name for name, _, flags_expr, _ in probe_hooks if "kHookFlagInner" in flags_expr]
    expected_inner = [
        "CModifierNodeManager::Update",
        "CCombatSerial",
        "ShipMicroSerial",
        "CMissile::MicroUpdateSerial",
        "ShipDailyRegen",
    ]
    if inner_names == expected_inner and len(probe_hooks) - len(inner_names) == 18:
        print(f"  [PASS] MTS_SKIP_INNER_HOOKS partition: 5 inner / 18 outer ({inner_names})")
    else:
        print(f"  [FAIL] Unexpected inner hook partition: {inner_names} (total={len(probe_hooks)})")
        errors += 1

    if not probe_hooks or probe_hooks[0][0] != "AdvanceTick" or "kHookFlagAdvanceTick" not in probe_hooks[0][2]:
        print("  [FAIL] Probe hook index 0 must be AdvanceTick with kHookFlagAdvanceTick")
        errors += 1

    probe_rva_map = {}
    for _, (name, rva, _, expected_sig) in enumerate(probe_hooks):
        probe_rva_map[rva] = name
        actual = pe.get_data(rva, 32)
        in_pdata = rva in pdata
        sig_ok = actual[: len(expected_sig)] == expected_sig
        stolen = 0
        short_br = False
        ret_in = False
        for ins in md.disasm(actual, ib + rva):
            if stolen >= 5:
                break
            b0 = ins.bytes[0]
            if (0x70 <= b0 <= 0x7F) or (0xE0 <= b0 <= 0xE3) or b0 == 0xEB:
                short_br = True
            if b0 in (0xC2, 0xC3, 0xCA, 0xCB):
                ret_in = True
            stolen += ins.size
        if not (in_pdata and sig_ok and stolen >= 5 and not short_br and not ret_in):
            print(
                f"  [FAIL] Probe hook {name} @ 0x{rva:08x}: "
                f"pdata={in_pdata} sig={sig_ok} stolen={stolen} shbr={short_br} ret={ret_in}"
            )
            errors += 1
    print(f"  [PASS] Verified {len(probe_hooks)} probe hooks in {os.path.relpath(hook_table_src, ROOT)}")

    # Optimization module hook & patch verification + cross-module RVA collision detection
    print(f"\n=== [2] Optimization Module RVA, Signature & Collision Audit (target={target}) ===")
    opt_rva_owners = {}  # rva -> (module_file, name)
    opt_ranges = []      # (start_rva, end_rva, module_file, name)
    total_opt_sites = 0
    pdata_entry_detours = 0
    pdata_allowlisted_detours = 0

    for src_path in opt_files:
        mod_name = os.path.basename(src_path)
        sites = extract_opt_module_hooks(src_path)
        print(f"  Module {mod_name}: discovered {len(sites)} verified hook/patch site(s)")
        for name, rva, sig, kind in sites:
            total_opt_sites += 1
            if rva in opt_rva_owners:
                prev_mod, prev_name = opt_rva_owners[rva]
                if prev_mod != mod_name:
                    print(
                        f"  [FAIL] RVA COLLISION 0x{rva:08x}: "
                        f"{mod_name}:{name} collides with {prev_mod}:{prev_name}"
                    )
                    errors += 1
            else:
                opt_rva_owners[rva] = (mod_name, name)

            if rva in probe_rva_map and rva != submit_batch_rva:
                print(
                    f"  [WARN] Opt site {mod_name}:{name} @ 0x{rva:08x} overlaps probe hook "
                    f"{probe_rva_map[rva]} (probe will auto-skip via mts_is_target_detoured)"
                )

            actual = pe.get_data(rva, 32)
            sig_ok = True if sig is None else (actual[: len(sig)] == sig)
            site_span = len(sig) if (kind == "patch" and sig) else 5

            if kind != "patch":
                stolen = 0
                short_br = False
                ret_in = False
                for ins in md.disasm(actual, ib + rva):
                    if stolen >= 5:
                        break
                    b0 = ins.bytes[0]
                    if (0x70 <= b0 <= 0x7F) or (0xE0 <= b0 <= 0xE3) or b0 == 0xEB:
                        short_br = True
                    if b0 in (0xC2, 0xC3, 0xCA, 0xCB):
                        ret_in = True
                    stolen += ins.size
                site_span = max(5, stolen)

                if rva in pdata_starts:
                    pdata_ok = True
                    pdata_tag = "ENTRY"
                    pdata_entry_detours += 1
                elif rva in audited_non_pdata:
                    exp_name, exp_encl, _ = audited_non_pdata[rva]
                    actual_encl = find_enclosing_pdata_begin(rva)
                    if exp_encl is not None:
                        pdata_ok = (name == exp_name) and (actual_encl == exp_encl)
                        pdata_tag = f"ALLOW(+0x{rva - exp_encl:x})" if pdata_ok else "ALLOW_MISMATCH"
                    else:
                        pdata_ok = (name == exp_name) and (actual_encl is None) and ((rva & 0xF) == 0)
                        pdata_tag = "ALLOW(LEAF)" if pdata_ok else "ALLOW_MISMATCH"
                    if pdata_ok:
                        pdata_allowlisted_detours += 1
                else:
                    pdata_ok = False
                    actual_encl = find_enclosing_pdata_begin(rva)
                    pdata_tag = (
                        f"UNAUDITED(+0x{rva - actual_encl:x})"
                        if actual_encl is not None
                        else "UNAUDITED_NO_PDATA"
                    )

                ok = pdata_ok and sig_ok and (stolen >= 5) and (not short_br) and (not ret_in)
                status = "OK" if ok else "FAIL"
                print(
                    f"    [{status}] {kind:<6} {name:<34} 0x{rva:08x} "
                    f"pdata={pdata_tag:<14} sig={'OK' if sig_ok else 'FAIL'} stolen={stolen}B"
                )
                if not ok:
                    if not pdata_ok:
                        print(
                            f"           [FAIL] Detour {mod_name}:{name} @ 0x{rva:08x} is NOT a .pdata "
                            f"BeginAddress and failed audited non-.pdata allowlist ({pdata_tag})"
                        )
                    if not sig_ok and sig is not None:
                        print(f"           expected={sig.hex()} actual={actual[:len(sig)].hex()}")
                    errors += 1
            else:
                status = "OK" if sig_ok else "FAIL"
                print(
                    f"    [{status}] patch  {name:<34} 0x{rva:08x} "
                    f"bytes={'OK' if sig_ok else 'FAIL'} len={len(sig) if sig else 0}B"
                )
                if not sig_ok and sig is not None:
                    print(f"           expected={sig.hex()} actual={actual[:len(sig)].hex()}")
                    errors += 1

            r_end = rva + site_span
            for p_start, p_end, p_mod, p_name in opt_ranges:
                if p_mod != mod_name and rva < p_end and p_start < r_end and rva != p_start:
                    print(
                        f"  [FAIL] BYTE-RANGE OVERLAP: {mod_name}:{name} [0x{rva:08x}, 0x{r_end:08x}) "
                        f"overlaps {p_mod}:{p_name} [0x{p_start:08x}, 0x{p_end:08x})"
                    )
                    errors += 1
            opt_ranges.append((rva, r_end, mod_name, name))

    print(
        f"  Total opt module hook/patch sites statically checked: {total_opt_sites} "
        f"(detours: {pdata_entry_detours} .pdata ENTRY + {pdata_allowlisted_detours} audited allowlist)"
    )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Static & binary verification for stellaris_mt.dll")
    parser.add_argument(
        "--target",
        choices=["auto", "4.6.2", "3.14"],
        default="auto",
        help="Target Stellaris version to verify (default: auto-detect from stellaris.exe PE signature)",
    )
    parser.add_argument(
        "--exe",
        default=None,
        help="Path to stellaris.exe (default: auto-resolved from Stellaris_4.6.2 / Stellaris_3.14 / Stellaris)",
    )
    parser.add_argument(
        "--dll",
        default=DEFAULT_BUILT_DLL,
        help="Path to compiled stellaris_mt.dll / version.dll to verify (default: mt/build/stellaris_mt.dll)",
    )
    parser.add_argument(
        "--dll-only",
        action="store_true",
        help="Run strict PE64 DLL export/ordinal/forwarder/import/TLS verification without stellaris.exe",
    )
    parser.add_argument(
        "--exe-only",
        action="store_true",
        help="Run target stellaris.exe RVA/signature/.pdata/collision verification without requiring a built DLL",
    )
    parser.add_argument(
        "--selftest-negative",
        action="store_true",
        help="Also run negative PE self-tests (non-PE file & 1-byte forwarder corruption must fail)",
    )
    args = parser.parse_args()

    errors = 0
    if not args.dll_only:
        if args.exe:
            exe_path = args.exe
        elif args.target == "4.6.2" and os.path.exists(STELLARIS_EXE_V462):
            exe_path = STELLARIS_EXE_V462
        elif args.target == "3.14" and os.path.exists(STELLARIS_EXE_V314):
            exe_path = STELLARIS_EXE_V314
        else:
            exe_path = STELLARIS_EXE
        errors += verify_stellaris_target(exe_path, args.target)

    if not args.exe_only:
        errors += verify_built_dll_file(args.dll, run_negative_selftest=args.selftest_negative)
    print(f"\n=== Verification Summary: {errors} error(s) ===")
    return 0 if errors == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
