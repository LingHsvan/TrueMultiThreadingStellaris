#!/usr/bin/env python3
"""
Static & Mach-O arm64 verification for libstellaris_mt.dylib against Stellaris v4.6.2 (arm64).
Works on both Windows Python (with Capstone) and macOS Python 3.9+ (with or without Capstone).

Verifies:
  1. Target stellaris Mach-O binary (thin arm64 0xfeedfacf OR Universal Fat 0xcafebabe/0xbebafeca),
     auto-slicing to CPU_TYPE_ARM64 (0x0100000c), checking LC_UUID == 7187791D-5227-3B7C-A4D1-E39760ED1DA2
     and __TEXT,__text bounds (0x00008490..0x02bda32c).
  2. Scans all mt/src/macos/*.{h,cpp} for 12-byte ARM64 hook signatures & RVAs (named kRva/kSig pairs,
     inline/symbolic/designated hook spec tables, and install_detour/apply_patch calls), checking
     4-byte alignment inside __TEXT,__text, exact byte-for-byte match, and ZERO RVA or 4-byte
     stolen-range overlap across all files/modules.
  3. Disassembles the first stolen 4-byte instruction at every hooked RVA (Capstone CS_ARCH_ARM64 if
     installed, with built-in ARM64 decoder fallback) and fails on ret/br/blr or unhandled pac*.
  4. Verifies all *.sh and *.command files under mt/ have strict LF (zero CR) and valid bash syntax.
  5. Enforces Apple Silicon anti-regression rules in mt/src/macos/:
     - ZERO QOS_CLASS_USER_INTERACTIVE promotions on Task_N
     - ZERO MI_OSX_ZONE / mimalloc allocator overrides
  6. Optional --dylib <path>: verifies libstellaris_mt.dylib is a valid 64-bit arm64 MH_DYLIB.
"""
import argparse
import glob
import os
import re
import shutil
import struct
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

try:
    from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs  # type: ignore
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False

EXPECTED_UUID_STR = "7187791D-5227-3B7C-A4D1-E39760ED1DA2"
EXPECTED_UUID_BYTES = bytes.fromhex("7187791D52273B7CA4D1E39760ED1DA2")

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 0x2
MH_DYLIB = 0x6

LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_ID_DYLIB = 0x0D
LC_LOAD_DYLIB = 0x0C

EXPECTED_TEXT_RVA_START = 0x00008490
EXPECTED_TEXT_RVA_END = 0x02BDA32C
EXPECTED_TEXT_VMADDR = 0x100000000


class MachOArm64:
    """Zero-dependency Mach-O thin/universal parser sliced to CPU_TYPE_ARM64."""

    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            raw = f.read()
        if len(raw) < 32:
            raise ValueError(f"File too small to be Mach-O: {path}")

        magic_le = struct.unpack_from("<I", raw, 0)[0]
        magic_be = struct.unpack_from(">I", raw, 0)[0]

        self.is_fat = False
        self.slice_offset = 0
        self.slice_size = len(raw)

        if magic_le == MH_MAGIC_64:
            self.slice = raw
        elif magic_be in (FAT_MAGIC, FAT_MAGIC_64) or magic_le in (FAT_MAGIC, FAT_MAGIC_64):
            self.is_fat = True
            endian = ">" if magic_be in (FAT_MAGIC, FAT_MAGIC_64) else "<"
            is_fat64 = (magic_be == FAT_MAGIC_64) or (magic_le == FAT_MAGIC_64)
            _, nfat = struct.unpack_from(f"{endian}II", raw, 0)
            if nfat == 0 or nfat > 32:
                raise ValueError(f"Suspicious fat header nfat={nfat} in {path}")
            found = None
            entry_fmt = f"{endian}IIQQII" if is_fat64 else f"{endian}IIIII"
            entry_sz = struct.calcsize(entry_fmt)
            for i in range(nfat):
                pos = 8 + i * entry_sz
                if pos + entry_sz > len(raw):
                    break
                fields = struct.unpack_from(entry_fmt, raw, pos)
                cputype, _, offset, size = fields[0], fields[1], fields[2], fields[3]
                if cputype == CPU_TYPE_ARM64:
                    found = (offset, size)
                    break
            if found is None:
                raise ValueError(f"Universal binary has no CPU_TYPE_ARM64 (0x{CPU_TYPE_ARM64:08x}) slice: {path}")
            off, sz = found
            if off + sz > len(raw):
                raise ValueError(f"Corrupt arm64 fat slice [{off}, {off + sz}) exceeds file size {len(raw)}")
            self.slice_offset = off
            self.slice_size = sz
            self.slice = raw[off : off + sz]
        else:
            raise ValueError(
                f"Unrecognized Mach-O magic 0x{magic_le:08x} (BE 0x{magic_be:08x}) in {path}"
            )

        if len(self.slice) < 32:
            raise ValueError(f"Sliced arm64 Mach-O too small: {len(self.slice)} bytes")

        (
            self.magic,
            self.cputype,
            self.cpusubtype,
            self.filetype,
            self.ncmds,
            self.sizeofcmds,
            self.flags,
            _,
        ) = struct.unpack_from("<IIIIIIII", self.slice, 0)

        if self.magic != MH_MAGIC_64 or self.cputype != CPU_TYPE_ARM64:
            raise ValueError(
                f"Expected 64-bit arm64 Mach-O (0x{MH_MAGIC_64:08x}, 0x{CPU_TYPE_ARM64:08x}), "
                f"got (0x{self.magic:08x}, 0x{self.cputype:08x})"
            )

        self.uuid: Optional[bytes] = None
        self.segments: List[Tuple[str, int, int, int, int]] = []
        self.sections: List[Tuple[str, str, int, int, int]] = []
        self.text_base_vmaddr: Optional[int] = None
        self.text_sec_rva_start: Optional[int] = None
        self.text_sec_rva_end: Optional[int] = None
        self.id_dylib: Optional[str] = None
        self.load_dylibs: List[str] = []

        off = 32
        cmd_end = min(len(self.slice), 32 + self.sizeofcmds)
        for _ in range(self.ncmds):
            if off + 8 > cmd_end:
                break
            cmd, cmdsize = struct.unpack_from("<II", self.slice, off)
            if cmdsize < 8 or off + cmdsize > len(self.slice):
                raise ValueError(f"Invalid Mach-O load command size {cmdsize} at offset 0x{off:x}")

            if cmd == LC_UUID and cmdsize >= 24:
                self.uuid = self.slice[off + 8 : off + 24]
            elif cmd == LC_SEGMENT_64 and cmdsize >= 72:
                segname_b, vmaddr, vmsize, fileoff, filesize, _, _, nsects, _ = struct.unpack_from(
                    "<16sQQQQIIII", self.slice, off + 8
                )
                segname = segname_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                self.segments.append((segname, vmaddr, vmsize, fileoff, filesize))
                if segname == "__TEXT":
                    self.text_base_vmaddr = vmaddr
                so = off + 72
                for _s in range(nsects):
                    if so + 80 > off + cmdsize:
                        break
                    secname_b, segname2_b, addr, size, sec_off = struct.unpack_from(
                        "<16s16sQQI", self.slice, so
                    )[:5]
                    secname = secname_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    segname2 = segname2_b.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    self.sections.append((segname2, secname, addr, size, sec_off))
                    so += 80
            elif cmd in (LC_ID_DYLIB, LC_LOAD_DYLIB) and cmdsize >= 24:
                str_off = struct.unpack_from("<I", self.slice, off + 8)[0]
                if 24 <= str_off < cmdsize:
                    raw_s = self.slice[off + str_off : off + cmdsize]
                    dylib_name = raw_s.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    if cmd == LC_ID_DYLIB:
                        self.id_dylib = dylib_name
                    else:
                        self.load_dylibs.append(dylib_name)

            off += cmdsize

        base = self.text_base_vmaddr if self.text_base_vmaddr is not None else EXPECTED_TEXT_VMADDR
        for segname, secname, addr, size, _ in self.sections:
            if segname == "__TEXT" and secname == "__text":
                self.text_sec_rva_start = addr - base
                self.text_sec_rva_end = (addr - base) + size
                break

    def uuid_str(self) -> str:
        if not self.uuid or len(self.uuid) != 16:
            return "<none>"
        u = self.uuid
        return (
            f"{u[0:4].hex().upper()}-{u[4:6].hex().upper()}-"
            f"{u[6:8].hex().upper()}-{u[8:10].hex().upper()}-{u[10:16].hex().upper()}"
        )

    def rva_to_slice_offset(self, rva: int) -> Optional[Tuple[int, int]]:
        base = self.text_base_vmaddr if self.text_base_vmaddr is not None else EXPECTED_TEXT_VMADDR
        va = base + rva
        for segname, vmaddr, vmsize, fileoff, filesize in self.segments:
            if segname == "__PAGEZERO":
                continue
            if vmaddr <= va < vmaddr + filesize:
                delta = va - vmaddr
                return fileoff + delta, filesize - delta
        return None

    def get_rva_data(self, rva: int, length: int) -> bytes:
        res = self.rva_to_slice_offset(rva)
        if res is None:
            raise ValueError(f"RVA 0x{rva:08x} is not backed by file data in arm64 slice")
        off, avail = res
        return self.slice[off : off + min(length, avail)]


def discover_stellaris_bin() -> str:
    home = os.path.expanduser("~")
    candidates = [
        os.environ.get("STELLARIS_MAC_BIN", "").strip(),
        os.path.join(
            home,
            "Library",
            "Application Support",
            "Steam",
            "steamapps",
            "common",
            "Stellaris",
            "stellaris.app",
            "Contents",
            "MacOS",
            "stellaris",
        ),
        os.path.join(
            home,
            "Library",
            "Application Support",
            "Steam",
            "steamapps",
            "common",
            "Stellaris",
            "Stellaris.app",
            "Contents",
            "MacOS",
            "stellaris",
        ),
        "/Applications/Stellaris.app/Contents/MacOS/stellaris",
        "/Applications/stellaris.app/Contents/MacOS/stellaris",
    ]
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        candidates.append(os.path.join(local_app, "Temp", "mts_arm64_bin", "stellaris_arm64"))
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return ""


def strip_cpp_comments(text: str) -> str:
    def _repl(match: re.Match) -> str:
        s = match.group(0)
        if s.startswith('"') or s.startswith("'"):
            return s
        return " "

    pat = re.compile(
        r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*.*?\*/',
        re.DOTALL,
    )
    return pat.sub(_repl, text)


def strip_cpp_strings_preserving_includes(text: str) -> Tuple[str, List[str]]:
    includes: List[str] = []
    for m in re.finditer(r'^\s*#\s*include\s*([<"][^>"]+[>"])', text, flags=re.M):
        includes.append(m.group(1))
    no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    return no_str, includes


def _normalize_rva_sig_stem(name: str, is_rva: bool) -> Optional[str]:
    low = name.lower()
    if is_rva:
        prefixes = ("k_hook_rva_", "k_patch_rva_", "khookrva", "kpatchrva", "krva_", "krva", "rva_")
        suffixes = ("_hook_rva", "_patch_rva", "_rva", "rva")
    else:
        prefixes = (
            "k_expected_sig_",
            "k_hook_sig_",
            "k_patch_sig_",
            "kexpected_sig",
            "kexpectedsig",
            "khooksig",
            "kpatchsig",
            "ksig_",
            "ksig",
            "expected_sig_",
            "sig_",
        )
        suffixes = ("_expected_sig", "_hook_sig", "_patch_sig", "_sig", "expectedsig", "sig", "_expected", "expected")

    stem = None
    for p in prefixes:
        if low.startswith(p) and len(low) > len(p):
            stem = low[len(p) :]
            break
    if stem is None:
        for s in suffixes:
            if low.endswith(s) and len(low) > len(s):
                stem = low[: -len(s)]
                break
    if stem is None:
        return None
    stem = re.sub(r"_+", "", stem)
    return stem or None


def _parse_hex_rva_expr(expr: str, const_rvas: Dict[str, int]) -> Optional[int]:
    tok = expr.strip()
    if "+" in tok:
        # Handle e.g. ctx.exe_base + kRvaFoo or base + 0x00973d5c
        parts = [p.strip() for p in tok.split("+") if p.strip()]
        tok = parts[-1] if parts else tok
    tok = tok.split("::")[-1].strip()
    if re.fullmatch(r"0x[0-9a-fA-F]+[uUlL]*", tok):
        val = int(re.sub(r"[uUlL]+$", "", tok), 16)
        if val >= EXPECTED_TEXT_VMADDR:
            val -= EXPECTED_TEXT_VMADDR
        return val
    return const_rvas.get(tok)


def _parse_bytes_braced(inner: str) -> Optional[bytes]:
    s = inner.strip()
    if s.startswith("{") and s.endswith("}"):
        s = s[1:-1].strip()
    vals = [x.strip() for x in s.split(",") if x.strip()]
    if len(vals) < 4:
        return None
    out = bytearray()
    for v in vals:
        v_clean = re.sub(r"[uUlL]+$", "", v)
        try:
            b = int(v_clean, 0)
        except ValueError:
            return None
        if not (0 <= b <= 0xFF):
            return None
        out.append(b)
    return bytes(out)


def _split_top_level_args(text: str) -> List[str]:
    args: List[str] = []
    cur: List[str] = []
    depth_p = 0
    depth_b = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch == "(":
            depth_p += 1
            cur.append(ch)
        elif ch == ")":
            depth_p -= 1
            cur.append(ch)
        elif ch == "{":
            depth_b += 1
            cur.append(ch)
        elif ch == "}":
            depth_b -= 1
            cur.append(ch)
        elif ch == "," and depth_p == 0 and depth_b == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        args.append("".join(cur).strip())
    return args


def _iter_balanced_calls(clean: str, fn_pat: str):
    pat = re.compile(fn_pat)
    for m in pat.finditer(clean):
        pos = m.end()
        depth = 1
        in_str = False
        esc = False
        start = pos
        while pos < len(clean) and depth > 0:
            ch = clean[pos]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            else:
                if ch == '"':
                    in_str = True
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        yield m.group(0), clean[start:pos]
                        break
            pos += 1


def extract_macos_module_hooks(
    module_name: str,
    paths: List[str],
    global_rvas: Dict[str, int],
    global_sigs: Dict[str, bytes],
) -> Tuple[List[Tuple[str, int, Optional[bytes], str]], int]:
    """
    Extract (site_name, rva, sig_bytes, kind) from a module's .h + .cpp files.
    Returns (sites, parse_errors).
    """
    text_parts = []
    for p in sorted(paths):
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            text_parts.append(f.read())
    clean = strip_cpp_comments("\n".join(text_parts))

    const_rvas: Dict[str, int] = dict(global_rvas)
    const_sigs: Dict[str, bytes] = dict(global_sigs)
    local_rva_order: List[Tuple[str, int]] = []
    local_sig_order: List[Tuple[str, bytes]] = []

    # Collect named hex RVA constants (supporting inline constexpr / static const / constexpr)
    rva_decl_pat = re.compile(
        r'\b(?:inline\s+)?(?:constexpr\s+|static\s+|const\s+)*'
        r'(?:uintptr_t|uint64_t|uint32_t|size_t|ptrdiff_t)\s+(\w+)\s*=\s*'
        r'(0x[0-9a-fA-F]+)[uUlL]*(?:\s*-\s*0x100000000[uUlL]*)?\s*;'
    )
    for m in rva_decl_pat.finditer(clean):
        name = m.group(1)
        val = int(m.group(2), 16)
        if EXPECTED_TEXT_VMADDR <= val < EXPECTED_TEXT_VMADDR + 0x04000000:
            val -= EXPECTED_TEXT_VMADDR
        if 0x1000 <= val < 0x04000000:
            const_rvas[name] = val
            local_rva_order.append((name, val))

    # Collect local alias variables like: const uintptr_t target = ctx.exe_base + kRvaFoo;
    alias_pat = re.compile(
        r'\b(?:const\s+)?(?:uintptr_t|uint64_t|uint32_t|auto)\s+(\w+)\s*=\s*'
        r'[^;\n]*?\+\s*([\w:]+|0x[0-9a-fA-F]+[uUlL]*)\s*;'
    )
    for m in alias_pat.finditer(clean):
        alias_name = m.group(1)
        resolved = _parse_hex_rva_expr(m.group(2), const_rvas)
        if resolved is not None:
            const_rvas[alias_name] = resolved

    # Collect C-array and std::array byte signatures
    c_arr_pat = re.compile(
        r'\b(?:inline\s+|static\s+|constexpr\s+|const\s+)*uint8_t\s+(\w+)\s*\[\s*\d*\s*\]\s*=\s*\{([^}]+)\}\s*;'
    )
    for m in c_arr_pat.finditer(clean):
        b = _parse_bytes_braced(m.group(2))
        if b is not None:
            const_sigs[m.group(1)] = b
            local_sig_order.append((m.group(1), b))

    std_arr_pat = re.compile(
        r'std::array\s*<\s*uint8_t\s*,\s*\d+\s*>\s+(\w+)\s*=\s*\{\s*(?:\{([^}]+)\}|([^;{}]+))\s*\}\s*;'
    )
    for m in std_arr_pat.finditer(clean):
        inner = m.group(2) if m.group(2) is not None else m.group(3)
        b = _parse_bytes_braced(inner)
        if b is not None:
            const_sigs[m.group(1)] = b
            local_sig_order.append((m.group(1), b))

    sites_by_rva: Dict[int, Tuple[str, int, Optional[bytes], str]] = {}
    parse_errors = 0

    def _record_site(name: str, rva: int, sig: Optional[bytes], kind: str) -> None:
        nonlocal parse_errors
        if rva in sites_by_rva:
            prev_name, _, prev_sig, prev_kind = sites_by_rva[rva]
            if prev_sig is not None and sig is not None and prev_sig != sig:
                print(
                    f"  [FAIL] {module_name}: conflicting signatures at RVA 0x{rva:08x} "
                    f"({prev_name}: {prev_sig.hex()} vs {name}: {sig.hex()})"
                )
                parse_errors += 1
                return
            chosen_sig = prev_sig if prev_sig is not None else sig
            chosen_kind = kind if prev_kind == "const_pair" else prev_kind
            chosen_name = name if prev_kind == "const_pair" else prev_name
            sites_by_rva[rva] = (chosen_name, rva, chosen_sig, chosen_kind)
        else:
            sites_by_rva[rva] = (name, rva, sig, kind)

    # Pattern 1: Hook/patch spec tables { "Name", 0x..., ... { 0x.., ... } } or {{ 0x.., ... }}
    table_inline_pat = re.compile(
        r'\{\s*"([^"]+)"\s*,\s*([^,{};]+?)\s*,[^{};]*?(?:\{\s*\{([^}]+)\}\s*\}|\{([^}]+)\})[^{};]*\}'
    )
    for m in table_inline_pat.finditer(clean):
        name = m.group(1)
        rva = _parse_hex_rva_expr(m.group(2), const_rvas)
        sig_inner = m.group(3) if m.group(3) is not None else m.group(4)
        sig = _parse_bytes_braced(sig_inner)
        if rva is not None and sig is not None:
            _record_site(name, rva, sig, "table")

    # Pattern 1b: Symbolic table entries { "Name", kRva, ..., kSig, ... }
    table_sym_pat = re.compile(
        r'\{\s*"([^"]+)"\s*,\s*([^,{};]+?)\s*,([^{};]+)\}'
    )
    for m in table_sym_pat.finditer(clean):
        name = m.group(1)
        rva = _parse_hex_rva_expr(m.group(2), const_rvas)
        if rva is None:
            continue
        rest_tokens = _split_top_level_args(m.group(3))
        sig = None
        for tok in rest_tokens:
            sym = tok.strip().split("::")[-1]
            if sym in const_sigs:
                sig = const_sigs[sym]
                break
        if sig is not None:
            _record_site(name, rva, sig, "table")

    # Pattern 1c: C++20 designated initializers { .name = "Name", .rva = ..., .sig = ... }
    desig_pat = re.compile(
        r'\{\s*\.\w+\s*=\s*"([^"]+)"\s*,[^{};]*?\.(?:rva|addr|target_rva|offset)\s*=\s*([^,;}]+)'
        r'[^{};]*?\.(?:sig|expected_sig|expected_bytes|bytes)\s*=\s*(?:\{\s*\{([^}]+)\}\s*\}|\{([^}]+)\}|(?:[\w:]+::)?(\w+))'
    )
    for m in desig_pat.finditer(clean):
        name = m.group(1)
        rva = _parse_hex_rva_expr(m.group(2), const_rvas)
        if m.group(3) is not None:
            sig = _parse_bytes_braced(m.group(3))
        elif m.group(4) is not None:
            sig = _parse_bytes_braced(m.group(4))
        else:
            sig = const_sigs.get(m.group(5))
        if rva is not None and sig is not None:
            _record_site(name, rva, sig, "table")

    # Pattern 2: Direct calls to install_detour(...) / mts_install_detour(...)
    for _, arg_blob in _iter_balanced_calls(clean, r'\b(?:ctx\s*\.\s*|mts_)?install_detour\s*\('):
        args = _split_top_level_args(arg_blob)
        if len(args) < 4:
            continue
        nm_m = re.fullmatch(r'"([^"]+)"', args[0].strip())
        name = nm_m.group(1) if nm_m else args[0].strip()
        rva = _parse_hex_rva_expr(args[1], const_rvas)
        sig = None
        for a in args[2:]:
            s = a.strip()
            if s.startswith("{"):
                sig = _parse_bytes_braced(s[1:-1])
            else:
                sig = const_sigs.get(s.split("::")[-1])
            if sig is not None:
                break
        if rva is not None:
            _record_site(name, rva, sig, "detour")

    # Pattern 3: Direct calls to apply_patch(...) / mts_apply_patch(...) / mts_apply_code_patch(...)
    for _, arg_blob in _iter_balanced_calls(clean, r'\b(?:ctx\s*\.\s*|mts_)?apply_(?:code_)?patch\s*\('):
        args = _split_top_level_args(arg_blob)
        if len(args) < 4:
            continue
        nm_m = re.fullmatch(r'"([^"]+)"', args[0].strip())
        name = nm_m.group(1) if nm_m else args[0].strip()
        rva = _parse_hex_rva_expr(args[1], const_rvas)
        sig_arg = args[2].strip()
        if sig_arg.startswith("{"):
            sig = _parse_bytes_braced(sig_arg[1:-1])
        else:
            sig = const_sigs.get(sig_arg.split("::")[-1])
        if rva is not None:
            _record_site(name, rva, sig, "patch")

    # Pattern 4: Paired kRva* + kSig* constants (catches header-only specs or unparsed calls)
    rva_by_stem: Dict[str, Tuple[str, int]] = {}
    sig_by_stem: Dict[str, Tuple[str, bytes]] = {}
    for rname, rval in local_rva_order:
        stem = _normalize_rva_sig_stem(rname, is_rva=True)
        if stem:
            rva_by_stem[stem] = (rname, rval)
    for sname, sbytes in local_sig_order:
        stem = _normalize_rva_sig_stem(sname, is_rva=False)
        if stem:
            sig_by_stem[stem] = (sname, sbytes)
    for stem, (rname, rval) in rva_by_stem.items():
        if stem in sig_by_stem:
            _, sbytes = sig_by_stem[stem]
            _record_site(rname, rval, sbytes, "const_pair")

    return list(sites_by_rva.values()), parse_errors


def check_arm64_first_instruction(rva: int, code: bytes, md) -> Tuple[bool, str]:
    """
    Disassemble first 4-byte instruction at rva and reject ret/br/blr/pac*.
    Uses Capstone CS_ARCH_ARM64 when available, plus pure-Python ARM64 fallback.
    """
    if len(code) < 4:
        return False, "<truncated <4B>"

    word = struct.unpack_from("<I", code, 0)[0]

    if md is not None:
        insns = list(md.disasm(code[:4], EXPECTED_TEXT_VMADDR + rva))
        if not insns:
            return False, f"<undecodable 0x{word:08x}>"
        ins = insns[0]
        mnem = ins.mnemonic.lower()
        text = f"{ins.mnemonic} {ins.op_str}".strip()
        bad = (
            mnem.startswith("ret")
            or mnem in ("br", "braa", "brab", "braaz", "brabz")
            or mnem in ("blr", "blraa", "blrab", "blraaz", "blrabz")
            or mnem.startswith("pac")
        )
        return (not bad), text

    # Pure-Python ARM64 A64 instruction safety fallback
    if (word & 0xFFFFFC1F) == 0xD65F0000 or word in (0xD65F0BFF, 0xD65F0FFF):
        return False, f"ret* (0x{word:08x})"
    if (word & 0xFEFFF000) == 0xD61F0000:
        return False, f"br* (0x{word:08x})"
    if (word & 0xFEFFF000) == 0xD63F0000:
        return False, f"blr* (0x{word:08x})"
    is_pac_hint = word in (0xD503231F, 0xD503233F, 0xD503235F, 0xD503237F, 0xD503211F, 0xD503215F)
    is_pac_dp1 = (word & 0xFFFFFC00) in (
        0xDAC10000,
        0xDAC10400,
        0xDAC10800,
        0xDAC10C00,
        0xDAC12000,
        0xDAC12400,
        0xDAC12800,
        0xDAC12C00,
    )
    is_pac_ga = (word & 0xFFE0FC00) == 0x9AC03000
    if is_pac_hint or is_pac_dp1 or is_pac_ga:
        return False, f"pac* (0x{word:08x})"
    return True, f"word=0x{word:08x} (no capstone)"


def find_working_bash() -> Optional[str]:
    if sys.platform != "win32":
        b = shutil.which("bash")
        if b:
            return b
        return None
    candidates = [
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def check_shell_syntax_fallback(text: str, path: str) -> Optional[str]:
    lines = text.splitlines()
    if not lines or not lines[0].startswith("#!"):
        return f"Missing #! shebang in {path}"
    if "bash" not in lines[0] and "sh" not in lines[0]:
        return f"Unexpected shebang '{lines[0]}' in {path}"
    return None


def verify_shell_scripts(mt_root: str) -> int:
    errors = 0
    bash_exe = find_working_bash()
    scripts: List[str] = []
    for root, _, files in os.walk(mt_root):
        for fn in sorted(files):
            if fn.endswith(".sh") or fn.endswith(".command"):
                scripts.append(os.path.join(root, fn))
    scripts.sort()

    if not scripts:
        print(f"  [WARN] No .sh or .command scripts found under {mt_root}")
        return 0

    for path in scripts:
        rel = os.path.relpath(path, mt_root)
        with open(path, "rb") as f:
            raw = f.read()
        if b"\r" in raw:
            pos = raw.index(b"\r")
            print(f"  [FAIL] {rel}: contains CR (0x0D) byte at offset {pos} (must be strict LF!)")
            errors += 1
            continue
        if not raw.endswith(b"\n"):
            print(f"  [FAIL] {rel}: missing trailing LF newline")
            errors += 1
            continue

        text = raw.decode("utf-8", errors="replace")
        fallback_err = check_shell_syntax_fallback(text, rel)
        if fallback_err:
            print(f"  [FAIL] {fallback_err}")
            errors += 1
            continue

        if bash_exe:
            proc = subprocess.run(
                [bash_exe, "-n", path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            if proc.returncode != 0:
                print(f"  [FAIL] {rel}: bash -n failed: {proc.stderr.strip()}")
                errors += 1
                continue
            print(f"  [PASS] {rel}: strict LF ({len(raw)} B) + bash -n OK")
        else:
            print(f"  [PASS] {rel}: strict LF ({len(raw)} B) + shebang OK (bash -n skipped: no bash)")

    return errors


def verify_anti_regression_rules(mac_src_dir: str) -> int:
    errors = 0
    files = sorted(
        glob.glob(os.path.join(mac_src_dir, "*.h"))
        + glob.glob(os.path.join(mac_src_dir, "*.hpp"))
        + glob.glob(os.path.join(mac_src_dir, "*.cpp"))
    )
    if not files:
        return 0

    for path in files:
        rel = os.path.basename(path)
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            raw = f.read()
        clean = strip_cpp_comments(raw)
        no_str, includes = strip_cpp_strings_preserving_includes(clean)

        if re.search(r"\bQOS_CLASS_USER_INTERACTIVE\b", no_str):
            print(
                f"  [FAIL] {rel}: forbidden QOS_CLASS_USER_INTERACTIVE found in active code "
                "(starves AppleMetalOpenGLRenderer GCD workqueues!)"
            )
            errors += 1

        for inc in includes:
            if "mimalloc" in inc.lower():
                print(f"  [FAIL] {rel}: forbidden mimalloc #include {inc} in macOS source")
                errors += 1

        if re.search(r"\bMI_OSX_ZONE\b", no_str) or re.search(r"\bmi_(?:malloc|calloc|realloc|free)_?\b", no_str):
            print(
                f"  [FAIL] {rel}: forbidden MI_OSX_ZONE / mimalloc override found "
                "(keep native Darwin nanov2 allocator!)"
            )
            errors += 1

    if errors == 0:
        print(
            f"  [PASS] Anti-regression scan ({len(files)} file(s)): "
            "0 QOS_CLASS_USER_INTERACTIVE promotions, 0 MI_OSX_ZONE/mimalloc overrides"
        )
    return errors


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Static & Mach-O arm64 verifier for TrueMultiThreadingStellaris (macOS)"
    )
    ap.add_argument(
        "--stellaris-bin",
        default=None,
        help="Path to Stellaris macOS Mach-O binary (thin arm64 OR universal fat binary)",
    )
    ap.add_argument(
        "--dylib",
        default=None,
        help="Optional path to built libstellaris_mt.dylib for Mach-O arm64 MH_DYLIB verification",
    )
    ap.add_argument(
        "--dylib-only",
        action="store_true",
        help="Run shell LF audit, Apple Silicon anti-regression audit, and built dylib Mach-O verification without Stellaris.app",
    )
    ap.add_argument(
        "--mt-root",
        default=os.path.dirname(os.path.abspath(__file__)),
        help="Path to mt/ directory (default: directory containing verify_macos.py)",
    )
    ap.add_argument(
        "--require-sources",
        action="store_true",
        help="Fail if mt/src/macos contains 0 .h/.cpp source files",
    )
    args = ap.parse_args()

    if args.dylib_only and not args.dylib:
        print("[FAIL] --dylib-only requires --dylib <path>")
        return 2

    mt_root = os.path.abspath(args.mt_root)
    mac_src_dir = os.path.join(mt_root, "src", "macos")
    src_files = sorted(
        glob.glob(os.path.join(mac_src_dir, "*.h"))
        + glob.glob(os.path.join(mac_src_dir, "*.hpp"))
        + glob.glob(os.path.join(mac_src_dir, "*.cpp"))
    )
    errors = 0

    if not args.dylib_only:
        stellaris_bin = args.stellaris_bin or discover_stellaris_bin()
        if not stellaris_bin or not os.path.isfile(stellaris_bin):
            print(f"[FAIL] Target Stellaris arm64 binary not found: {stellaris_bin or '<auto-discovery failed>'}")
            return 1

        print(f"=== [1] Mach-O arm64 Target Binary Verification: {stellaris_bin} ===")
        try:
            macho = MachOArm64(stellaris_bin)
        except Exception as exc:
            print(f"  [FAIL] Mach-O parse failed: {exc}")
            return 1

        slice_desc = (
            f"Universal Fat sliced -> arm64 @ offset {macho.slice_offset:,} ({macho.slice_size:,} B)"
            if macho.is_fat
            else f"Thin arm64 ({macho.slice_size:,} B)"
        )
        print(f"  Binary    : {slice_desc}")
        print(f"  Header    : magic=0x{macho.magic:08x}, cputype=0x{macho.cputype:08x}, filetype={macho.filetype}")
        print(f"  LC_UUID   : {macho.uuid_str()}")

        if macho.filetype != MH_EXECUTE:
            print(f"  [FAIL] Expected MH_EXECUTE (2), got filetype={macho.filetype}")
            errors += 1

        if macho.uuid != EXPECTED_UUID_BYTES:
            print(f"  [FAIL] LC_UUID mismatch: expected {EXPECTED_UUID_STR}, got {macho.uuid_str()}")
            errors += 1
        else:
            print(f"  [PASS] LC_UUID matches Stellaris v4.6.2 (9281) arm64: {EXPECTED_UUID_STR}")

        if (
            macho.text_sec_rva_start == EXPECTED_TEXT_RVA_START
            and macho.text_sec_rva_end == EXPECTED_TEXT_RVA_END
        ):
            print(
                f"  [PASS] __TEXT,__text bounds verified: "
                f"0x{macho.text_sec_rva_start:08x}..0x{macho.text_sec_rva_end:08x} "
                f"(size=0x{macho.text_sec_rva_end - macho.text_sec_rva_start:x})"
            )
        else:
            print(
                f"  [FAIL] __TEXT,__text bounds mismatch: got "
                f"0x{(macho.text_sec_rva_start or 0):08x}..0x{(macho.text_sec_rva_end or 0):08x}, "
                f"expected 0x{EXPECTED_TEXT_RVA_START:08x}..0x{EXPECTED_TEXT_RVA_END:08x}"
            )
            errors += 1

        # [2] Scan mt/src/macos/*.{h,cpp} for 12-byte hook signatures, RVAs, disassembly & overlaps
        print(f"\n=== [2] macOS arm64 Hook Signature, Disassembly & Collision Audit ({mac_src_dir}) ===")
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM) if HAS_CAPSTONE else None
        print(f"  Disasm    : {'Capstone CS_ARCH_ARM64' if md else 'Built-in ARM64 opcode safety decoder (capstone not installed)'}")

        if not src_files:
            msg = "No files found under mt/src/macos/*.{h,cpp}"
            if args.require_sources:
                print(f"  [FAIL] {msg} (--require-sources)")
                errors += 1
            else:
                print(f"  [INFO] {msg} (0 hook sites audited)")
        else:
            # Collect global constants first so cross-header symbolic references resolve cleanly
            global_rvas: Dict[str, int] = {}
            global_sigs: Dict[str, bytes] = {}
            modules: Dict[str, List[str]] = {}
            for p in src_files:
                stem = os.path.splitext(os.path.basename(p))[0]
                modules.setdefault(stem, []).append(p)
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    c = strip_cpp_comments(f.read())
                for m in re.finditer(
                    r'\b(?:inline\s+)?(?:constexpr\s+|static\s+|const\s+)*'
                    r'(?:uintptr_t|uint64_t|uint32_t|size_t|ptrdiff_t)\s+(\w+)\s*=\s*'
                    r'(0x[0-9a-fA-F]+)[uUlL]*(?:\s*-\s*0x100000000[uUlL]*)?\s*;',
                    c,
                ):
                    val = int(m.group(2), 16)
                    if EXPECTED_TEXT_VMADDR <= val < EXPECTED_TEXT_VMADDR + 0x04000000:
                        val -= EXPECTED_TEXT_VMADDR
                    if 0x1000 <= val < 0x04000000:
                        global_rvas[m.group(1)] = val
                for m in re.finditer(
                    r'\b(?:inline\s+|static\s+|constexpr\s+|const\s+)*uint8_t\s+(\w+)\s*\[\s*\d*\s*\]\s*=\s*\{([^}]+)\}\s*;',
                    c,
                ):
                    b = _parse_bytes_braced(m.group(2))
                    if b is not None:
                        global_sigs[m.group(1)] = b
                for m in re.finditer(
                    r'std::array\s*<\s*uint8_t\s*,\s*\d+\s*>\s+(\w+)\s*=\s*\{\s*(?:\{([^}]+)\}|([^;{}]+))\s*\}\s*;',
                    c,
                ):
                    inner = m.group(2) if m.group(2) is not None else m.group(3)
                    b = _parse_bytes_braced(inner)
                    if b is not None:
                        global_sigs[m.group(1)] = b

            rva_owners: Dict[int, Tuple[str, str]] = {}
            hook_ranges: List[Tuple[int, int, str, str]] = []
            total_sites = 0

            for mod_name in sorted(modules.keys()):
                sites, parse_errs = extract_macos_module_hooks(
                    mod_name, modules[mod_name], global_rvas, global_sigs
                )
                errors += parse_errs
                print(f"  Module {mod_name}: discovered {len(sites)} hook/patch site(s)")
                for name, rva, sig, kind in sorted(sites, key=lambda x: x[1]):
                    total_sites += 1
                    aligned_ok = (rva & 3) == 0
                    in_text = (
                        macho.text_sec_rva_start is not None
                        and macho.text_sec_rva_end is not None
                        and macho.text_sec_rva_start <= rva < macho.text_sec_rva_end
                    )
                    sig_len_ok = sig is not None and (
                        (len(sig) == 12) if kind in ("detour", "const_pair") else (len(sig) >= 4 and len(sig) % 4 == 0)
                    )
                    span = len(sig) if (kind == "patch" and sig is not None) else 4
                    end_in_text = (
                        macho.text_sec_rva_end is not None and (rva + span) <= macho.text_sec_rva_end
                    )

                    if rva in rva_owners:
                        p_mod, p_name = rva_owners[rva]
                        print(
                            f"  [FAIL] RVA COLLISION 0x{rva:08x}: {mod_name}:{name} "
                            f"collides with {p_mod}:{p_name}"
                        )
                        errors += 1
                    else:
                        rva_owners[rva] = (mod_name, name)

                    r_end = rva + span
                    for p_start, p_end, p_mod, p_name in hook_ranges:
                        if rva < p_end and p_start < r_end and rva != p_start:
                            print(
                                f"  [FAIL] 4-BYTE RANGE OVERLAP: {mod_name}:{name} "
                                f"[0x{rva:08x}, 0x{r_end:08x}) overlaps "
                                f"{p_mod}:{p_name} [0x{p_start:08x}, 0x{p_end:08x})"
                            )
                            errors += 1
                    hook_ranges.append((rva, r_end, mod_name, name))

                    if not (aligned_ok and in_text and end_in_text):
                        print(
                            f"    [FAIL] {kind:<10} {name:<32} 0x{rva:08x} "
                            f"aligned={aligned_ok} in_text={in_text and end_in_text}"
                        )
                        errors += 1
                        continue

                    actual = macho.get_rva_data(rva, max(16, len(sig) if sig else 12))
                    sig_match = (sig is not None) and (actual[: len(sig)] == sig)
                    insn_ok, insn_desc = check_arm64_first_instruction(rva, actual, md)

                    ok = sig_len_ok and sig_match and insn_ok
                    tag = "OK" if ok else "FAIL"
                    print(
                        f"    [{tag}] {kind:<10} {name:<32} 0x{rva:08x} "
                        f"sig={'OK' if (sig_len_ok and sig_match) else 'FAIL'} "
                        f"insn0='{insn_desc}'"
                    )
                    if not ok:
                        if sig is None:
                            print("           missing expected signature byte array")
                        elif not sig_len_ok:
                            print(f"           bad signature length {len(sig)}B (expected 12B for detour, 4N B for patch)")
                        elif not sig_match:
                            print(f"           expected={sig.hex()} actual={actual[:len(sig)].hex()}")
                        if not insn_ok:
                            print(f"           unsafe first stolen instruction: {insn_desc}")
                        errors += 1

            print(f"  Total macOS arm64 hook/patch sites audited: {total_sites}")

    # [3] Shell script strict LF + syntax checks
    print(f"\n=== [3] Shell Script Strict LF & Syntax Audit ({mt_root}) ===")
    errors += verify_shell_scripts(mt_root)

    # [4] Anti-regression checks
    print(f"\n=== [4] Apple Silicon Anti-Regression Code Audit ({mac_src_dir}) ===")
    if os.path.isdir(mac_src_dir) and src_files:
        errors += verify_anti_regression_rules(mac_src_dir)
    else:
        print("  [INFO] No mt/src/macos sources to scan yet")

    # [5] Optional dylib Mach-O verification
    if args.dylib:
        print(f"\n=== [5] Built Dylib Mach-O Verification: {args.dylib} ===")
        if not os.path.isfile(args.dylib):
            print(f"  [FAIL] Dylib not found: {args.dylib}")
            errors += 1
        else:
            try:
                dy = MachOArm64(args.dylib)
                print(
                    f"  File size : {os.path.getsize(args.dylib):,} bytes | "
                    f"magic=0x{dy.magic:08x} cputype=0x{dy.cputype:08x} filetype={dy.filetype}"
                )
                if dy.filetype != MH_DYLIB:
                    print(f"  [FAIL] Expected MH_DYLIB ({MH_DYLIB}), got filetype={dy.filetype}")
                    errors += 1
                else:
                    print(f"  [PASS] Valid 64-bit arm64 MH_DYLIB (id={dy.id_dylib or '<none>'})")
                if dy.id_dylib != "@rpath/libstellaris_mt.dylib":
                    print(
                        f"  [FAIL] Expected LC_ID_DYLIB '@rpath/libstellaris_mt.dylib', "
                        f"got '{dy.id_dylib or '<none>'}'"
                    )
                    errors += 1
                bad_deps = [d for d in dy.load_dylibs if "mimalloc" in d.lower()]
                if bad_deps:
                    print(f"  [FAIL] Unexpected mimalloc dynamic linkage: {bad_deps}")
                    errors += 1
                non_sys_deps = [
                    d
                    for d in dy.load_dylibs
                    if not (d.startswith("/usr/lib/") or d.startswith("/System/Library/Frameworks/"))
                ]
                if non_sys_deps:
                    print(f"  [FAIL] Disallowed non-system Mach-O dependency: {non_sys_deps}")
                    errors += 1
            except Exception as exc:
                print(f"  [FAIL] Dylib Mach-O parse failed: {exc}")
                errors += 1

    print(f"\n=== macOS Verification Summary: {errors} error(s) ===")
    return 0 if errors == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
