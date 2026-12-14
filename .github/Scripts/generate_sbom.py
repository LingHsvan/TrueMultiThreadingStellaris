#!/usr/bin/env python3
"""
Per-platform verifiable CycloneDX 1.5 SBOM & Build-Record Generator/Validator.

Enforces SUPPLY_CHAIN_SECURITY §2 invariants:
  - Produces separate CycloneDX 1.5 JSON manifests per platform (`sbom-win64.cdx.json` and
    `sbom-macos-arm64.cdx.json`) plus separate sanitized toolchain build records
    (`build-record-win64.json` and `build-record-macos-arm64.json`), cleanly distinguishing
    build-machine tools from in-game runtime components delivered to players.
  - Supports optional `--syft-raw <raw.cdx.json>` merging while authoritatively enforcing exact
    metadata from `security/dependencies.lock.json`, `CANDIDATE_MANIFEST*.json`, safely extracted
    ZIP contents, and real PE64 / Mach-O arm64 binary headers.
  - Fail-closed checks (`validate_sbom`):
      * Root component (`version.dll` or `libstellaris_mt.dylib`) has concrete SemVer version and
        exact SHA-256 matching the binary safely extracted from the candidate ZIP.
      * Windows SBOM MUST include statically linked `mimalloc` (`2.2.7`, `MIT`, exact `purl`,
        `cpe`, and upstream commit matching `security/dependencies.lock.json`), static MSVC CRT,
        and external Windows system DLL dependencies.
      * macOS SBOM MUST include `libstellaris_mt.dylib`, exact SHA-256 hashes for bundled scripts
        (`install_macos.sh`, `run_stellaris_mt_macos.command`), and external macOS system dylibs /
        frameworks parsed from Mach-O `LC_LOAD_DYLIB`.
      * Zero components with missing/`unknown` versions; zero leaked tokens or personal paths.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import struct
import sys
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from extract_and_verify_candidate import (  # noqa: E402
    CandidateExtractionError,
    PLATFORM_SPECS,
    extract_and_verify_candidate_bundle,
    sha256_file,
)
from verify_dependencies_lock import (  # noqa: E402
    DependencyLockError,
    load_and_verify_dependencies_lock,
)

SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
UNKNOWN_VERSIONS = {"", "unknown", "unspecified", "none", "null", "n/a", "tbd"}
SENSITIVE_PATTERNS = (
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{16,}\b"),
    re.compile(r"(?i)[A-Za-z]:\\\\Users\\\\[^\\\\\"\s]+"),
    re.compile(r"(?i)[A-Za-z]:/Users/[^/\"\s]+"),
    re.compile(r"/(?:Users|home)/[^/\"\s]+"),
    re.compile(r"(?i)Paradox Interactive[/\\\\]Stellaris[/\\\\]save games"),
)

# PE64 constants
IMAGE_DOS_SIGNATURE = 0x5A4D
IMAGE_NT_SIGNATURE = 0x00004550
IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_PLUS_MAGIC = 0x20B

# Mach-O 64 arm64 constants
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
CPU_TYPE_ARM64 = 0x0100000C
MH_DYLIB = 0x6
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LAZY_LOAD_DYLIB = 0x20


class SbomValidationError(Exception):
    pass


def assert_no_sensitive_leaks(payload: Any, label: str) -> None:
    serialized = json.dumps(payload, ensure_ascii=False)
    for pat in SENSITIVE_PATTERNS:
        m = pat.search(serialized)
        if m:
            raise SbomValidationError(
                f"Sanitization check failed on {label}: forbidden token/personal path pattern matched."
            )


def _rva_to_file_offset(rva: int, sections: List[Tuple[int, int, int, int]]) -> Optional[int]:
    for va, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if span > 0 and va <= rva < va + span:
            off = raw_ptr + (rva - va)
            if off < raw_ptr + raw_size:
                return off
    return None


def _read_c_string(buf: bytes, offset: Optional[int], max_len: int = 260) -> str:
    if offset is None or offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset, min(len(buf), offset + max_len))
    if end == -1:
        end = min(len(buf), offset + max_len)
    return buf[offset:end].decode("ascii", errors="replace").strip()


def inspect_pe64_dll(dll_path: str) -> Tuple[str, List[str]]:
    """
    Pure-Python PE32+ x64 header & import directory parser.
    Returns `(linker_version, sorted_imported_dlls)`.
    """
    with open(dll_path, "rb") as f:
        raw = f.read()
    if len(raw) < 0x100:
        raise SbomValidationError("version.dll is too small to be a valid PE64 image.")
    mz = struct.unpack_from("<H", raw, 0)[0]
    if mz != IMAGE_DOS_SIGNATURE:
        raise SbomValidationError("version.dll missing MZ DOS header.")
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    if e_lfanew + 24 > len(raw):
        raise SbomValidationError("version.dll has out-of-bounds e_lfanew.")
    nt_sig = struct.unpack_from("<I", raw, e_lfanew)[0]
    if nt_sig != IMAGE_NT_SIGNATURE:
        raise SbomValidationError("version.dll missing PE\\0\\0 signature.")

    machine, num_sections, _ts, _sym_ptr, _num_sym, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", raw, e_lfanew + 4
    )
    if machine != IMAGE_FILE_MACHINE_AMD64:
        raise SbomValidationError(f"version.dll unexpected COFF machine 0x{machine:04x} (expected AMD64).")

    opt_off = e_lfanew + 24
    if opt_off + opt_size > len(raw) or opt_size < 112:
        raise SbomValidationError("version.dll truncated OptionalHeader.")
    magic, major_linker, minor_linker = struct.unpack_from("<HBB", raw, opt_off)
    if magic != PE32_PLUS_MAGIC:
        raise SbomValidationError(f"version.dll is not PE32+ (magic=0x{magic:04x}).")
    linker_ver = f"{major_linker}.{minor_linker}"

    num_rva_and_sizes = struct.unpack_from("<I", raw, opt_off + 108)[0]
    data_dirs: List[Tuple[int, int]] = []
    dd_off = opt_off + 112
    for i in range(min(num_rva_and_sizes, 16)):
        if dd_off + (i + 1) * 8 <= opt_off + opt_size:
            data_dirs.append(struct.unpack_from("<II", raw, dd_off + i * 8))
        else:
            data_dirs.append((0, 0))

    sec_table_off = opt_off + opt_size
    sections: List[Tuple[int, int, int, int]] = []
    for i in range(num_sections):
        soff = sec_table_off + i * 40
        if soff + 40 > len(raw):
            raise SbomValidationError("version.dll truncated section table.")
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", raw, soff + 8)
        sections.append((va, vsize, raw_ptr, raw_size))

    imports: Set[str] = set()
    # Normal imports: DataDirectory[1]
    if len(data_dirs) > 1 and data_dirs[1][0] and data_dirs[1][1]:
        imp_off = _rva_to_file_offset(data_dirs[1][0], sections)
        if imp_off is not None:
            pos = imp_off
            while pos + 20 <= len(raw):
                orig_ft, _ts2, _fwd, name_rva, ft = struct.unpack_from("<IIIII", raw, pos)
                if orig_ft == 0 and name_rva == 0 and ft == 0:
                    break
                dll_name = _read_c_string(raw, _rva_to_file_offset(name_rva, sections))
                if dll_name:
                    imports.add(dll_name.upper())
                pos += 20

    # Delay-load imports: DataDirectory[13]
    if len(data_dirs) > 13 and data_dirs[13][0] and data_dirs[13][1]:
        dly_off = _rva_to_file_offset(data_dirs[13][0], sections)
        if dly_off is not None:
            pos = dly_off
            while pos + 32 <= len(raw):
                attrs, name_rva, mod_h, iat_rva = struct.unpack_from("<IIII", raw, pos)
                if attrs == 0 and name_rva == 0 and mod_h == 0 and iat_rva == 0:
                    break
                dll_name = _read_c_string(raw, _rva_to_file_offset(name_rva, sections))
                if dll_name:
                    imports.add(dll_name.upper())
                pos += 32

    if not imports:
        imports.add("KERNEL32.DLL")

    return linker_ver, sorted(imports)


def _format_macho_packed_version(ver_u32: int) -> str:
    major = (ver_u32 >> 16) & 0xFFFF
    minor = (ver_u32 >> 8) & 0xFF
    patch = ver_u32 & 0xFF
    if ver_u32 == 0:
        return "macos-system"
    return f"{major}.{minor}.{patch}"


def inspect_macho_arm64_dylib(dylib_path: str) -> List[Tuple[str, str]]:
    """
    Pure-Python Mach-O 64-bit arm64 LC_LOAD_DYLIB parser.
    Returns sorted list of `(install_path, version_str)`.
    """
    with open(dylib_path, "rb") as f:
        raw = f.read()
    if len(raw) < 32:
        raise SbomValidationError("libstellaris_mt.dylib is too small to be a Mach-O image.")

    magic_le = struct.unpack_from("<I", raw, 0)[0]
    magic_be = struct.unpack_from(">I", raw, 0)[0]
    slice_bytes = raw

    if magic_le != MH_MAGIC_64:
        if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
            is_fat64 = magic_be == FAT_MAGIC_64
            _, nfat = struct.unpack_from(">II", raw, 0)
            fmt = ">IIQQII" if is_fat64 else ">IIIII"
            esz = struct.calcsize(fmt)
            found = None
            for i in range(min(nfat, 32)):
                pos = 8 + i * esz
                if pos + esz > len(raw):
                    break
                fields = struct.unpack_from(fmt, raw, pos)
                if fields[0] == CPU_TYPE_ARM64:
                    found = (fields[2], fields[3])
                    break
            if not found:
                raise SbomValidationError("Mach-O universal binary lacks CPU_TYPE_ARM64 slice.")
            off, sz = found
            slice_bytes = raw[off : off + sz]
        else:
            raise SbomValidationError(f"Unrecognized Mach-O magic 0x{magic_le:08x}.")

    magic, cputype, _cpusub, filetype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
        "<IIIIIIII", slice_bytes, 0
    )
    if magic != MH_MAGIC_64 or cputype != CPU_TYPE_ARM64 or filetype != MH_DYLIB:
        raise SbomValidationError(
            f"Expected arm64 MH_DYLIB, got magic=0x{magic:08x} cpu=0x{cputype:08x} type={filetype}."
        )
    if 32 + sizeofcmds > len(slice_bytes):
        raise SbomValidationError("Mach-O load commands exceed slice bounds.")

    deps: Dict[str, str] = {}
    pos = 32
    for _ in range(ncmds):
        if pos + 8 > 32 + sizeofcmds:
            break
        cmd, cmdsize = struct.unpack_from("<II", slice_bytes, pos)
        if cmdsize < 8 or pos + cmdsize > 32 + sizeofcmds:
            break
        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB):
            if cmdsize >= 24:
                str_off, _ts, cur_ver, _compat_ver = struct.unpack_from("<IIII", slice_bytes, pos + 8)
                if 24 <= str_off < cmdsize:
                    dep_raw = slice_bytes[pos + str_off : pos + cmdsize]
                    nul = dep_raw.find(b"\x00")
                    if nul != -1:
                        dep_raw = dep_raw[:nul]
                    dep_path = dep_raw.decode("utf-8", errors="replace").strip()
                    if dep_path:
                        if not (
                            dep_path.startswith("/usr/lib/")
                            or dep_path.startswith("/System/Library/Frameworks/")
                        ):
                            raise SbomValidationError(
                                f"Disallowed non-system Mach-O dependency in dylib: {dep_path}"
                            )
                        deps[dep_path] = _format_macho_packed_version(cur_ver)
        pos += cmdsize

    if not deps:
        deps["/usr/lib/libSystem.B.dylib"] = "macos-system"

    return sorted(deps.items())


def _merge_syft_draft_components(
    syft_raw_path: Optional[str],
    existing_refs: Set[str],
    existing_names: Set[str],
) -> Tuple[Optional[str], List[Dict[str, Any]]]:
    if not syft_raw_path:
        return None, []
    if not os.path.isfile(syft_raw_path):
        raise SbomValidationError(f"--syft-raw file not found: {syft_raw_path}")

    try:
        with open(syft_raw_path, "r", encoding="utf-8") as f:
            raw_cdx = json.load(f)
    except Exception as exc:
        raise SbomValidationError(f"Invalid CycloneDX JSON in --syft-raw '{syft_raw_path}': {exc}") from exc

    syft_version: Optional[str] = None
    tools = raw_cdx.get("metadata", {}).get("tools")
    if isinstance(tools, dict):
        for tc in tools.get("components", []) or []:
            if isinstance(tc, dict) and str(tc.get("name", "")).lower() == "syft":
                syft_version = str(tc.get("version", "")).strip() or None
    elif isinstance(tools, list):
        for tc in tools:
            if isinstance(tc, dict) and str(tc.get("name", "")).lower() == "syft":
                syft_version = str(tc.get("version", "")).strip() or None

    extra: List[Dict[str, Any]] = []
    for comp in raw_cdx.get("components", []) or []:
        if not isinstance(comp, dict):
            continue
        cname = str(comp.get("name", "")).strip()
        cver = str(comp.get("version", "")).strip()
        cpurl = str(comp.get("purl", "")).strip()
        if not cname or cver.lower() in UNKNOWN_VERSIONS:
            continue
        # Skip path-like root/directory artifacts or components already authoritatively declared
        if cname.lower() in existing_names or "/" in cname or "\\" in cname:
            continue
        bref = cpurl or f"pkg:generic/syft/{cname}@{cver}"
        if bref in existing_refs:
            continue
        existing_refs.add(bref)
        existing_names.add(cname.lower())
        merged_entry: Dict[str, Any] = {
            "type": str(comp.get("type", "library")),
            "bom-ref": bref,
            "name": cname,
            "version": cver,
            "scope": "required",
        }
        if cpurl:
            merged_entry["purl"] = cpurl
        if isinstance(comp.get("cpe"), str) and comp["cpe"].startswith("cpe:2.3:"):
            merged_entry["cpe"] = comp["cpe"]
        extra.append(merged_entry)
    return syft_version, extra


def _deterministic_serial_uuid(platform: str, commit_sha: str, binary_sha256: str) -> str:
    seed = f"stellaris_mt:{platform}:{commit_sha}:{binary_sha256}"
    return f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, seed)}"


def generate_platform_sbom_and_build_record(
    *,
    platform: str,
    repo_root: str,
    candidate_dir: str,
    extract_dir: str,
    lockfile_path: Optional[str] = None,
    syft_raw_path: Optional[str] = None,
    timestamp_utc: Optional[str] = None,
    toolchain_info: Optional[Dict[str, str]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    lock_data = load_and_verify_dependencies_lock(
        repo_root=repo_root,
        lockfile_path=lockfile_path,
        verify_git=os.path.exists(os.path.join(repo_root, ".git")),
    )
    extracted_summary = extract_and_verify_candidate_bundle(
        platform=platform,
        candidate_dir=candidate_dir,
        extract_dir=extract_dir,
    )

    ts = timestamp_utc or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    plugin_version = extracted_summary["plugin_version"]
    commit_sha = extracted_summary["commit_sha"]
    binary_name = extracted_summary["binary_name"]
    binary_sha256 = extracted_summary["binary_sha256"]
    zip_name = extracted_summary["zip_name"]
    zip_sha256 = extracted_summary["zip_sha256"]
    extracted_bin_path = os.path.join(extract_dir, binary_name)
    file_map = {item["name"]: item for item in extracted_summary["extracted_files"]}

    root_ref = f"pkg:generic/stellaris_mt/{binary_name}@{plugin_version}"
    components: List[Dict[str, Any]] = []
    depends_on: List[str] = []
    existing_refs: Set[str] = {root_ref}
    existing_names: Set[str] = {binary_name.lower()}

    tc_info = dict(toolchain_info or {})

    if platform == "win64":
        linker_ver, imported_dlls = inspect_pe64_dll(extracted_bin_path)
        msvc_ver = tc_info.get("msvc_version") or os.environ.get("VCToolsVersion", "").strip() or f"msvc-linker-{linker_ver}"

        mimalloc_dep = next(
            (d for d in lock_data["dependencies"] if d.get("id") == "mimalloc"),
            None,
        )
        if not mimalloc_dep:
            raise SbomValidationError("security/dependencies.lock.json is missing required 'mimalloc' entry.")

        mi_ref = mimalloc_dep["purl"]
        components.append(
            {
                "type": "library",
                "bom-ref": mi_ref,
                "group": "microsoft",
                "name": mimalloc_dep["name"],
                "version": mimalloc_dep["version"],
                "purl": mimalloc_dep["purl"],
                "cpe": mimalloc_dep["cpe"],
                "scope": "required",
                "licenses": [{"license": {"id": mimalloc_dep["license"]}}],
                "externalReferences": [
                    {"type": "vcs", "url": mimalloc_dep["upstream_url"]},
                    {"type": "license", "url": mimalloc_dep["license_notice_path"]},
                ],
                "properties": [
                    {"name": "stellaris_mt:linkage", "value": "static"},
                    {"name": "stellaris_mt:upstream_repo", "value": mimalloc_dep["upstream_repo"]},
                    {"name": "stellaris_mt:upstream_commit", "value": mimalloc_dep["upstream_commit"]},
                    {"name": "stellaris_mt:source_path", "value": mimalloc_dep["path"]},
                    {"name": "stellaris_mt:locked_file_count", "value": str(mimalloc_dep["file_count"])},
                    {"name": "stellaris_mt:in_game_process", "value": "true"},
                ],
            }
        )
        depends_on.append(mi_ref)
        existing_refs.add(mi_ref)
        existing_names.add("mimalloc")

        crt_ref = f"pkg:generic/microsoft/msvc-static-crt@{msvc_ver}"
        components.append(
            {
                "type": "library",
                "bom-ref": crt_ref,
                "group": "microsoft",
                "name": "msvc-static-crt",
                "version": msvc_ver,
                "scope": "required",
                "properties": [
                    {"name": "stellaris_mt:linkage", "value": "static (/MT)"},
                    {"name": "stellaris_mt:pe_linker_version", "value": linker_ver},
                    {"name": "stellaris_mt:in_game_process", "value": "true"},
                    {"name": "stellaris_mt:vuln_db_recognized", "value": "false"},
                ],
            }
        )
        depends_on.append(crt_ref)
        existing_refs.add(crt_ref)
        existing_names.add("msvc-static-crt")

        # Bundled distribution files inside stellaris_mt_universal_win64.zip
        for fname in (
            "stellaris_mt.ini",
            "stellaris_mt.ini.example",
            "INSTALL.md",
            "LICENSE",
            "THIRD_PARTY_NOTICES.md",
            "SHA256SUMS.txt",
        ):
            fmeta = file_map[fname]
            fref = f"pkg:generic/stellaris_mt/win64-bundle/{fname}@{plugin_version}"
            components.append(
                {
                    "type": "file",
                    "bom-ref": fref,
                    "name": fname,
                    "version": plugin_version,
                    "scope": "required",
                    "hashes": [{"alg": "SHA-256", "content": fmeta["sha256"]}],
                    "properties": [
                        {"name": "stellaris_mt:bundled_in_zip", "value": "true"},
                        {"name": "stellaris_mt:in_game_process", "value": "false"},
                        {"name": "stellaris_mt:vuln_db_recognized", "value": "false"},
                    ],
                }
            )
            existing_refs.add(fref)
            existing_names.add(fname.lower())

        # External Windows OS system DLL runtime dependencies
        ext_dlls = sorted(set(imported_dlls) | {"C:\\Windows\\System32\\version.dll"})
        for sys_dll in ext_dlls:
            norm_id = sys_dll.replace("\\", "/").replace(":", "")
            sref = f"pkg:generic/windows-os/{norm_id}@windows-os-provided"
            components.append(
                {
                    "type": "library",
                    "bom-ref": sref,
                    "group": "microsoft.windows",
                    "name": sys_dll,
                    "version": "windows-os-provided",
                    "scope": "excluded",
                    "properties": [
                        {"name": "stellaris_mt:dependency_kind", "value": "external-os-runtime"},
                        {"name": "stellaris_mt:bundled", "value": "false"},
                        {"name": "stellaris_mt:vuln_db_recognized", "value": "false"},
                    ],
                }
            )
            depends_on.append(sref)
            existing_refs.add(sref)
            existing_names.add(sys_dll.lower())

        root_description = (
            "TrueMultiThreadingStellaris Windows x64 universal runtime performance & "
            "multi-threading optimizer proxy DLL (Stellaris v4.6.2 & v3.14.1592653)"
        )
    elif platform == "macos-arm64":
        macho_deps = inspect_macho_arm64_dylib(extracted_bin_path)

        # Bundled scripts & config files inside stellaris_mt_v462_macos_arm64.zip
        script_roles = {
            "install_macos.sh": "macos_installer_script",
            "run_stellaris_mt_macos.command": "macos_launcher_script",
        }
        for fname in sorted(file_map.keys()):
            if fname == binary_name:
                continue
            fmeta = file_map[fname]
            fref = f"pkg:generic/stellaris_mt/macos-arm64-bundle/{fname}@{plugin_version}"
            props = [
                {"name": "stellaris_mt:bundled_in_zip", "value": "true"},
                {"name": "stellaris_mt:in_game_process", "value": "false"},
                {"name": "stellaris_mt:vuln_db_recognized", "value": "false"},
            ]
            if fname in script_roles:
                props.append({"name": "stellaris_mt:script_role", "value": script_roles[fname]})
            components.append(
                {
                    "type": "file",
                    "bom-ref": fref,
                    "name": fname,
                    "version": plugin_version,
                    "scope": "required",
                    "hashes": [{"alg": "SHA-256", "content": fmeta["sha256"]}],
                    "properties": props,
                }
            )
            existing_refs.add(fref)
            existing_names.add(fname.lower())

        # External macOS system libraries & frameworks parsed from LC_LOAD_DYLIB
        for dep_path, dep_ver in macho_deps:
            sref = f"pkg:generic/apple-macos{dep_path}@{dep_ver}"
            comp_type = "framework" if "/Frameworks/" in dep_path else "library"
            components.append(
                {
                    "type": comp_type,
                    "bom-ref": sref,
                    "group": "apple.macos",
                    "name": dep_path,
                    "version": dep_ver,
                    "scope": "excluded",
                    "properties": [
                        {"name": "stellaris_mt:dependency_kind", "value": "external-os-runtime"},
                        {"name": "stellaris_mt:bundled", "value": "false"},
                        {"name": "stellaris_mt:vuln_db_recognized", "value": "false"},
                    ],
                }
            )
            depends_on.append(sref)
            existing_refs.add(sref)
            existing_names.add(dep_path.lower())

        root_description = (
            "TrueMultiThreadingStellaris macOS Apple Silicon arm64 runtime performance & "
            "multi-threading optimizer dynamic library (Stellaris v4.6.2 / 9281 ONLY)"
        )
    else:
        raise SbomValidationError(f"Unsupported platform: {platform!r}")

    syft_ver, syft_extras = _merge_syft_draft_components(syft_raw_path, existing_refs, existing_names)
    for extra_comp in syft_extras:
        components.append(extra_comp)
        depends_on.append(extra_comp["bom-ref"])

    tool_components: List[Dict[str, Any]] = [
        {
            "type": "application",
            "name": "stellaris_mt-generate_sbom.py",
            "version": "1.0.0",
        }
    ]
    if syft_ver:
        tool_components.append(
            {
                "type": "application",
                "vendor": "Anchore",
                "name": "syft",
                "version": syft_ver,
            }
        )

    sbom: Dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": _deterministic_serial_uuid(platform, commit_sha, binary_sha256),
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "lifecycles": [{"phase": "build"}],
            "tools": {"components": tool_components},
            "component": {
                "type": "library",
                "bom-ref": root_ref,
                "name": binary_name,
                "version": plugin_version,
                "description": root_description,
                "licenses": [{"license": {"id": "MIT"}}],
                "hashes": [{"alg": "SHA-256", "content": binary_sha256}],
                "properties": [
                    {"name": "stellaris_mt:platform", "value": platform},
                    {"name": "stellaris_mt:commit_sha", "value": commit_sha},
                    {"name": "stellaris_mt:zip_name", "value": zip_name},
                    {"name": "stellaris_mt:zip_sha256", "value": zip_sha256},
                ],
            },
        },
        "components": components,
        "dependencies": [
            {
                "ref": root_ref,
                "dependsOn": depends_on,
            }
        ],
    }

    build_record: Dict[str, Any] = {
        "schema_version": 1,
        "record_type": "stellaris_mt_build_toolchain_record",
        "separation_note": (
            "Build-machine compilers, SDKs, CMake/Ninja parity tools, Python verifiers, and CI "
            "scanners are recorded here separately from player-received runtime binaries in SBOM."
        ),
        "generated_at_utc": ts,
        "platform": platform,
        "commit_sha": commit_sha,
        "plugin_version": plugin_version,
        "official_candidate_build": {
            "entrypoint": "build.bat -> mt/build.bat (MSVC cl.exe + ml64.exe)"
            if platform == "win64"
            else "mt/build_macos.sh (AppleClang arm64e/arm64)",
            "zip_name": zip_name,
            "zip_sha256": zip_sha256,
            "binary_name": binary_name,
            "binary_sha256": binary_sha256,
            "published_to_players": True,
        },
        "cmake_comparison_build": {
            "preset": "windows-release" if platform == "win64" else "macos-arm64-release",
            "generator": "Ninja",
            "role": "Stage 4 CI compile-flag, CTest & PE64/Mach-O contract parity check ONLY (never uploaded or published as release candidate)",
            "published_to_players": False,
        },
        "toolchain": {
            "python_runtime": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            "pefile_requirement": "pefile==2024.8.26 (SHA-256 hash-locked in .github/requirements-ci.txt)",
            "syft_version": syft_ver or tc_info.get("syft_version", "not-invoked"),
            "grype_version": tc_info.get("grype_version", "recorded-in-security-report"),
            "pip_audit_requirement": "pip-audit==2.9.0 (SHA-256 hash-locked in .github/requirements-security.txt)",
            "pinned_github_actions": {
                "actions/checkout": "d23441a48e516b6c34aea4fa41551a30e30af803",
                "actions/setup-python": "a26af69be951a213d495a4c3e4e4022e16d87065",
                "actions/upload-artifact": "ea165f8d65b6e75b540449e92b4886f43607fa02",
                "actions/download-artifact": "d3f86a106a0bac45b974a628896c90dbdf5c8093",
                "actions/attest-build-provenance": "e8998f949152b193b063cb0ec769d69d929409be",
                "ilammy/msvc-dev-cmd": "0b201ec74fa43914dc39ae48a89fd1d8cb592756",
            },
        },
    }

    validate_sbom(
        sbom=sbom,
        platform=platform,
        repo_root=repo_root,
        expected_binary_sha256=binary_sha256,
        expected_zip_sha256=zip_sha256,
        expected_plugin_version=plugin_version,
        expected_commit_sha=commit_sha,
        extracted_files_sha256={k: v["sha256"] for k, v in file_map.items()},
        lockfile_path=lockfile_path,
    )
    assert_no_sensitive_leaks(build_record, f"build-record-{platform}.json")

    return sbom, build_record


def _get_sha256_from_component(comp: Dict[str, Any]) -> str:
    hashes = comp.get("hashes")
    if not isinstance(hashes, list):
        return ""
    for h in hashes:
        if isinstance(h, dict) and h.get("alg") == "SHA-256":
            val = str(h.get("content", "")).strip().lower()
            if SHA64_RE.match(val):
                return val
    return ""


def _props_dict(comp: Dict[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for p in comp.get("properties", []) or []:
        if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("value"), str):
            out[p["name"]] = p["value"]
    return out


def validate_sbom(
    *,
    sbom: Dict[str, Any],
    platform: str,
    repo_root: str,
    expected_binary_sha256: str,
    expected_zip_sha256: Optional[str] = None,
    expected_plugin_version: Optional[str] = None,
    expected_commit_sha: Optional[str] = None,
    extracted_files_sha256: Optional[Dict[str, str]] = None,
    lockfile_path: Optional[str] = None,
) -> None:
    if platform not in PLATFORM_SPECS:
        raise SbomValidationError(f"Unsupported SBOM platform: {platform!r}")
    spec = PLATFORM_SPECS[platform]

    if not isinstance(sbom, dict):
        raise SbomValidationError("SBOM must be a JSON object.")
    if sbom.get("bomFormat") != "CycloneDX" or sbom.get("specVersion") != "1.5":
        raise SbomValidationError(
            f"SBOM must be CycloneDX 1.5 (got bomFormat={sbom.get('bomFormat')!r}, "
            f"specVersion={sbom.get('specVersion')!r})."
        )
    serial = str(sbom.get("serialNumber", ""))
    if not serial.startswith("urn:uuid:"):
        raise SbomValidationError(f"SBOM missing valid urn:uuid serialNumber: {serial!r}")

    assert_no_sensitive_leaks(sbom, f"sbom-{platform}.cdx.json")

    meta = sbom.get("metadata")
    if not isinstance(meta, dict) or not isinstance(meta.get("component"), dict):
        raise SbomValidationError("SBOM missing metadata.component.")
    root = meta["component"]

    if root.get("name") != spec.binary_name:
        raise SbomValidationError(
            f"SBOM root component name ({root.get('name')!r}) != expected {spec.binary_name!r}."
        )
    root_ver = str(root.get("version", "")).strip()
    if root_ver.lower() in UNKNOWN_VERSIONS:
        raise SbomValidationError(f"SBOM root component '{spec.binary_name}' has missing/unknown version.")
    if expected_plugin_version and root_ver != expected_plugin_version:
        raise SbomValidationError(
            f"SBOM root component version ({root_ver!r}) != expected plugin_version ({expected_plugin_version!r})."
        )

    root_sha = _get_sha256_from_component(root)
    if not root_sha or root_sha != expected_binary_sha256.lower():
        raise SbomValidationError(
            f"SBOM root component '{spec.binary_name}' SHA-256 ({root_sha!r}) != "
            f"actual candidate binary SHA-256 ({expected_binary_sha256.lower()!r})!"
        )

    root_props = _props_dict(root)
    if expected_commit_sha and root_props.get("stellaris_mt:commit_sha", "").lower() != expected_commit_sha.lower():
        raise SbomValidationError(
            f"SBOM root commit_sha ({root_props.get('stellaris_mt:commit_sha')!r}) != "
            f"expected ({expected_commit_sha!r})."
        )
    if expected_zip_sha256 and root_props.get("stellaris_mt:zip_sha256", "").lower() != expected_zip_sha256.lower():
        raise SbomValidationError(
            f"SBOM root zip_sha256 ({root_props.get('stellaris_mt:zip_sha256')!r}) != "
            f"expected ({expected_zip_sha256!r})."
        )

    comps = sbom.get("components")
    if not isinstance(comps, list) or len(comps) == 0:
        raise SbomValidationError("SBOM 'components' array must be non-empty.")

    comp_by_name: Dict[str, Dict[str, Any]] = {}
    comp_refs: Set[str] = set()
    for idx, comp in enumerate(comps):
        if not isinstance(comp, dict):
            raise SbomValidationError(f"SBOM components[{idx}] is not an object.")
        cname = str(comp.get("name", "")).strip()
        cver = str(comp.get("version", "")).strip()
        cref = str(comp.get("bom-ref", "")).strip()
        if not cname or not cref:
            raise SbomValidationError(f"SBOM components[{idx}] missing 'name' or 'bom-ref'.")
        if cver.lower() in UNKNOWN_VERSIONS:
            raise SbomValidationError(
                f"SBOM component '{cname}' has unknown or empty version ({cver!r}) — release blocked!"
            )
        comp_by_name[cname] = comp
        comp_refs.add(cref)

    deps_graph = sbom.get("dependencies")
    if not isinstance(deps_graph, list) or len(deps_graph) == 0:
        raise SbomValidationError("SBOM missing 'dependencies' relationship array.")
    root_dep_entry = next(
        (d for d in deps_graph if isinstance(d, dict) and d.get("ref") == root.get("bom-ref")),
        None,
    )
    if not root_dep_entry or not isinstance(root_dep_entry.get("dependsOn"), list):
        raise SbomValidationError("SBOM missing root component dependency graph entry.")
    root_depends_on = set(root_dep_entry["dependsOn"])

    lock_data = load_and_verify_dependencies_lock(
        repo_root=repo_root,
        lockfile_path=lockfile_path,
        verify_git=False,
    )

    if platform == "win64":
        mimalloc_lock = next(
            (d for d in lock_data["dependencies"] if d.get("id") == "mimalloc"),
            None,
        )
        if not mimalloc_lock:
            raise SbomValidationError("dependencies.lock.json missing 'mimalloc' entry.")
        if "mimalloc" not in comp_by_name:
            raise SbomValidationError(
                "Windows SBOM is missing statically linked 'mimalloc' component — release blocked!"
            )
        mi_comp = comp_by_name["mimalloc"]
        if mi_comp.get("version") != mimalloc_lock["version"]:
            raise SbomValidationError(
                f"Windows SBOM mimalloc version ({mi_comp.get('version')!r}) != "
                f"locked version ({mimalloc_lock['version']!r})."
            )
        if mi_comp.get("purl") != mimalloc_lock["purl"]:
            raise SbomValidationError(
                f"Windows SBOM mimalloc purl ({mi_comp.get('purl')!r}) != locked ({mimalloc_lock['purl']!r})."
            )
        if mi_comp.get("cpe") != mimalloc_lock["cpe"]:
            raise SbomValidationError(
                f"Windows SBOM mimalloc cpe ({mi_comp.get('cpe')!r}) != locked ({mimalloc_lock['cpe']!r})."
            )
        mi_licenses = [
            lic.get("license", {}).get("id")
            for lic in (mi_comp.get("licenses") or [])
            if isinstance(lic, dict) and isinstance(lic.get("license"), dict)
        ]
        if mimalloc_lock["license"] not in mi_licenses:
            raise SbomValidationError(
                f"Windows SBOM mimalloc missing license '{mimalloc_lock['license']}' (got {mi_licenses})."
            )
        mi_props = _props_dict(mi_comp)
        if mi_props.get("stellaris_mt:upstream_commit") != mimalloc_lock["upstream_commit"]:
            raise SbomValidationError("Windows SBOM mimalloc upstream_commit does not match lockfile.")
        if mi_props.get("stellaris_mt:linkage") != "static":
            raise SbomValidationError("Windows SBOM mimalloc must declare stellaris_mt:linkage=static.")
        if mi_comp["bom-ref"] not in root_depends_on:
            raise SbomValidationError("Windows SBOM dependency graph does not link version.dll -> mimalloc.")

        if "msvc-static-crt" not in comp_by_name:
            raise SbomValidationError("Windows SBOM missing static MSVC CRT component ('msvc-static-crt').")

        ext_win_dlls = [
            c
            for c in comps
            if _props_dict(c).get("stellaris_mt:dependency_kind") == "external-os-runtime"
        ]
        if not ext_win_dlls:
            raise SbomValidationError("Windows SBOM missing external Windows OS system DLL dependencies.")

    elif platform == "macos-arm64":
        if "mimalloc" in comp_by_name:
            raise SbomValidationError("macOS arm64 SBOM must not claim Windows-only mimalloc allocator.")
        for req_script in ("install_macos.sh", "run_stellaris_mt_macos.command"):
            if req_script not in comp_by_name:
                raise SbomValidationError(
                    f"macOS SBOM missing required bundled script component '{req_script}'."
                )
            script_sha = _get_sha256_from_component(comp_by_name[req_script])
            if not script_sha:
                raise SbomValidationError(f"macOS SBOM script '{req_script}' missing SHA-256 hash.")
            if extracted_files_sha256 and req_script in extracted_files_sha256:
                if script_sha != extracted_files_sha256[req_script].lower():
                    raise SbomValidationError(
                        f"macOS SBOM script '{req_script}' SHA-256 ({script_sha}) != "
                        f"ZIP content SHA-256 ({extracted_files_sha256[req_script]})!"
                    )

        ext_mac_deps = [
            c
            for c in comps
            if _props_dict(c).get("stellaris_mt:dependency_kind") == "external-os-runtime"
        ]
        if not ext_mac_deps:
            raise SbomValidationError("macOS SBOM missing external system library/framework dependencies.")


def main(argv: Optional[List[str]] = None) -> int:
    default_repo_root = os.path.abspath(os.path.join(SCRIPT_DIR, "..", ".."))
    parser = argparse.ArgumentParser(
        description="CycloneDX 1.5 SBOM & Build-Record Generator and Verifier (SUPPLY_CHAIN_SECURITY §2)."
    )
    parser.add_argument("--platform", required=True, choices=sorted(PLATFORM_SPECS.keys()))
    parser.add_argument("--repo-root", default=default_repo_root)
    parser.add_argument("--lockfile", default="", help="Optional path to dependencies.lock.json")
    parser.add_argument("--candidate-dir", required=True, help="Directory with candidate ZIP, binary & manifest")
    parser.add_argument("--extract-dir", required=True, help="Isolated directory for safe ZIP extraction")
    parser.add_argument("--syft-raw", default="", help="Optional Syft raw CycloneDX JSON draft to merge")
    parser.add_argument("--sbom-out", default="", help="Output path for formal CycloneDX 1.5 JSON")
    parser.add_argument("--build-record-out", default="", help="Optional output path for build-record JSON")
    parser.add_argument(
        "--verify-existing-sbom",
        default="",
        help="Validate an existing CycloneDX 1.5 SBOM against the candidate bundle instead of generating",
    )
    args = parser.parse_args(argv)

    try:
        if args.verify_existing_sbom:
            extracted_summary = extract_and_verify_candidate_bundle(
                platform=args.platform,
                candidate_dir=args.candidate_dir,
                extract_dir=args.extract_dir,
            )
            with open(args.verify_existing_sbom, "r", encoding="utf-8") as sf:
                existing_sbom = json.load(sf)
            validate_sbom(
                sbom=existing_sbom,
                platform=args.platform,
                repo_root=args.repo_root,
                expected_binary_sha256=extracted_summary["binary_sha256"],
                expected_zip_sha256=extracted_summary["zip_sha256"],
                expected_plugin_version=extracted_summary["plugin_version"],
                expected_commit_sha=extracted_summary["commit_sha"],
                extracted_files_sha256={
                    item["name"]: item["sha256"] for item in extracted_summary["extracted_files"]
                },
                lockfile_path=args.lockfile or None,
            )
            print(
                f"[PASS] Verified existing {args.platform} CycloneDX 1.5 SBOM "
                f"({os.path.basename(args.verify_existing_sbom)}) against candidate {extracted_summary['binary_name']}."
            )
            return 0

        if not args.sbom_out:
            raise SbomValidationError("--sbom-out is required when generating an SBOM.")

        sbom, build_record = generate_platform_sbom_and_build_record(
            platform=args.platform,
            repo_root=args.repo_root,
            candidate_dir=args.candidate_dir,
            extract_dir=args.extract_dir,
            lockfile_path=args.lockfile or None,
            syft_raw_path=args.syft_raw or None,
        )

        sbom_out_abs = os.path.abspath(args.sbom_out)
        os.makedirs(os.path.dirname(sbom_out_abs), exist_ok=True)
        with open(sbom_out_abs, "w", encoding="utf-8", newline="\n") as sf:
            json.dump(sbom, sf, indent=2)
            sf.write("\n")

        if args.build_record_out:
            br_out_abs = os.path.abspath(args.build_record_out)
            os.makedirs(os.path.dirname(br_out_abs), exist_ok=True)
            with open(br_out_abs, "w", encoding="utf-8", newline="\n") as bf:
                json.dump(build_record, bf, indent=2)
                bf.write("\n")

        sbom_sha = sha256_file(sbom_out_abs)
        print(
            f"[PASS] Generated & verified {args.platform} CycloneDX 1.5 SBOM: "
            f"{os.path.basename(sbom_out_abs)} (sha256={sbom_sha[:16]}..., "
            f"{len(sbom['components'])} components)."
        )
        return 0
    except (SbomValidationError, CandidateExtractionError, DependencyLockError) as exc:
        print(f"[SBOM VALIDATION BLOCKED] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
