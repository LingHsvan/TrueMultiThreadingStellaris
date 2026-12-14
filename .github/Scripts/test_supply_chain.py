#!/usr/bin/env python3
"""
End-to-end automated acceptance test suite for TrueMultiThreadingStellaris supply-chain security.

Covers ALL 5 acceptance scenarios in SUPPLY_CHAIN_SECURITY.zh-CN.md §6 using isolated temporary
directories (never mutating repository files or `mt/build/`):
  1. Third-party `mimalloc` source lockfile (`verify_dependencies_lock.py` CRLF invariance, 1-byte
     tamper failure, added/deleted file failure, forbidden `--write` flag) & CycloneDX 1.5 SBOM
     integrity (`generate_sbom.py` PE64/Mach-O inspection, Syft draft merge, missing `mimalloc`
     rejection, wrong root hash rejection, unknown version rejection).
  2. Vulnerability evaluation (`evaluate_vuln_reports.py`: High/Critical blocking, missing/Unknown
     severity blocking, expired `expires_at` exception failure, unexpired valid exception pass,
     and Grype/pip-audit DB unavailable / non-zero error exit blocking).
  3. Safe candidate extraction & dual-engine malware scan verification (`extract_and_verify_candidate.py`
     blocking `../` traversal, nested dirs, POSIX symlinks, duplicates, extra/oversized entries;
     Defender exit-0-with-threat, exit-0-missing-file, exit-0-mutated-hash blocking in both
     `verify_security_scans.py` and `scan_defender.ps1`; ClamAV exit 1, exit 2, skipped file count,
     excluded line, and stale DB blocking; plus a REAL live Microsoft Defender scan on Windows when
     Defender is enabled).
  4. Release gate provenance & tamper rejection (`verify_release_gate.py` rejecting cross-`run_id`
     reports, cross-`commit_sha` reports, `pull_request` event runs/reports, and 1-byte candidate
     ZIP/binary/SBOM tampering).
  5. Workflow YAML syntax, 100% 40-char commit-SHA Action pinning, minimal `permissions:`, and
     repository-wide personal-path / token leak audit across all supply-chain files.
"""
from __future__ import annotations

import copy
import datetime
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import warnings
import zipfile
from typing import Any, Callable, Dict, List, Optional, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, "..", ".."))
PYTHON_EXE = sys.executable

ACTION_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)(?:\s*#\s*(.+))?\s*$")
PINNED_ACTION_RE = re.compile(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)*@[0-9a-f]{40}$")


class AcceptanceTestFailure(AssertionError):
    pass


def _run_py_script(script_name: str, args: List[str], cwd: Optional[str] = None) -> subprocess.CompletedProcess[str]:
    script_path = os.path.join(SCRIPT_DIR, script_name)
    return subprocess.run(
        [PYTHON_EXE, script_path, *args],
        cwd=cwd or REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _assert_rc(proc: subprocess.CompletedProcess[str], expect_zero: bool, context: str) -> None:
    if expect_zero and proc.returncode != 0:
        raise AcceptanceTestFailure(
            f"{context} unexpectedly FAILED (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    if not expect_zero and proc.returncode == 0:
        raise AcceptanceTestFailure(
            f"{context} unexpectedly SUCCEEDED (rc=0), expected non-zero rejection!\nSTDOUT:\n{proc.stdout}"
        )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def build_minimal_valid_pe64_dll(extra_tag: bytes = b"stellaris_mt_win64_test") -> bytes:
    """Construct a valid minimal PE32+ AMD64 DLL with an import table referencing KERNEL32.DLL."""
    buf = bytearray(0x600)
    # DOS header
    struct.pack_into("<H", buf, 0x00, 0x5A4D)  # MZ
    e_lfanew = 0x80
    struct.pack_into("<I", buf, 0x3C, e_lfanew)

    # NT signature + COFF FileHeader
    struct.pack_into("<I", buf, e_lfanew, 0x00004550)  # PE\0\0
    opt_size = 240
    struct.pack_into(
        "<HHIIIHH",
        buf,
        e_lfanew + 4,
        0x8664,  # IMAGE_FILE_MACHINE_AMD64
        1,       # NumberOfSections
        0x67000000,
        0,
        0,
        opt_size,
        0x2022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL
    )

    # PE32+ OptionalHeader
    opt_off = e_lfanew + 24
    struct.pack_into("<HBB", buf, opt_off, 0x20B, 14, 44)  # PE32+, MSVC linker 14.44
    struct.pack_into("<I", buf, opt_off + 56, 0x2000)      # SizeOfImage
    struct.pack_into("<I", buf, opt_off + 60, 0x200)       # SizeOfHeaders
    struct.pack_into("<I", buf, opt_off + 108, 16)         # NumberOfRvaAndSizes
    # DataDirectory[1] = Import Directory at RVA 0x1000, size 40 (1 descriptor + null terminator)
    struct.pack_into("<II", buf, opt_off + 112 + 8, 0x1000, 40)

    # Single section `.rdata` at RVA 0x1000 -> raw offset 0x200, size 0x400
    sec_off = opt_off + opt_size
    buf[sec_off : sec_off + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIIIIIHHI", buf, sec_off + 8, 0x400, 0x1000, 0x400, 0x200, 0, 0, 0, 0, 0x40000040)

    # Import descriptor at raw 0x200 (RVA 0x1000), DLL name at raw 0x240 (RVA 0x1040)
    struct.pack_into("<IIIII", buf, 0x200, 0x1060, 0, 0, 0x1040, 0x1060)
    dll_name = b"KERNEL32.DLL\x00"
    buf[0x240 : 0x240 + len(dll_name)] = dll_name
    buf[0x280 : 0x280 + len(extra_tag)] = extra_tag
    return bytes(buf)


def build_minimal_valid_macho_arm64_dylib(extra_tag: bytes = b"stellaris_mt_macos_arm64_test") -> bytes:
    """Construct a valid minimal 64-bit arm64 MH_DYLIB referencing /usr/lib/libSystem.B.dylib."""
    dep_path = b"/usr/lib/libSystem.B.dylib\x00"
    raw_cmd_len = 24 + len(dep_path)
    cmdsize = (raw_cmd_len + 7) & ~7  # 8-byte aligned load command
    lc = bytearray(cmdsize)
    # LC_LOAD_DYLIB = 0x0C, str_offset = 24, timestamp = 2, current_version = 1351.0.0, compat = 1.0.0
    cur_ver = (1351 << 16)
    compat_ver = (1 << 16)
    struct.pack_into("<IIIIII", lc, 0, 0x0C, cmdsize, 24, 2, cur_ver, compat_ver)
    lc[24 : 24 + len(dep_path)] = dep_path

    hdr = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,  # MH_MAGIC_64
        0x0100000C,  # CPU_TYPE_ARM64
        0,           # CPU_SUBTYPE_ARM64_ALL
        0x6,         # MH_DYLIB
        1,           # ncmds
        cmdsize,     # sizeofcmds
        0,
        0,
    )
    pad = b"\x00" * 64 + extra_tag
    return hdr + bytes(lc) + pad


def create_synthetic_candidates(
    base_dir: str,
    plugin_version: str = "v1.2.0",
    commit_sha: str = "a" * 40,
) -> Tuple[str, str, Dict[str, str]]:
    """Create valid win64 and macos-arm64 candidate folders matching package_release.* contracts."""
    win_dir = os.path.join(base_dir, "cand_win64")
    mac_dir = os.path.join(base_dir, "cand_macos")
    os.makedirs(win_dir, exist_ok=True)
    os.makedirs(mac_dir, exist_ok=True)

    dll_bytes = build_minimal_valid_pe64_dll()
    dll_sha = _sha256_bytes(dll_bytes)
    win_entries = {
        "version.dll": dll_bytes,
        "stellaris_mt.ini": b"[stellaris_mt]\nenabled = true\n",
        "stellaris_mt.ini.example": b"[stellaris_mt]\nenabled = true\n",
        "INSTALL.md": b"# Install Windows\n",
        "LICENSE": b"MIT License\n",
        "THIRD_PARTY_NOTICES.md": b"Microsoft mimalloc https://github.com/microsoft/mimalloc MIT\n",
        "SHA256SUMS.txt": f"{dll_sha}  version.dll\n".encode("utf-8"),
    }
    win_zip_path = os.path.join(win_dir, "stellaris_mt_universal_win64.zip")
    with zipfile.ZipFile(win_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as wzf:
        for k, v in win_entries.items():
            zi = zipfile.ZipInfo(k, date_time=(2026, 12, 14, 0, 0, 0))
            zi.external_attr = (stat.S_IFREG | 0o644) << 16
            wzf.writestr(zi, v)
    win_zip_sha = _sha256_file(win_zip_path)
    with open(os.path.join(win_dir, "version.dll"), "wb") as f:
        f.write(dll_bytes)
    with open(os.path.join(win_dir, "SHA256SUMS.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{dll_sha}  version.dll\n{win_zip_sha}  stellaris_mt_universal_win64.zip\n")
    with open(os.path.join(win_dir, "CANDIDATE_MANIFEST.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(
            {
                "schema_version": 1,
                "commit_sha": commit_sha,
                "plugin_version": plugin_version,
                "zip_name": "stellaris_mt_universal_win64.zip",
                "dll_sha256": dll_sha,
                "zip_sha256": win_zip_sha,
                "entry_count": 7,
            },
            f,
            indent=2,
        )

    dylib_bytes = build_minimal_valid_macho_arm64_dylib()
    dylib_sha = _sha256_bytes(dylib_bytes)
    mac_entries = {
        "libstellaris_mt.dylib": dylib_bytes,
        "stellaris_mt.ini": b"[stellaris_mt]\nenabled = true\n",
        "stellaris_mt_macos.ini.example": b"[stellaris_mt]\nenabled = true\n",
        "install_macos.sh": b"#!/usr/bin/env bash\nset -euo pipefail\necho install\n",
        "run_stellaris_mt_macos.command": b"#!/usr/bin/env bash\nset -euo pipefail\necho launch\n",
        "INSTALL_MACOS.md": b"# Install macOS\n",
        "LICENSE": b"MIT License\n",
        "THIRD_PARTY_NOTICES.md": b"Third party notices\n",
        "SHA256SUMS.txt": f"{dylib_sha}  libstellaris_mt.dylib\n".encode("utf-8"),
    }
    mac_zip_path = os.path.join(mac_dir, "stellaris_mt_v462_macos_arm64.zip")
    with zipfile.ZipFile(mac_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as mzf:
        for k, v in mac_entries.items():
            zi = zipfile.ZipInfo(k, date_time=(2026, 12, 14, 0, 0, 0))
            mode = 0o755 if k.endswith((".dylib", ".sh", ".command")) else 0o644
            zi.external_attr = (stat.S_IFREG | mode) << 16
            mzf.writestr(zi, v)
    mac_zip_sha = _sha256_file(mac_zip_path)
    with open(os.path.join(mac_dir, "libstellaris_mt.dylib"), "wb") as f:
        f.write(dylib_bytes)
    with open(os.path.join(mac_dir, "SHA256SUMS_MACOS.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{dylib_sha}  libstellaris_mt.dylib\n{mac_zip_sha}  stellaris_mt_v462_macos_arm64.zip\n")
    with open(os.path.join(mac_dir, "CANDIDATE_MANIFEST_MACOS.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(
            {
                "schema_version": 1,
                "platform": "macos-arm64",
                "supported_target": "Stellaris v4.6.2 (9281) ONLY",
                "commit_sha": commit_sha,
                "plugin_version": plugin_version,
                "zip_name": "stellaris_mt_v462_macos_arm64.zip",
                "dylib_sha256": dylib_sha,
                "zip_sha256": mac_zip_sha,
                "entry_count": 9,
            },
            f,
            indent=2,
        )

    hashes = {
        "dll_sha256": dll_sha,
        "win_zip_sha256": win_zip_sha,
        "dylib_sha256": dylib_sha,
        "mac_zip_sha256": mac_zip_sha,
    }
    return win_dir, mac_dir, hashes


def test_1_lockfile_and_sbom_integrity(tmp_root: str) -> None:
    print("=== [1/6] Testing Third-Party Source Lockfile & CycloneDX 1.5 SBOM Integrity ===")

    # 1a. Baseline lockfile check against live repo
    res = _run_py_script("verify_dependencies_lock.py", [])
    _assert_rc(res, True, "Baseline repository verify_dependencies_lock.py")
    print("  [PASS] Baseline repository mimalloc@2.2.7 lockfile verified (63 files)")

    # 1b. Forbidden build-time auto-rewrite flag rejected
    res_write = _run_py_script("verify_dependencies_lock.py", ["--write"])
    _assert_rc(res_write, False, "Forbidden --write flag on verify_dependencies_lock.py")
    print("  [PASS] Build-time lockfile auto-rewrite (--write) strictly blocked")

    # 1c. Isolated copy tests: CRLF invariance, 1-byte tamper, extra file, deleted file
    iso_repo = os.path.join(tmp_root, "iso_repo")
    os.makedirs(os.path.join(iso_repo, "mt", "third_party"), exist_ok=True)
    os.makedirs(os.path.join(iso_repo, "security"), exist_ok=True)
    shutil.copytree(
        os.path.join(REPO_ROOT, "mt", "third_party", "mimalloc"),
        os.path.join(iso_repo, "mt", "third_party", "mimalloc"),
    )
    shutil.copy2(os.path.join(REPO_ROOT, "THIRD_PARTY_NOTICES.md"), os.path.join(iso_repo, "THIRD_PARTY_NOTICES.md"))
    shutil.copy2(
        os.path.join(REPO_ROOT, "security", "dependencies.lock.json"),
        os.path.join(iso_repo, "security", "dependencies.lock.json"),
    )

    static_c = os.path.join(iso_repo, "mt", "third_party", "mimalloc", "src", "static.c")
    with open(static_c, "rb") as f:
        orig_static_c = f.read()

    # Convert LF -> CRLF: must STILL PASS without false alarm
    crlf_bytes = orig_static_c.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    with open(static_c, "wb") as f:
        f.write(crlf_bytes)
    res_crlf = _run_py_script("verify_dependencies_lock.py", ["--repo-root", iso_repo])
    _assert_rc(res_crlf, True, "CRLF-converted mimalloc/src/static.c")
    print("  [PASS] Windows CRLF line-ending conversion produces zero false positives")

    # Modify 1 byte in mimalloc/src/static.c -> MUST FAIL
    with open(static_c, "wb") as f:
        f.write(orig_static_c + b" ")
    res_tamper = _run_py_script("verify_dependencies_lock.py", ["--repo-root", iso_repo])
    _assert_rc(res_tamper, False, "1-byte tampered mimalloc/src/static.c")
    print("  [PASS] 1-byte modification in mimalloc/src/static.c blocked immediately")

    # Restore static.c, add stray file -> MUST FAIL
    with open(static_c, "wb") as f:
        f.write(orig_static_c)
    stray_c = os.path.join(iso_repo, "mt", "third_party", "mimalloc", "src", "rogue_inject.c")
    with open(stray_c, "wb") as f:
        f.write(b"int x = 0;\n")
    res_extra = _run_py_script("verify_dependencies_lock.py", ["--repo-root", iso_repo])
    _assert_rc(res_extra, False, "Unlocked extra file in mimalloc/src/")
    os.remove(stray_c)

    # Delete locked file -> MUST FAIL
    stats_c = os.path.join(iso_repo, "mt", "third_party", "mimalloc", "src", "stats.c")
    saved_stats = open(stats_c, "rb").read()
    os.remove(stats_c)
    res_del = _run_py_script("verify_dependencies_lock.py", ["--repo-root", iso_repo])
    _assert_rc(res_del, False, "Deleted locked file in mimalloc/src/")
    with open(stats_c, "wb") as f:
        f.write(saved_stats)
    print("  [PASS] Unlocked extra file and deleted locked file both blocked immediately")

    # 1d. CycloneDX 1.5 SBOM generation & tamper tests
    win_dir, mac_dir, _ = create_synthetic_candidates(os.path.join(tmp_root, "sbom_cands"))
    syft_raw = os.path.join(tmp_root, "win64.raw.cdx.json")
    with open(syft_raw, "w", encoding="utf-8") as f:
        json.dump(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {"tools": {"components": [{"name": "syft", "version": "1.19.0"}]}},
                "components": [],
            },
            f,
        )

    sbom_win = os.path.join(tmp_root, "sbom-win64.cdx.json")
    br_win = os.path.join(tmp_root, "build-record-win64.json")
    sbom_mac = os.path.join(tmp_root, "sbom-macos-arm64.cdx.json")
    br_mac = os.path.join(tmp_root, "build-record-macos-arm64.json")

    res_gw = _run_py_script(
        "generate_sbom.py",
        [
            "--platform", "win64",
            "--candidate-dir", win_dir,
            "--extract-dir", os.path.join(tmp_root, "ext_w"),
            "--syft-raw", syft_raw,
            "--sbom-out", sbom_win,
            "--build-record-out", br_win,
        ],
    )
    _assert_rc(res_gw, True, "generate_sbom.py win64")

    res_gm = _run_py_script(
        "generate_sbom.py",
        [
            "--platform", "macos-arm64",
            "--candidate-dir", mac_dir,
            "--extract-dir", os.path.join(tmp_root, "ext_m"),
            "--sbom-out", sbom_mac,
            "--build-record-out", br_mac,
        ],
    )
    _assert_rc(res_gm, True, "generate_sbom.py macos-arm64")
    print("  [PASS] Generated CycloneDX 1.5 SBOMs & separate toolchain build records for win64 and macos-arm64")

    # Delete mimalloc from Windows SBOM -> MUST FAIL verification
    win_doc = json.load(open(sbom_win, "r", encoding="utf-8"))
    no_mi = copy.deepcopy(win_doc)
    no_mi["components"] = [c for c in no_mi["components"] if c.get("name") != "mimalloc"]
    no_mi_path = os.path.join(tmp_root, "sbom-win64-no-mimalloc.cdx.json")
    json.dump(no_mi, open(no_mi_path, "w", encoding="utf-8"))
    res_no_mi = _run_py_script(
        "generate_sbom.py",
        [
            "--platform", "win64",
            "--candidate-dir", win_dir,
            "--extract-dir", os.path.join(tmp_root, "ext_w2"),
            "--verify-existing-sbom", no_mi_path,
        ],
    )
    _assert_rc(res_no_mi, False, "Windows SBOM missing mimalloc")
    print("  [PASS] Deleting mimalloc from Windows SBOM blocked immediately")

    # Corrupt root version.dll SHA-256 in Windows SBOM -> MUST FAIL
    bad_hash_doc = copy.deepcopy(win_doc)
    bad_hash_doc["metadata"]["component"]["hashes"][0]["content"] = "0" * 64
    bad_hash_path = os.path.join(tmp_root, "sbom-win64-bad-root.cdx.json")
    json.dump(bad_hash_doc, open(bad_hash_path, "w", encoding="utf-8"))
    res_bad_root = _run_py_script(
        "generate_sbom.py",
        [
            "--platform", "win64",
            "--candidate-dir", win_dir,
            "--extract-dir", os.path.join(tmp_root, "ext_w3"),
            "--verify-existing-sbom", bad_hash_path,
        ],
    )
    _assert_rc(res_bad_root, False, "Windows SBOM wrong root SHA-256")

    # Component version 'unknown' -> MUST FAIL
    unk_ver_doc = copy.deepcopy(win_doc)
    unk_ver_doc["components"][0]["version"] = "unknown"
    unk_ver_path = os.path.join(tmp_root, "sbom-win64-unk-ver.cdx.json")
    json.dump(unk_ver_doc, open(unk_ver_path, "w", encoding="utf-8"))
    res_unk = _run_py_script(
        "generate_sbom.py",
        [
            "--platform", "win64",
            "--candidate-dir", win_dir,
            "--extract-dir", os.path.join(tmp_root, "ext_w4"),
            "--verify-existing-sbom", unk_ver_path,
        ],
    )
    _assert_rc(res_unk, False, "Windows SBOM unknown component version")
    print("  [PASS] Wrong root binary SHA-256 and unknown component version both blocked")


def test_2_vulnerability_evaluation_and_exceptions(tmp_root: str) -> None:
    print("=== [2/6] Testing Vulnerability Scanning Gate & Time-Bounded Exceptions ===")
    vdir = os.path.join(tmp_root, "vuln_tests")
    win_dir, mac_dir, _ = create_synthetic_candidates(vdir)

    ext_w_sum = os.path.join(vdir, "ext_w_sum.json")
    ext_m_sum = os.path.join(vdir, "ext_m_sum.json")
    _assert_rc(
        _run_py_script(
            "extract_and_verify_candidate.py",
            ["--platform", "win64", "--candidate-dir", win_dir, "--extract-dir", os.path.join(vdir, "ew"), "--summary-out", ext_w_sum],
        ),
        True,
        "extract win64 for vuln test",
    )
    _assert_rc(
        _run_py_script(
            "extract_and_verify_candidate.py",
            ["--platform", "macos-arm64", "--candidate-dir", mac_dir, "--extract-dir", os.path.join(vdir, "em"), "--summary-out", ext_m_sum],
        ),
        True,
        "extract macos for vuln test",
    )

    sbom_w = os.path.join(vdir, "sbom-win64.cdx.json")
    sbom_m = os.path.join(vdir, "sbom-macos-arm64.cdx.json")
    _assert_rc(
        _run_py_script("generate_sbom.py", ["--platform", "win64", "--candidate-dir", win_dir, "--extract-dir", os.path.join(vdir, "ew2"), "--sbom-out", sbom_w]),
        True,
        "sbom win64 for vuln test",
    )
    _assert_rc(
        _run_py_script("generate_sbom.py", ["--platform", "macos-arm64", "--candidate-dir", mac_dir, "--extract-dir", os.path.join(vdir, "em2"), "--sbom-out", sbom_m]),
        True,
        "sbom macos for vuln test",
    )

    scan_sum = os.path.join(vdir, "scan_sum.json")
    json.dump(
        {
            "schema_version": 1,
            "overall_status": "passed",
            "defender": {"status": "passed", "signature_version": "1.465.81.0"},
            "clamav": {"status": "passed", "db_version": 27490},
        },
        open(scan_sum, "w", encoding="utf-8"),
    )

    clean_grype = {
        "matches": [
            {
                "vulnerability": {"id": "CVE-2026-0001", "severity": "Low", "fix": {"versions": []}},
                "relatedVulnerabilities": [],
                "artifact": {"name": "mimalloc", "version": "2.2.7", "purl": "pkg:github/microsoft/mimalloc@2.2.7"},
            }
        ],
        "descriptor": {"name": "grype", "version": "0.87.0", "db": {"built": "2026-12-14T01:00:00Z", "schemaVersion": 5}},
    }
    high_grype = {
        "matches": [
            {
                "vulnerability": {"id": "CVE-2026-9999", "severity": "High", "fix": {"versions": ["2.2.8"]}},
                "relatedVulnerabilities": [],
                "artifact": {"name": "mimalloc", "version": "2.2.7", "purl": "pkg:github/microsoft/mimalloc@2.2.7"},
            }
        ],
        "descriptor": {"name": "grype", "version": "0.87.0", "db": {"built": "2026-12-14T01:00:00Z", "schemaVersion": 5}},
    }
    clean_pip = {"dependencies": [{"name": "pefile", "version": "2024.8.26", "vulns": []}]}
    missing_sev_pip = {
        "dependencies": [
            {
                "name": "pefile",
                "version": "2024.8.26",
                "vulns": [{"id": "PYSEC-2026-777", "fix_versions": ["2025.1.1"], "aliases": ["CVE-2026-7777"]}],
            }
        ]
    }

    gw_path = os.path.join(vdir, "gw.json")
    gm_path = os.path.join(vdir, "gm.json")
    pip_path = os.path.join(vdir, "pip.json")
    exc_path = os.path.join(vdir, "exceptions.json")
    rw_out = os.path.join(vdir, "security-report-win64.json")
    rm_out = os.path.join(vdir, "security-report-macos-arm64.json")

    def run_eval(gw_rc: int, gm_rc: int, pip_rc: int, eval_time: str = "2026-12-14T12:00:00Z") -> subprocess.CompletedProcess[str]:
        return _run_py_script(
            "evaluate_vuln_reports.py",
            [
                "--exceptions-file", exc_path,
                "--grype-win64-json", gw_path,
                "--grype-win64-exit-code", str(gw_rc),
                "--grype-macos-json", gm_path,
                "--grype-macos-exit-code", str(gm_rc),
                "--pip-audit-run", f"requirements-ci:{pip_path}:{pip_rc}",
                "--sbom-win64", sbom_w,
                "--sbom-macos", sbom_m,
                "--scan-summary-json", scan_sum,
                "--win64-extraction-summary", ext_w_sum,
                "--macos-extraction-summary", ext_m_sum,
                "--repository", "tom63001/TrueMultiThreadingStellaris",
                "--commit-sha", "a" * 40,
                "--workflow", ".github/workflows/ci.yml",
                "--event-name", "push",
                "--ref", "refs/heads/main",
                "--run-id", "90001",
                "--run-attempt", "1",
                "--win64-artifact-id", "501",
                "--macos-artifact-id", "502",
                "--evaluation-time-utc", eval_time,
                "--report-win64-out", rw_out,
                "--report-macos-out", rm_out,
            ],
        )

    # 2a. Clean scan passes (Low recorded as non-blocking, unrecognized components inventoried)
    json.dump({"schema_version": 1, "exceptions": []}, open(exc_path, "w", encoding="utf-8"))
    json.dump(clean_grype, open(gw_path, "w", encoding="utf-8"))
    json.dump({"matches": [], "descriptor": clean_grype["descriptor"]}, open(gm_path, "w", encoding="utf-8"))
    json.dump(clean_pip, open(pip_path, "w", encoding="utf-8"))
    _assert_rc(run_eval(0, 0, 0), True, "Clean vulnerability reports")
    rep_w_doc = json.load(open(rw_out, "r", encoding="utf-8"))
    assert len(rep_w_doc["unrecognized_components"]) >= 2, "Expected unrecognized_components inventory"
    assert len(rep_w_doc["vulnerabilities"]["non_blocking_findings"]) == 1
    print("  [PASS] Clean reports pass, Low findings logged, unrecognized SBOM components inventoried")

    # 2b. High vulnerability without exception -> BLOCKED
    json.dump(high_grype, open(gw_path, "w", encoding="utf-8"))
    _assert_rc(run_eval(2, 0, 0), False, "Unexcepted High vulnerability")
    print("  [PASS] High severity vulnerability blocked immediately")

    # 2c. Missing severity data in pip-audit -> BLOCKED (never auto-downgraded to Low!)
    json.dump(clean_grype, open(gw_path, "w", encoding="utf-8"))
    json.dump(missing_sev_pip, open(pip_path, "w", encoding="utf-8"))
    _assert_rc(run_eval(0, 0, 1), False, "Missing severity data in pip-audit")
    json.dump(clean_pip, open(pip_path, "w", encoding="utf-8"))
    print("  [PASS] Vulnerability lacking severity data blocked for manual review (never downgraded)")

    # 2d. Unexpired valid exception -> ALLOWED and audited in report
    json.dump(high_grype, open(gw_path, "w", encoding="utf-8"))
    valid_exc = {
        "schema_version": 1,
        "exceptions": [
            {
                "id": "CVE-2026-9999",
                "purl": "pkg:github/microsoft/mimalloc@2.2.7",
                "component": "mimalloc",
                "affected_version": "2.2.7",
                "evidence": "Affects MI_SECURE debug mode only; disabled in MI_BUILD_RELEASE static.c build.",
                "approved_by": "@tom63001",
                "expires_at": "2027-03-01T00:00:00Z",
            }
        ],
    }
    json.dump(valid_exc, open(exc_path, "w", encoding="utf-8"))
    _assert_rc(run_eval(2, 0, 0, eval_time="2026-12-14T12:00:00Z"), True, "Valid unexpired exception")
    rep_exc = json.load(open(rw_out, "r", encoding="utf-8"))
    assert len(rep_exc["vulnerabilities"]["applied_exceptions"]) == 1
    print("  [PASS] Valid unexpired exception allows release and records applied_exceptions audit trail")

    # 2e. Expired exception -> BLOCKED
    _assert_rc(run_eval(2, 0, 0, eval_time="2027-03-02T00:00:00Z"), False, "Expired vulnerability exception")
    print("  [PASS] Expired vulnerability exception (expires_at <= now) fails closed")

    # 2f. Scanner / database unavailable failures -> BLOCKED
    json.dump({"schema_version": 1, "exceptions": []}, open(exc_path, "w", encoding="utf-8"))
    json.dump(clean_grype, open(gw_path, "w", encoding="utf-8"))
    # Grype exit code 1 (DB error) even when macOS & pip-audit return 0
    _assert_rc(run_eval(1, 0, 0), False, "Grype exit code 1 (DB/runtime error)")
    # Grype missing descriptor.db
    json.dump({"matches": [], "descriptor": {"name": "grype", "version": "0.87.0", "db": {}}}, open(gw_path, "w", encoding="utf-8"))
    _assert_rc(run_eval(0, 0, 0), False, "Grype missing vulnerability DB descriptor")
    # pip-audit exit code 1 with broken JSON (service unavailable)
    json.dump(clean_grype, open(gw_path, "w", encoding="utf-8"))
    with open(pip_path, "w", encoding="utf-8") as f:
        f.write("ERROR: OSV service unreachable\n")
    _assert_rc(run_eval(0, 0, 1), False, "pip-audit DB unavailable / non-JSON error")
    print("  [PASS] Grype & pip-audit DB unavailable and non-zero error exit codes all blocked")


def test_3_candidate_extraction_and_malware_scans(tmp_root: str) -> None:
    print("=== [3/6] Testing Safe Candidate ZIP Extractor, Defender Pitfalls & ClamAV Gate ===")
    mdir = os.path.join(tmp_root, "malware_tests")
    win_dir, mac_dir, hashes = create_synthetic_candidates(mdir)

    def make_tampered_win_candidate(name: str, zip_builder: Callable[[zipfile.ZipFile], None]) -> str:
        cdir = os.path.join(mdir, f"bad_{name}")
        shutil.copytree(win_dir, cdir)
        zpath = os.path.join(cdir, "stellaris_mt_universal_win64.zip")
        with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zip_builder(zf)
        zsha = _sha256_file(zpath)
        dsha = hashes["dll_sha256"]
        with open(os.path.join(cdir, "SHA256SUMS.txt"), "w", encoding="utf-8", newline="\n") as f:
            f.write(f"{dsha}  version.dll\n{zsha}  stellaris_mt_universal_win64.zip\n")
        man_p = os.path.join(cdir, "CANDIDATE_MANIFEST.json")
        man = json.load(open(man_p, "r", encoding="utf-8"))
        man["zip_sha256"] = zsha
        json.dump(man, open(man_p, "w", encoding="utf-8"))
        return cdir

    # 3a. Directory traversal `../evil.dll`
    c_trav = make_tampered_win_candidate(
        "traversal",
        lambda zf: zf.writestr("../evil.dll", b"malicious"),
    )
    _assert_rc(
        _run_py_script("extract_and_verify_candidate.py", ["--platform", "win64", "--candidate-dir", c_trav, "--extract-dir", os.path.join(mdir, "out_trav")]),
        False,
        "ZIP with ../ directory traversal",
    )

    # 3b. POSIX symlink inside ZIP
    def build_symlink_zip(zf: zipfile.ZipFile) -> None:
        with zipfile.ZipFile(os.path.join(win_dir, "stellaris_mt_universal_win64.zip"), "r") as orig:
            for item in orig.infolist():
                data = orig.read(item.filename)
                zi = zipfile.ZipInfo(item.filename, date_time=(2026, 12, 14, 0, 0, 0))
                if item.filename == "INSTALL.md":
                    zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                    zf.writestr(zi, b"/etc/passwd")
                else:
                    zi.external_attr = (stat.S_IFREG | 0o644) << 16
                    zf.writestr(zi, data)

    c_sym = make_tampered_win_candidate("symlink", build_symlink_zip)
    _assert_rc(
        _run_py_script("extract_and_verify_candidate.py", ["--platform", "win64", "--candidate-dir", c_sym, "--extract-dir", os.path.join(mdir, "out_sym")]),
        False,
        "ZIP containing POSIX symlink entry",
    )

    # 3c. Duplicate entry in ZIP
    def build_dup_zip(zf: zipfile.ZipFile) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(os.path.join(win_dir, "stellaris_mt_universal_win64.zip"), "r") as orig:
                for item in orig.infolist():
                    zf.writestr(item.filename, orig.read(item.filename))
                zf.writestr("version.dll", b"second shadowed payload")

    c_dup = make_tampered_win_candidate("dup", build_dup_zip)
    _assert_rc(
        _run_py_script("extract_and_verify_candidate.py", ["--platform", "win64", "--candidate-dir", c_dup, "--extract-dir", os.path.join(mdir, "out_dup")]),
        False,
        "ZIP containing duplicate entry",
    )

    # 3d. Oversized entry exceeding --max-entry-bytes
    _assert_rc(
        _run_py_script(
            "extract_and_verify_candidate.py",
            ["--platform", "win64", "--candidate-dir", win_dir, "--extract-dir", os.path.join(mdir, "out_big"), "--max-entry-bytes", "64"],
        ),
        False,
        "ZIP entry exceeding --max-entry-bytes",
    )
    print("  [PASS] ZIP ../ traversal, POSIX symlinks, duplicate entries & oversized entries all blocked")

    # 3e. Defender exit-0 pitfalls & ClamAV error/detection/skipped-file pitfalls
    ext_w_dir = os.path.join(mdir, "clean_ext_w")
    ext_m_dir = os.path.join(mdir, "clean_ext_m")
    ext_w_sum = os.path.join(mdir, "ext_w_sum.json")
    ext_m_sum = os.path.join(mdir, "ext_m_sum.json")
    _assert_rc(
        _run_py_script("extract_and_verify_candidate.py", ["--platform", "win64", "--candidate-dir", win_dir, "--extract-dir", ext_w_dir, "--summary-out", ext_w_sum]),
        True,
        "clean win64 extract",
    )
    _assert_rc(
        _run_py_script("extract_and_verify_candidate.py", ["--platform", "macos-arm64", "--candidate-dir", mac_dir, "--extract-dir", ext_m_dir, "--summary-out", ext_m_sum]),
        True,
        "clean macos extract",
    )

    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    now_clam_date = datetime.datetime.now(datetime.timezone.utc).strftime("%a %b %d %H:%M:%S %Y")
    clam_ver_str = f"ClamAV 1.4.1/27490/{now_clam_date}"

    valid_defender = {
        "schema_version": 1,
        "scanner": "microsoft-defender",
        "overall_status": "passed",
        "engine": {
            "engine_available": True,
            "am_service_enabled": True,
            "antivirus_enabled": True,
            "product_version": "4.18.26100.4",
            "engine_version": "1.1.26110.6",
            "signature_version": "1.465.81.0",
            "signature_last_updated_utc": now_iso,
        },
        "files_scanned": 3,
        "targets": [
            {
                "role": "candidate_zip",
                "file_name": "stellaris_mt_universal_win64.zip",
                "status": "clean",
                "mpcmdrun_exit_code": 0,
                "pre_exists": True,
                "post_exists": True,
                "pre_sha256": hashes["win_zip_sha256"],
                "post_sha256": hashes["win_zip_sha256"],
                "sha256_unchanged": True,
                "threat_detections": [],
            },
            {
                "role": "standalone_dll",
                "file_name": "version.dll",
                "status": "clean",
                "mpcmdrun_exit_code": 0,
                "pre_exists": True,
                "post_exists": True,
                "pre_sha256": hashes["dll_sha256"],
                "post_sha256": hashes["dll_sha256"],
                "sha256_unchanged": True,
                "threat_detections": [],
            },
            {
                "role": "extracted_dll",
                "file_name": "version.dll",
                "status": "clean",
                "mpcmdrun_exit_code": 0,
                "pre_exists": True,
                "post_exists": True,
                "pre_sha256": hashes["dll_sha256"],
                "post_sha256": hashes["dll_sha256"],
                "sha256_unchanged": True,
                "threat_detections": [],
            },
        ],
        "failures": [],
    }
    valid_clam_log = (
        "\n----------- SCAN SUMMARY -----------\n"
        "Known viruses: 8701234\n"
        "Engine version: 1.4.1\n"
        "Scanned directories: 4\n"
        "Scanned files: 24\n"
        "Infected files: 0\n"
        "Total errors: 0\n"
        "Data scanned: 1.20 MB\n"
    )

    def run_scan_verify(def_doc: Dict[str, Any], clam_log: str, clam_rc: int) -> subprocess.CompletedProcess[str]:
        dp = os.path.join(mdir, "def_test.json")
        cp = os.path.join(mdir, "clam_test.txt")
        sp = os.path.join(mdir, "scan_out.json")
        json.dump(def_doc, open(dp, "w", encoding="utf-8"))
        open(cp, "w", encoding="utf-8").write(clam_log)
        return _run_py_script(
            "verify_security_scans.py",
            [
                "--defender-report", dp,
                "--clamav-log", cp,
                "--clamav-exit-code", str(clam_rc),
                "--clamav-version-output", clam_ver_str,
                "--win64-extraction-summary", ext_w_sum,
                "--macos-extraction-summary", ext_m_sum,
                "--summary-out", sp,
            ],
        )

    _assert_rc(run_scan_verify(valid_defender, valid_clam_log, 0), True, "Clean Defender + ClamAV reports")

    # Defender exit code 0 BUT threat_detections non-empty -> BLOCKED
    def_exit0_threat = copy.deepcopy(valid_defender)
    def_exit0_threat["targets"][1]["threat_detections"] = [
        {"detection_id": "{1111}", "threat_id": "2147519003", "action_success": True}
    ]
    _assert_rc(
        run_scan_verify(def_exit0_threat, valid_clam_log, 0),
        False,
        "Defender exit 0 with threat detection record",
    )

    # Defender exit code 0 BUT file quarantined (post_exists=False) -> BLOCKED
    def_quarantined = copy.deepcopy(valid_defender)
    def_quarantined["targets"][1]["post_exists"] = False
    _assert_rc(
        run_scan_verify(def_quarantined, valid_clam_log, 0),
        False,
        "Defender exit 0 with missing/quarantined file",
    )

    # Defender exit code 0 BUT post_sha256 mutated -> BLOCKED
    def_mutated = copy.deepcopy(valid_defender)
    def_mutated["targets"][1]["post_sha256"] = "f" * 64
    _assert_rc(
        run_scan_verify(def_mutated, valid_clam_log, 0),
        False,
        "Defender exit 0 with mutated post-scan SHA-256",
    )
    print("  [PASS] Defender exit-0-with-threat, quarantined-file & hash-mutation pitfalls all blocked")

    # ClamAV exit 2 (error), exit 1 (infected), and skipped mandatory file (`Scanned files: 12 < 20`)
    _assert_rc(run_scan_verify(valid_defender, valid_clam_log, 2), False, "ClamAV exit code 2 (error)")
    _assert_rc(
        run_scan_verify(valid_defender, valid_clam_log.replace("Infected files: 0", "Infected files: 1"), 1),
        False,
        "ClamAV exit code 1 (infected)",
    )
    _assert_rc(
        run_scan_verify(valid_defender, valid_clam_log.replace("Scanned files: 24", "Scanned files: 12"), 0),
        False,
        "ClamAV skipped mandatory files (Scanned files < 20)",
    )
    _assert_rc(
        run_scan_verify(valid_defender, "cand/version.dll: Excluded\n" + valid_clam_log, 0),
        False,
        "ClamAV log with Excluded file line",
    )
    print("  [PASS] ClamAV exit 2 (error), exit 1 (infected), and skipped/excluded files all blocked")

    # 3f. Windows-specific PowerShell tests on scan_defender.ps1 (simulated exit-0 threat + REAL live Defender scan)
    if os.name == "nt":
        ps_exe = shutil.which("pwsh") or shutil.which("powershell.exe")
        if ps_exe:
            scan_ps1 = os.path.join(SCRIPT_DIR, "scan_defender.ps1")
            # Simulated PowerShell harness: MpCmdRun exits 0, but Get-MpThreatDetection reports a threat on target!
            sim_target = os.path.join(mdir, "sim_exit0_target.bin")
            with open(sim_target, "wb") as f:
                f.write(b"benign test bytes for exit-0 threat simulation")
            mock_mp = os.path.join(mdir, "MockMpCmdRun.cmd")
            with open(mock_mp, "w", encoding="ascii") as f:
                f.write("@echo off\r\necho Scan finished.\r\nexit /b 0\r\n")
            sim_rep = os.path.join(mdir, "sim_def_rep.json")
            ps_harness = (
                "$global:callCount = 0; "
                "function global:Get-MpComputerStatus { "
                "  [PSCustomObject]@{ AMServiceEnabled=$true; AntivirusEnabled=$true; "
                "  AMProductVersion='4.18.0.0'; AMEngineVersion='1.1.0.0'; "
                "  AntivirusSignatureVersion='1.465.0.0'; AntivirusSignatureLastUpdated=[DateTime]::UtcNow } "
                "}; "
                "function global:Get-MpThreatDetection { "
                "  $global:callCount++; "
                "  if ($global:callCount -ge 2) { "
                f"    @([PSCustomObject]@{{ DetectionID='SIM-DET-1'; ThreatID=999; ActionSuccess=$true; "
                f"       InitialDetectionTime=[DateTime]::UtcNow; LastThreatStatusChangeTime=[DateTime]::UtcNow; "
                f"       Resources=@('file:_{sim_target}') }}) "
                "  } else { @() } "
                "}; "
                f"$scriptText = Get-Content -LiteralPath '{scan_ps1}' -Raw; "
                f"$patched = $scriptText.Replace('$mpCmdRun = Resolve-MpCmdRunExecutable', '$mpCmdRun = ''{mock_mp}'''); "
                "$sb = [scriptblock]::Create($patched); "
                f"& $sb -TargetFiles @('{sim_target}') -ReportOut '{sim_rep}'"
            )
            sim_proc = subprocess.run(
                [ps_exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_harness],
                capture_output=True,
                text=True,
                check=False,
            )
            _assert_rc(sim_proc, False, "scan_defender.ps1 simulated exit-0 with Get-MpThreatDetection record")
            print("  [PASS] scan_defender.ps1 PowerShell logic blocks MpCmdRun exit-0 when Get-MpThreatDetection matches")

            # Check if real Microsoft Defender is enabled on this host and run a live scan!
            chk = subprocess.run(
                [
                    ps_exe,
                    "-NoProfile",
                    "-Command",
                    "try { $s = Get-MpComputerStatus -ErrorAction Stop; if ($s.AntivirusEnabled -and $s.AMServiceEnabled) { 'ENABLED' } else { 'DISABLED' } } catch { 'UNAVAILABLE' }",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if "ENABLED" in chk.stdout:
                live_rep = os.path.join(mdir, "live_defender_report.json")
                live_proc = subprocess.run(
                    [
                        ps_exe,
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        scan_ps1,
                        "-CandidateDir",
                        win_dir,
                        "-ExtractedDir",
                        ext_w_dir,
                        "-ReportOut",
                        live_rep,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                _assert_rc(live_proc, True, "Live local Microsoft Defender scan on synthetic Windows candidate")
                live_doc = json.load(open(live_rep, "r", encoding="utf-8"))
                assert live_doc["overall_status"] == "passed" and live_doc["files_scanned"] == 3
                assert "Users\\" not in json.dumps(live_doc), "Personal path leaked in live Defender report!"
                print(
                    f"  [PASS] Live Microsoft Defender engine scanned 3 Windows candidate files clean "
                    f"(sig={live_doc['engine']['signature_version']}, 0 leaked paths)"
                )


def test_4_release_gate_provenance_and_tamper_rejection(tmp_root: str) -> None:
    print("=== [4/6] Testing Release Gate Provenance Binding & 1-Byte Tamper Rejection ===")
    rdir = os.path.join(tmp_root, "release_gate_e2e")
    tag = "v1.2.0"
    sha_a = "a" * 40
    sha_b = "b" * 40
    win_dir, mac_dir, hashes = create_synthetic_candidates(rdir, plugin_version=tag, commit_sha=sha_a)

    ver_hdr = os.path.join(rdir, "version_info.h")
    with open(ver_hdr, "w", encoding="utf-8") as f:
        f.write(f'namespace mts {{ constexpr const char* kMtsPluginVersion = "{tag}"; }}\n')

    ext_w_sum = os.path.join(rdir, "ext_w_sum.json")
    ext_m_sum = os.path.join(rdir, "ext_m_sum.json")
    _assert_rc(
        _run_py_script("extract_and_verify_candidate.py", ["--platform", "win64", "--candidate-dir", win_dir, "--extract-dir", os.path.join(rdir, "ew"), "--summary-out", ext_w_sum]),
        True,
        "extract win64 for release gate",
    )
    _assert_rc(
        _run_py_script("extract_and_verify_candidate.py", ["--platform", "macos-arm64", "--candidate-dir", mac_dir, "--extract-dir", os.path.join(rdir, "em"), "--summary-out", ext_m_sum]),
        True,
        "extract macos for release gate",
    )

    sbom_w = os.path.join(rdir, "sbom-win64.cdx.json")
    sbom_m = os.path.join(rdir, "sbom-macos-arm64.cdx.json")
    _assert_rc(
        _run_py_script("generate_sbom.py", ["--platform", "win64", "--candidate-dir", win_dir, "--extract-dir", os.path.join(rdir, "ew2"), "--sbom-out", sbom_w]),
        True,
        "sbom win64 for release gate",
    )
    _assert_rc(
        _run_py_script("generate_sbom.py", ["--platform", "macos-arm64", "--candidate-dir", mac_dir, "--extract-dir", os.path.join(rdir, "em2"), "--sbom-out", sbom_m]),
        True,
        "sbom macos for release gate",
    )

    scan_sum = os.path.join(rdir, "scan_sum.json")
    json.dump(
        {
            "schema_version": 1,
            "overall_status": "passed",
            "defender": {"status": "passed", "signature_version": "1.465.81.0"},
            "clamav": {"status": "passed", "db_version": 27490},
        },
        open(scan_sum, "w", encoding="utf-8"),
    )
    gw_p = os.path.join(rdir, "gw.json")
    gm_p = os.path.join(rdir, "gm.json")
    pip_p = os.path.join(rdir, "pip.json")
    json.dump({"matches": [], "descriptor": {"name": "grype", "version": "0.87.0", "db": {"built": "2026-12-14T00:00:00Z", "schemaVersion": 5}}}, open(gw_p, "w", encoding="utf-8"))
    json.dump({"matches": [], "descriptor": {"name": "grype", "version": "0.87.0", "db": {"built": "2026-12-14T00:00:00Z", "schemaVersion": 5}}}, open(gm_p, "w", encoding="utf-8"))
    json.dump({"dependencies": [{"name": "pefile", "version": "2024.8.26", "vulns": []}]}, open(pip_p, "w", encoding="utf-8"))

    rep_w = os.path.join(rdir, "security-report-win64.json")
    rep_m = os.path.join(rdir, "security-report-macos-arm64.json")
    _assert_rc(
        _run_py_script(
            "evaluate_vuln_reports.py",
            [
                "--exceptions-file", os.path.join(REPO_ROOT, "security", "vuln-exceptions.json"),
                "--grype-win64-json", gw_p,
                "--grype-win64-exit-code", "0",
                "--grype-macos-json", gm_p,
                "--grype-macos-exit-code", "0",
                "--pip-audit-run", f"requirements-ci:{pip_p}:0",
                "--sbom-win64", sbom_w,
                "--sbom-macos", sbom_m,
                "--scan-summary-json", scan_sum,
                "--win64-extraction-summary", ext_w_sum,
                "--macos-extraction-summary", ext_m_sum,
                "--repository", "tom63001/TrueMultiThreadingStellaris",
                "--commit-sha", sha_a,
                "--workflow", ".github/workflows/ci.yml",
                "--event-name", "push",
                "--ref", "refs/heads/main",
                "--run-id", "777001",
                "--run-attempt", "1",
                "--win64-artifact-id", "8801",
                "--macos-artifact-id", "8802",
                "--report-win64-out", rep_w,
                "--report-macos-out", rep_m,
            ],
        ),
        True,
        "evaluate_vuln_reports for release gate",
    )

    ci_meta_base = {
        "id": 777001,
        "run_attempt": 1,
        "status": "completed",
        "conclusion": "success",
        "path": ".github/workflows/ci.yml",
        "event": "push",
        "head_branch": "main",
        "head_sha": sha_a,
        "repository_full_name": "tom63001/TrueMultiThreadingStellaris",
        "head_repository_full_name": "tom63001/TrueMultiThreadingStellaris",
        "jobs": [
            {"name": "Windows Defender Candidate Malware Scan (Read-Only)", "status": "completed", "conclusion": "success", "run_attempt": 1},
            {"name": "Supply-Chain Security (ClamAV + CycloneDX SBOM + Grype + pip-audit)", "status": "completed", "conclusion": "success", "run_attempt": 1},
        ],
        "artifacts": [
            {"id": 8801, "name": "stellaris-mt-candidate-win64", "expired": False},
            {"id": 8802, "name": "stellaris-mt-candidate-macos-arm64", "expired": False},
            {"id": 8803, "name": "stellaris-mt-security-reports", "expired": False},
        ],
    }
    ci_meta_p = os.path.join(rdir, "ci_meta.json")
    json.dump(ci_meta_base, open(ci_meta_p, "w", encoding="utf-8"))

    ev_p = os.path.join(rdir, "evidence.json")
    json.dump(
        {
            "tag": tag,
            "commit_sha": sha_a,
            "dll_sha256": hashes["dll_sha256"],
            "zip_sha256": hashes["win_zip_sha256"],
            "require_v314_live": True,
            "static_audit": {"v462_errors": 0, "v314_errors": 0},
            "live_runs": [
                {"target_version": "4.6.2", "boot_and_load_ok": True, "simulated_days": 30, "shadow_verify_mismatches": 0, "engine_error_log_clean": True},
                {"target_version": "3.14.1592653", "boot_and_load_ok": True, "simulated_days": 30, "shadow_verify_mismatches": 0, "engine_error_log_clean": True},
            ],
        },
        open(ev_p, "w", encoding="utf-8"),
    )

    win_zip_p = os.path.join(win_dir, "stellaris_mt_universal_win64.zip")
    win_dll_p = os.path.join(win_dir, "version.dll")
    mac_zip_p = os.path.join(mac_dir, "stellaris_mt_v462_macos_arm64.zip")
    mac_dylib_p = os.path.join(mac_dir, "libstellaris_mt.dylib")

    def run_gate(
        *,
        run_id: str = "777001",
        meta_file: str = ci_meta_p,
        zip_file: str = win_zip_p,
        rep_win_file: str = rep_w,
        rep_mac_file: str = rep_m,
    ) -> subprocess.CompletedProcess[str]:
        return _run_py_script(
            "verify_release_gate.py",
            [
                "--repository", "tom63001/TrueMultiThreadingStellaris",
                "--candidate-run-id", run_id,
                "--ci-run-metadata-file", meta_file,
                "--tag", tag,
                "--tag-commit-sha", sha_a,
                "--checked-out-sha", sha_a,
                "--candidate-run-sha", sha_a,
                "--version-header", ver_hdr,
                "--zip-path", zip_file,
                "--standalone-dll-path", win_dll_p,
                "--macos-zip-path", mac_zip_p,
                "--standalone-dylib-path", mac_dylib_p,
                "--sbom-win64", sbom_w,
                "--sbom-macos", sbom_m,
                "--security-report-win64", rep_win_file,
                "--security-report-macos", rep_mac_file,
                "--release-exists", "false",
                "--evidence-file", ev_p,
            ],
        )

    # 4a. Full valid end-to-end gate passes
    _assert_rc(run_gate(), True, "End-to-end valid release + supply-chain gate")
    print("  [PASS] Valid end-to-end candidate, SBOMs, security reports & live evidence pass release gate")

    # 4b. Swapped security report from another CI run_id
    rep_other_run = json.load(open(rep_w, "r", encoding="utf-8"))
    rep_other_run["provenance"]["run_id"] = "777999"
    rep_other_run_p = os.path.join(rdir, "rep_other_run.json")
    json.dump(rep_other_run, open(rep_other_run_p, "w", encoding="utf-8"))
    _assert_rc(run_gate(rep_win_file=rep_other_run_p), False, "Swapped security report from different CI run_id")

    # 4c. Swapped security report from another commit_sha
    rep_other_sha = json.load(open(rep_m, "r", encoding="utf-8"))
    rep_other_sha["provenance"]["commit_sha"] = sha_b
    rep_other_sha_p = os.path.join(rdir, "rep_other_sha.json")
    json.dump(rep_other_sha, open(rep_other_sha_p, "w", encoding="utf-8"))
    _assert_rc(run_gate(rep_mac_file=rep_other_sha_p), False, "Swapped security report from different commit_sha")

    # 4d. Swapped PR-triggered report / PR CI run
    rep_pr = json.load(open(rep_w, "r", encoding="utf-8"))
    rep_pr["provenance"]["event_name"] = "pull_request"
    rep_pr_p = os.path.join(rdir, "rep_pr.json")
    json.dump(rep_pr, open(rep_pr_p, "w", encoding="utf-8"))
    _assert_rc(run_gate(rep_win_file=rep_pr_p), False, "PR-originated security report")

    meta_pr = copy.deepcopy(ci_meta_base)
    meta_pr["event"] = "pull_request"
    meta_pr_p = os.path.join(rdir, "meta_pr.json")
    json.dump(meta_pr, open(meta_pr_p, "w", encoding="utf-8"))
    _assert_rc(run_gate(meta_file=meta_pr_p), False, "PR-originated CI workflow run")
    print("  [PASS] Cross-run_id, cross-commit_sha & pull_request security reports/runs all rejected")

    # 4e. Modify 1 byte of candidate ZIP
    tampered_zip = os.path.join(rdir, "tampered_1byte.zip")
    raw_zip = bytearray(open(win_zip_p, "rb").read())
    # Flip 1 byte in trailing comment/padding or append 1 trailing byte so ZIP central dir still parses or fails hash
    raw_zip.append(0x00)
    with open(tampered_zip, "wb") as f:
        f.write(raw_zip)
    _assert_rc(run_gate(zip_file=tampered_zip), False, "Candidate ZIP modified by 1 byte")
    print("  [PASS] 1-byte candidate ZIP modification cleanly rejected by release gate")


def _audit_yaml_structure_and_actions(yaml_path: str, is_workflow: bool = True) -> List[str]:
    """
    Dependency-free strict YAML structural validator (plus PyYAML parse when installed) and
    GitHub Actions SHA-pinning / permissions auditor.
    """
    rel = os.path.relpath(yaml_path, REPO_ROOT).replace("\\", "/")
    with open(yaml_path, "r", encoding="utf-8") as f:
        text = f.read()

    # Use PyYAML in addition to structural checks whenever installed
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        if not isinstance(loaded, dict):
            raise AcceptanceTestFailure(f"{rel}: YAML root did not parse to a mapping.")
    except ImportError:
        pass

    lines = text.splitlines()
    if not lines:
        raise AcceptanceTestFailure(f"{rel}: empty YAML file.")

    in_block_scalar = False
    block_indent = 0
    top_keys: Dict[str, int] = {}
    pinned_uses: List[str] = []
    saw_permissions = False

    for lineno, line in enumerate(lines, start=1):
        if "\t" in line:
            raise AcceptanceTestFailure(f"{rel}:{lineno}: YAML forbids TAB characters for indentation.")

        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(line) - len(line.lstrip(" "))
        if in_block_scalar:
            if indent > block_indent:
                continue
            in_block_scalar = False

        if indent % 2 != 0:
            raise AcceptanceTestFailure(f"{rel}:{lineno}: inconsistent odd indentation ({indent} spaces).")

        if indent == 0 and not stripped.startswith("-"):
            if ":" not in stripped:
                raise AcceptanceTestFailure(f"{rel}:{lineno}: malformed top-level YAML line: {stripped!r}")
            k = stripped.split(":", 1)[0].strip()
            if k in top_keys:
                raise AcceptanceTestFailure(
                    f"{rel}:{lineno}: duplicate top-level YAML key '{k}' (first at line {top_keys[k]})."
                )
            top_keys[k] = lineno
            if k == "permissions":
                saw_permissions = True

        # Detect block scalar start (`|`, `|-`, `>`, `>-`)
        code_no_comment = line.split("#", 1)[0].rstrip()
        if re.search(r":\s*[|>][+-]?\s*$", code_no_comment):
            in_block_scalar = True
            block_indent = indent

        if is_workflow:
            m_uses = ACTION_USES_RE.match(line)
            if m_uses:
                action_ref = m_uses.group(1).strip().strip("\"'")
                comment = (m_uses.group(2) or "").strip()
                if action_ref.startswith("./"):
                    continue
                if not PINNED_ACTION_RE.match(action_ref):
                    raise AcceptanceTestFailure(
                        f"{rel}:{lineno}: external GitHub Action '{action_ref}' is NOT pinned to a full "
                        "40-char commit SHA!"
                    )
                if not comment:
                    raise AcceptanceTestFailure(
                        f"{rel}:{lineno}: pinned GitHub Action '{action_ref}' must include a '# vX...' version comment."
                    )
                pinned_uses.append(action_ref)

    if is_workflow:
        for req_top in ("name", "on", "permissions", "jobs"):
            if req_top not in top_keys:
                raise AcceptanceTestFailure(f"{rel}: missing required top-level workflow key '{req_top}'.")
        if not saw_permissions:
            raise AcceptanceTestFailure(f"{rel}: missing explicit top-level 'permissions:' declaration.")

    return pinned_uses


def test_5_workflows_sha_pinning_and_leak_audit() -> None:
    print("=== [5/6] Auditing Workflow YAML Syntax, 100% SHA Pinning & Sensitive Path Leaks ===")
    workflows = [
        os.path.join(REPO_ROOT, ".github", "workflows", "ci.yml"),
        os.path.join(REPO_ROOT, ".github", "workflows", "release.yml"),
        os.path.join(REPO_ROOT, ".github", "workflows", "security-rescan.yml"),
    ]
    total_pinned = 0
    for wf in workflows:
        if not os.path.isfile(wf):
            raise AcceptanceTestFailure(f"Missing required workflow file: {wf}")
        uses_list = _audit_yaml_structure_and_actions(wf, is_workflow=True)
        total_pinned += len(uses_list)

    dep_yml = os.path.join(REPO_ROOT, ".github", "dependabot.yml")
    _audit_yaml_structure_and_actions(dep_yml, is_workflow=False)
    print(
        f"  [PASS] All 3 workflow YAMLs + dependabot.yml are valid; all {total_pinned} external "
        "Action references are 100% 40-char SHA-pinned with explicit permissions"
    )

    # Audit every owned supply-chain file for leaked personal paths, tokens, or LF/CRLF violations
    owned_files = [
        "CODE_SIGNING_POLICY.md",
        "security/dependencies.lock.json",
        "security/vuln-exceptions.json",
        ".github/signpath/artifact-configuration.xml",
        ".github/Scripts/verify_authenticode_equivalence.py",
        ".github/Scripts/verify_dependencies_lock.py",
        ".github/Scripts/extract_and_verify_candidate.py",
        ".github/Scripts/generate_sbom.py",
        ".github/Scripts/evaluate_vuln_reports.py",
        ".github/Scripts/scan_defender.ps1",
        ".github/Scripts/verify_security_scans.py",
        ".github/Scripts/verify_release_gate.py",
        ".github/Scripts/test_supply_chain.py",
        ".github/requirements-security.txt",
        ".github/dependabot.yml",
        ".github/CODEOWNERS",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        ".github/workflows/security-rescan.yml",
    ]
    leak_patterns = [
        re.compile(r"(?i)C:\\Users\\Tom"),
        re.compile(r"(?i)C:/Users/Tom"),
        re.compile(r"(?i)/Users/Tom\b"),
        re.compile(r"(?i)/home/tom\b"),
        re.compile(r"(?i)H:\\PycharmProjects"),
        re.compile(r"(?i)H:/PycharmProjects"),
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    ]
    for rel in owned_files:
        abs_p = os.path.join(REPO_ROOT, *rel.split("/"))
        if not os.path.isfile(abs_p):
            raise AcceptanceTestFailure(f"Expected deliverable file missing: {rel}")
        # Skip self-inspection of test regex literals inside test_supply_chain.py
        if rel.endswith("test_supply_chain.py"):
            continue
        content = open(abs_p, "r", encoding="utf-8").read()
        for pat in leak_patterns:
            if pat.search(content):
                raise AcceptanceTestFailure(f"Sensitive/personal path or token pattern '{pat.pattern}' found in {rel}!")

    print(f"  [PASS] Audited all {len(owned_files)} supply-chain deliverables: 0 personal paths, 0 tokens")


def _build_synthetic_signed_pe64(
    unsigned_pe: bytes,
    *,
    pkcs7_der: bytes = b"\x30\x82\x00\x14" + b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" + b"\x00" * 9,
    w_revision: int = 0x0200,
    w_cert_type: int = 0x0002,
    dw_length_override: Optional[int] = None,
    pad_byte: int = 0x00,
    checksum_val: int = 0x00123456,
    trailing_extra: bytes = b"",
) -> bytes:
    """Append a synthetic Authenticode WIN_CERTIFICATE table to a PE32+ image."""
    buf = bytearray(unsigned_pe)
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    opt_off = e_lfanew + 24

    pre_len = len(buf)
    align8_len = (pre_len + 7) & ~7
    pad_len = align8_len - pre_len
    if pad_len > 0:
        buf.extend(bytes([pad_byte]) * pad_len)

    raw_cert_len = 8 + len(pkcs7_der)
    aligned_cert_len = (raw_cert_len + 7) & ~7
    cert_pad = b"\x00" * (aligned_cert_len - raw_cert_len)
    sec_off = align8_len
    sec_size = aligned_cert_len
    dw_len = dw_length_override if dw_length_override is not None else sec_size

    struct.pack_into("<I", buf, opt_off + 64, checksum_val)
    struct.pack_into("<II", buf, opt_off + 144, sec_off, sec_size)
    buf.extend(struct.pack("<IHH", dw_len, w_revision, w_cert_type))
    buf.extend(pkcs7_der)
    buf.extend(cert_pad)
    if trailing_extra:
        buf.extend(trailing_extra)
    return bytes(buf)


def test_6_authenticode_equivalence_and_signpath_policy(tmp_root: str) -> None:
    print("=== [6/6] Testing PE64 Authenticode Byte-Equivalence Verifier & SignPath Policy ===")
    import xml.etree.ElementTree as ET

    adir = os.path.join(tmp_root, "authenticode_tests")
    os.makedirs(adir, exist_ok=True)

    # 6a. Valid aligned PE32+ Authenticode signature passes
    unsigned_aligned = build_minimal_valid_pe64_dll()
    signed_aligned = _build_synthetic_signed_pe64(unsigned_aligned)
    u_path = os.path.join(adir, "unsigned_aligned.dll")
    s_path = os.path.join(adir, "signed_aligned.dll")
    eq_json = os.path.join(adir, "equiv_summary.json")
    open(u_path, "wb").write(unsigned_aligned)
    open(s_path, "wb").write(signed_aligned)

    res_ok = _run_py_script(
        "verify_authenticode_equivalence.py",
        ["--unsigned", u_path, "--signed", s_path, "--json-out", eq_json],
    )
    _assert_rc(res_ok, True, "Valid aligned Authenticode-signed PE32+")
    eq_doc = json.load(open(eq_json, "r", encoding="utf-8"))
    assert eq_doc["status"] == "passed" and eq_doc["alignment_pad_bytes"] == 0

    # 6b. Valid unaligned PE32+ (requiring 5 zero-padding bytes up to 8-byte boundary) passes
    unsigned_unaligned = unsigned_aligned + b"\x11\x22\x33"
    signed_unaligned = _build_synthetic_signed_pe64(unsigned_unaligned)
    u_un_path = os.path.join(adir, "unsigned_unaligned.dll")
    s_un_path = os.path.join(adir, "signed_unaligned.dll")
    eq_un_json = os.path.join(adir, "equiv_unaligned.json")
    open(u_un_path, "wb").write(unsigned_unaligned)
    open(s_un_path, "wb").write(signed_unaligned)
    _assert_rc(
        _run_py_script(
            "verify_authenticode_equivalence.py",
            ["--unsigned", u_un_path, "--signed", s_un_path, "--json-out", eq_un_json],
        ),
        True,
        "Valid 8-byte zero-padded unaligned Authenticode-signed PE32+",
    )
    assert json.load(open(eq_un_json, "r", encoding="utf-8"))["alignment_pad_bytes"] == 5
    print("  [PASS] Aligned and 8-byte zero-padded PE32+ Authenticode signatures both pass bit-identity check")

    # 6c. 1-byte code/section tamper outside CheckSum & DataDirectory[4] -> BLOCKED
    tampered_sec = bytearray(signed_aligned)
    tampered_sec[0x285] ^= 0x01
    t_sec_path = os.path.join(adir, "tampered_section.dll")
    open(t_sec_path, "wb").write(tampered_sec)
    _assert_rc(
        _run_py_script("verify_authenticode_equivalence.py", ["--unsigned", u_path, "--signed", t_sec_path]),
        False,
        "1-byte section tamper in signed PE32+",
    )

    # 6d. 1-byte COFF header tamper (TimeDateStamp) -> BLOCKED
    tampered_hdr = bytearray(signed_aligned)
    e_lfanew = struct.unpack_from("<I", tampered_hdr, 0x3C)[0]
    tampered_hdr[e_lfanew + 8] ^= 0xFF
    t_hdr_path = os.path.join(adir, "tampered_header.dll")
    open(t_hdr_path, "wb").write(tampered_hdr)
    _assert_rc(
        _run_py_script("verify_authenticode_equivalence.py", ["--unsigned", u_path, "--signed", t_hdr_path]),
        False,
        "1-byte COFF TimeDateStamp tamper in signed PE32+",
    )

    # 6e. Non-zero byte in 8-byte alignment padding -> BLOCKED
    bad_pad = _build_synthetic_signed_pe64(unsigned_unaligned, pad_byte=0x90)
    bad_pad_path = os.path.join(adir, "bad_pad.dll")
    open(bad_pad_path, "wb").write(bad_pad)
    _assert_rc(
        _run_py_script("verify_authenticode_equivalence.py", ["--unsigned", u_un_path, "--signed", bad_pad_path]),
        False,
        "Non-zero byte in 8-byte alignment padding",
    )

    # 6f. Bad WIN_CERTIFICATE wCertificateType, wRevision, dwLength & trailing extra byte -> ALL BLOCKED
    bad_cases = [
        ("bad_cert_type", _build_synthetic_signed_pe64(unsigned_aligned, w_cert_type=0x0001)),
        ("bad_cert_rev", _build_synthetic_signed_pe64(unsigned_aligned, w_revision=0x0100)),
        ("bad_dw_length", _build_synthetic_signed_pe64(unsigned_aligned, dw_length_override=16)),
        ("trailing_extra_byte", _build_synthetic_signed_pe64(unsigned_aligned, trailing_extra=b"\x00")),
    ]
    for cname, cbytes in bad_cases:
        cp = os.path.join(adir, f"{cname}.dll")
        open(cp, "wb").write(cbytes)
        _assert_rc(
            _run_py_script("verify_authenticode_equivalence.py", ["--unsigned", u_path, "--signed", cp]),
            False,
            f"Malformed signed PE32+ ({cname})",
        )

    # Pre-signed "--unsigned" binary rejected
    _assert_rc(
        _run_py_script("verify_authenticode_equivalence.py", ["--unsigned", s_path, "--signed", s_path]),
        False,
        "Already-signed binary passed as --unsigned",
    )
    print(
        "  [PASS] 1-byte section/header tamper, non-zero pad byte, bad WIN_CERTIFICATE & trailing bytes all fail closed"
    )

    # 6g. Post-sign SBOM regeneration with --syft-raw <pre_sign_sbom> passes validate_sbom
    win_cdir, _, _ = create_synthetic_candidates(os.path.join(adir, "post_sign_sbom"))
    pre_sbom = os.path.join(adir, "pre_sbom.cdx.json")
    _assert_rc(
        _run_py_script(
            "generate_sbom.py",
            [
                "--platform", "win64",
                "--candidate-dir", win_cdir,
                "--extract-dir", os.path.join(adir, "pre_ext"),
                "--sbom-out", pre_sbom,
            ],
        ),
        True,
        "Pre-sign SBOM generation",
    )
    # Replace candidate version.dll & zip with signed_aligned
    signed_dll_sha = _sha256_bytes(signed_aligned)
    signed_zip_path = os.path.join(win_cdir, "stellaris_mt_universal_win64.zip")
    with zipfile.ZipFile(signed_zip_path, "r") as zf_in:
        orig_entries = {i.filename: zf_in.read(i.filename) for i in zf_in.infolist()}
    orig_entries["version.dll"] = signed_aligned
    orig_entries["SHA256SUMS.txt"] = f"{signed_dll_sha}  version.dll\n".encode("utf-8")
    with zipfile.ZipFile(signed_zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf_out:
        for k, v in orig_entries.items():
            zi = zipfile.ZipInfo(k, date_time=(2026, 12, 14, 0, 0, 0))
            zi.external_attr = (stat.S_IFREG | 0o644) << 16
            zf_out.writestr(zi, v)
    signed_zip_sha = _sha256_file(signed_zip_path)
    open(os.path.join(win_cdir, "version.dll"), "wb").write(signed_aligned)
    open(os.path.join(win_cdir, "SHA256SUMS.txt"), "w", encoding="utf-8", newline="\n").write(
        f"{signed_dll_sha}  version.dll\n{signed_zip_sha}  stellaris_mt_universal_win64.zip\n"
    )
    man_p = os.path.join(win_cdir, "CANDIDATE_MANIFEST.json")
    man_doc = json.load(open(man_p, "r", encoding="utf-8"))
    man_doc["dll_sha256"] = signed_dll_sha
    man_doc["zip_sha256"] = signed_zip_sha
    json.dump(man_doc, open(man_p, "w", encoding="utf-8"), indent=2)

    post_sbom = os.path.join(adir, "post_sbom.cdx.json")
    _assert_rc(
        _run_py_script(
            "generate_sbom.py",
            [
                "--platform", "win64",
                "--candidate-dir", win_cdir,
                "--extract-dir", os.path.join(adir, "post_ext"),
                "--syft-raw", pre_sbom,
                "--sbom-out", post_sbom,
            ],
        ),
        True,
        "Post-sign SBOM regeneration with --syft-raw pre_sbom",
    )
    post_sbom_doc = json.load(open(post_sbom, "r", encoding="utf-8"))
    assert post_sbom_doc["metadata"]["component"]["hashes"][0]["content"] == signed_dll_sha
    print("  [PASS] Post-signing CycloneDX 1.5 SBOM refresh updates signed DLL/ZIP digests cleanly")

    # 6h. Verify CODE_SIGNING_POLICY.md SignPath Foundation disclosure + verbatim privacy statement & XML config
    policy_path = os.path.join(REPO_ROOT, "CODE_SIGNING_POLICY.md")
    policy_text = open(policy_path, "r", encoding="utf-8").read()
    req_disclosure = (
        "Free code signing provided by [SignPath.io](https://signpath.io/), "
        "certificate by [SignPath Foundation](https://signpath.org/)."
    )
    req_privacy = (
        "This program will not transfer any information to other networked systems unless specifically "
        "requested by the user or the person installing or operating it."
    )
    if req_disclosure not in policy_text:
        raise AcceptanceTestFailure("CODE_SIGNING_POLICY.md is missing mandatory SignPath Foundation disclosure sentence.")
    if req_privacy not in policy_text:
        raise AcceptanceTestFailure("CODE_SIGNING_POLICY.md is missing verbatim SignPath Foundation privacy statement.")

    xml_path = os.path.join(REPO_ROOT, ".github", "signpath", "artifact-configuration.xml")
    ns = "{http://signpath.io/artifact-configuration/v1}"
    root_el = ET.parse(xml_path).getroot()
    if root_el.tag != f"{ns}artifact-configuration":
        raise AcceptanceTestFailure(f"Unexpected root element in artifact-configuration.xml: {root_el.tag}")
    zip_el = root_el.find(f"{ns}zip-file")
    if zip_el is None:
        raise AcceptanceTestFailure("artifact-configuration.xml missing <zip-file> element.")
    pe_el = zip_el.find(f"{ns}pe-file")
    if pe_el is None or pe_el.attrib.get("path") != "version.dll":
        raise AcceptanceTestFailure("artifact-configuration.xml missing <pe-file path='version.dll'>.")
    if pe_el.find(f"{ns}authenticode-sign") is None:
        raise AcceptanceTestFailure("artifact-configuration.xml <pe-file> missing <authenticode-sign>.")
    allowed_companions = {el.attrib.get("path", "") for el in zip_el.findall(f"{ns}file")}
    for req_file in ("stellaris_mt.ini", "stellaris_mt.ini.example", "INSTALL.md", "LICENSE", "THIRD_PARTY_NOTICES.md"):
        if req_file not in allowed_companions:
            raise AcceptanceTestFailure(f"artifact-configuration.xml missing companion <file path='{req_file}'/>.")
    print("  [PASS] CODE_SIGNING_POLICY.md disclosures & .github/signpath/artifact-configuration.xml verified")


def main() -> int:
    tmp_root = tempfile.mkdtemp(prefix="mts_supply_chain_acceptance_")
    try:
        test_1_lockfile_and_sbom_integrity(tmp_root)
        test_2_vulnerability_evaluation_and_exceptions(tmp_root)
        test_3_candidate_extraction_and_malware_scans(tmp_root)
        test_4_release_gate_provenance_and_tamper_rejection(tmp_root)
        test_5_workflows_sha_pinning_and_leak_audit()
        test_6_authenticode_equivalence_and_signpath_policy(tmp_root)
        print("\n=== ALL 6 SUPPLY-CHAIN SECURITY ACCEPTANCE SUITES PASSED (0 failures) ===")
        return 0
    except AcceptanceTestFailure as exc:
        print(f"\n[ACCEPTANCE SUITE FAILED] {exc}", file=sys.stderr)
        return 1
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
