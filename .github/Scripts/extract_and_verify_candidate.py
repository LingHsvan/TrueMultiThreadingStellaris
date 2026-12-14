#!/usr/bin/env python3
"""
Safe candidate bundle validator & quarantine extractor for TrueMultiThreadingStellaris.

Enforces SUPPLY_CHAIN_SECURITY §1 and §4 candidate extraction rules:
  - Strict flat-root entry allowlist for both `win64` (7 entries) and `macos-arm64` (9 entries).
  - Rejects symlinks (POSIX S_IFLNK, special FIFOs/devices, DOS reparse/directory attributes),
    `..` path traversal, subdirectories, backslashes, absolute/drive paths, control characters,
    duplicate ZIP central-directory entries, unexpected files, and oversized/zip-bomb streams.
  - Streams regular-file bytes directly to an isolated directory with non-executable mode (0644);
    NEVER calls `ZipFile.extractall()`, NEVER loads `.dll`/`.dylib`, and NEVER executes scripts.
  - Cross-verifies standalone binary SHA-256 == ZIP-inner binary SHA-256 == inner SHA256SUMS.txt
    == outer SHA256SUMS*.txt == CANDIDATE_MANIFEST*.json (`commit_sha`, `plugin_version`, hashes).
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import shutil
import stat
import sys
import zipfile
from typing import Any, Dict, List, Optional, Set, Tuple

SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^([0-9a-f]{40}|[0-9a-f]{64})$")
TAG_RE = re.compile(
    r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?$"
)

DEFAULT_MAX_ENTRY_BYTES = 32 * 1024 * 1024  # 32 MiB
DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024  # 64 MiB


class CandidateExtractionError(Exception):
    pass


@dataclasses.dataclass(frozen=True)
class PlatformCandidateSpec:
    platform: str
    zip_name: str
    binary_name: str
    manifest_name: str
    outer_sums_name: str
    manifest_binary_sha_key: str
    expected_entries: Tuple[str, ...]


PLATFORM_SPECS: Dict[str, PlatformCandidateSpec] = {
    "win64": PlatformCandidateSpec(
        platform="win64",
        zip_name="stellaris_mt_universal_win64.zip",
        binary_name="version.dll",
        manifest_name="CANDIDATE_MANIFEST.json",
        outer_sums_name="SHA256SUMS.txt",
        manifest_binary_sha_key="dll_sha256",
        expected_entries=(
            "version.dll",
            "stellaris_mt.ini",
            "stellaris_mt.ini.example",
            "INSTALL.md",
            "LICENSE",
            "THIRD_PARTY_NOTICES.md",
            "SHA256SUMS.txt",
        ),
    ),
    "macos-arm64": PlatformCandidateSpec(
        platform="macos-arm64",
        zip_name="stellaris_mt_v462_macos_arm64.zip",
        binary_name="libstellaris_mt.dylib",
        manifest_name="CANDIDATE_MANIFEST_MACOS.json",
        outer_sums_name="SHA256SUMS_MACOS.txt",
        manifest_binary_sha_key="dylib_sha256",
        expected_entries=(
            "libstellaris_mt.dylib",
            "stellaris_mt.ini",
            "stellaris_mt_macos.ini.example",
            "install_macos.sh",
            "run_stellaris_mt_macos.command",
            "INSTALL_MACOS.md",
            "LICENSE",
            "THIRD_PARTY_NOTICES.md",
            "SHA256SUMS.txt",
        ),
    ),
}


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _validate_zip_entry_name(raw_name: str) -> None:
    if not raw_name or not isinstance(raw_name, str):
        raise CandidateExtractionError("ZIP contains an empty entry filename.")
    if any(ord(ch) < 32 or ch == "\x7f" for ch in raw_name):
        raise CandidateExtractionError(f"ZIP entry contains control characters: {raw_name!r}")
    if "\\" in raw_name:
        raise CandidateExtractionError(f"ZIP entry contains backslash path separator: {raw_name!r}")
    if raw_name.startswith(("/", "~")) or ":" in raw_name:
        raise CandidateExtractionError(f"ZIP entry uses absolute or drive/ADS path: {raw_name!r}")
    parts = raw_name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise CandidateExtractionError(f"ZIP entry uses path traversal or directory entry: {raw_name!r}")
    if len(parts) != 1:
        raise CandidateExtractionError(
            f"ZIP entry violates flat-root archive contract (nested path forbidden): {raw_name!r}"
        )


def _validate_zip_entry_attributes(info: zipfile.ZipInfo) -> None:
    if info.is_dir():
        raise CandidateExtractionError(f"Directory entry forbidden in flat candidate ZIP: {info.filename!r}")

    unix_mode = (info.external_attr >> 16) & 0xFFFF
    unix_ifmt = stat.S_IFMT(unix_mode)
    if unix_ifmt == stat.S_IFLNK:
        raise CandidateExtractionError(
            f"Symbolic link entry forbidden in candidate ZIP: {info.filename!r} (mode={oct(unix_mode)})"
        )
    if unix_ifmt != 0 and unix_ifmt != stat.S_IFREG:
        raise CandidateExtractionError(
            f"Non-regular UNIX file mode forbidden in candidate ZIP: {info.filename!r} (mode={oct(unix_mode)})"
        )

    dos_attr = info.external_attr & 0xFFFF
    if (dos_attr & 0x10) != 0:
        raise CandidateExtractionError(
            f"DOS directory attribute forbidden in candidate ZIP: {info.filename!r}"
        )
    if (dos_attr & 0x400) != 0:
        raise CandidateExtractionError(
            f"DOS reparse-point/symlink attribute forbidden in candidate ZIP: {info.filename!r}"
        )


def safe_extract_candidate_zip(
    zip_path: str,
    extract_dir: str,
    expected_entries: Set[str],
    max_entry_bytes: int = DEFAULT_MAX_ENTRY_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> Dict[str, Dict[str, Any]]:
    """
    Validate a candidate ZIP archive against all path/symlink/duplicate/size invariants
    and write verified regular files into `extract_dir` with non-executable permissions.
    Returns mapping `{entry_name: {"sha256": ..., "size": ...}}`.
    """
    if os.path.islink(zip_path):
        raise CandidateExtractionError(f"Candidate ZIP path is a symbolic link: {zip_path}")
    if not os.path.isfile(zip_path):
        raise CandidateExtractionError(f"Candidate ZIP does not exist: {zip_path}")

    zip_stat_size = os.path.getsize(zip_path)
    if zip_stat_size <= 0 or zip_stat_size > max_total_bytes:
        raise CandidateExtractionError(
            f"Candidate ZIP file size ({zip_stat_size} bytes) outside allowed bounds (1..{max_total_bytes})."
        )

    if os.path.islink(extract_dir):
        raise CandidateExtractionError(f"Target extract directory is a symbolic link: {extract_dir}")

    try:
        zf = zipfile.ZipFile(zip_path, "r")
    except Exception as exc:
        raise CandidateExtractionError(f"Invalid or corrupt ZIP archive '{zip_path}': {exc}") from exc

    with zf:
        infos = zf.infolist()
        seen_names: Set[str] = set()
        declared_total = 0

        for info in infos:
            _validate_zip_entry_name(info.filename)
            if info.filename in seen_names:
                raise CandidateExtractionError(
                    f"Duplicate entry in candidate ZIP central directory: {info.filename!r}"
                )
            seen_names.add(info.filename)
            _validate_zip_entry_attributes(info)

            if info.filename not in expected_entries:
                raise CandidateExtractionError(
                    f"Unexpected file in candidate ZIP (not in allowlist): {info.filename!r}"
                )
            if info.file_size < 0 or info.file_size > max_entry_bytes:
                raise CandidateExtractionError(
                    f"ZIP entry '{info.filename}' declared size ({info.file_size}) exceeds limit ({max_entry_bytes})."
                )
            declared_total += info.file_size
            if declared_total > max_total_bytes:
                raise CandidateExtractionError(
                    f"ZIP declared total size ({declared_total}) exceeds limit ({max_total_bytes})."
                )

        missing = sorted(expected_entries - seen_names)
        if missing:
            raise CandidateExtractionError(
                f"Candidate ZIP is missing required allowlisted file(s): {', '.join(missing)}"
            )

        if os.path.exists(extract_dir):
            shutil.rmtree(extract_dir)
        os.makedirs(extract_dir, mode=0o700, exist_ok=True)
        real_extract_root = os.path.realpath(extract_dir)

        extracted_meta: Dict[str, Dict[str, Any]] = {}
        actual_total = 0

        for info in sorted(infos, key=lambda i: i.filename):
            dest_path = os.path.join(real_extract_root, info.filename)
            real_dest = os.path.realpath(dest_path)
            if os.path.commonpath([real_extract_root, real_dest]) != real_extract_root:
                raise CandidateExtractionError(
                    f"Resolved extraction path escaped quarantine directory: {info.filename!r}"
                )
            if os.path.dirname(real_dest) != real_extract_root:
                raise CandidateExtractionError(
                    f"Extraction path is not flat inside quarantine directory: {info.filename!r}"
                )

            hasher = hashlib.sha256()
            entry_written = 0
            with zf.open(info, "r") as src, open(real_dest, "wb") as dst:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    entry_written += len(chunk)
                    actual_total += len(chunk)
                    if entry_written > max_entry_bytes:
                        raise CandidateExtractionError(
                            f"ZIP stream for '{info.filename}' exceeded max_entry_bytes ({max_entry_bytes})!"
                        )
                    if actual_total > max_total_bytes:
                        raise CandidateExtractionError(
                            f"ZIP decompressed total exceeded max_total_bytes ({max_total_bytes})!"
                        )
                    hasher.update(chunk)
                    dst.write(chunk)

            if entry_written != info.file_size:
                raise CandidateExtractionError(
                    f"ZIP entry '{info.filename}' actual byte count ({entry_written}) != "
                    f"header file_size ({info.file_size})."
                )

            try:
                os.chmod(real_dest, 0o644)
            except OSError:
                pass

            extracted_meta[info.filename] = {
                "sha256": hasher.hexdigest(),
                "size": entry_written,
            }

    return extracted_meta


def extract_and_verify_candidate_bundle(
    *,
    platform: str,
    candidate_dir: str,
    extract_dir: str,
    expected_commit_sha: Optional[str] = None,
    max_entry_bytes: int = DEFAULT_MAX_ENTRY_BYTES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> Dict[str, Any]:
    if platform not in PLATFORM_SPECS:
        raise CandidateExtractionError(
            f"Unsupported platform {platform!r}; expected one of {sorted(PLATFORM_SPECS)}."
        )
    spec = PLATFORM_SPECS[platform]

    if os.path.islink(candidate_dir) or not os.path.isdir(candidate_dir):
        raise CandidateExtractionError(f"Candidate directory missing or symlink: {candidate_dir}")

    zip_path = os.path.join(candidate_dir, spec.zip_name)
    standalone_bin_path = os.path.join(candidate_dir, spec.binary_name)
    manifest_path = os.path.join(candidate_dir, spec.manifest_name)
    outer_sums_path = os.path.join(candidate_dir, spec.outer_sums_name)

    for label, p in (
        ("ZIP", zip_path),
        ("standalone binary", standalone_bin_path),
        ("candidate manifest", manifest_path),
        ("outer SHA256SUMS", outer_sums_path),
    ):
        if os.path.islink(p):
            raise CandidateExtractionError(f"Candidate {label} is a symbolic link (forbidden): {p}")
        if not os.path.isfile(p):
            raise CandidateExtractionError(f"Missing required candidate {label}: {os.path.basename(p)}")

    try:
        with open(manifest_path, "r", encoding="utf-8") as mf:
            manifest = json.load(mf)
    except Exception as exc:
        raise CandidateExtractionError(f"Invalid JSON in {spec.manifest_name}: {exc}") from exc

    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise CandidateExtractionError(f"{spec.manifest_name} must have schema_version == 1.")

    plugin_version = str(manifest.get("plugin_version", "")).strip()
    if not TAG_RE.match(plugin_version):
        raise CandidateExtractionError(
            f"{spec.manifest_name} has invalid plugin_version: {plugin_version!r}"
        )

    commit_sha = str(manifest.get("commit_sha", "")).strip().lower()
    if not COMMIT_RE.match(commit_sha):
        raise CandidateExtractionError(f"{spec.manifest_name} has invalid commit_sha: {commit_sha!r}")
    if expected_commit_sha:
        exp_sha = expected_commit_sha.strip().lower()
        if not COMMIT_RE.match(exp_sha):
            raise CandidateExtractionError(f"Invalid --expected-commit-sha: {expected_commit_sha!r}")
        if commit_sha != exp_sha:
            raise CandidateExtractionError(
                f"{spec.manifest_name} commit_sha ({commit_sha}) != expected commit_sha ({exp_sha})."
            )

    if manifest.get("zip_name") != spec.zip_name:
        raise CandidateExtractionError(
            f"{spec.manifest_name} zip_name ({manifest.get('zip_name')!r}) != {spec.zip_name!r}."
        )
    if manifest.get("entry_count") != len(spec.expected_entries):
        raise CandidateExtractionError(
            f"{spec.manifest_name} entry_count ({manifest.get('entry_count')!r}) != {len(spec.expected_entries)}."
        )

    manifest_bin_sha = str(manifest.get(spec.manifest_binary_sha_key, "")).strip().lower()
    manifest_zip_sha = str(manifest.get("zip_sha256", "")).strip().lower()
    if not SHA64_RE.match(manifest_bin_sha) or not SHA64_RE.match(manifest_zip_sha):
        raise CandidateExtractionError(f"{spec.manifest_name} contains malformed SHA-256 fields.")

    actual_zip_sha = sha256_file(zip_path)
    actual_standalone_bin_sha = sha256_file(standalone_bin_path)
    actual_manifest_sha = sha256_file(manifest_path)

    extracted = safe_extract_candidate_zip(
        zip_path=zip_path,
        extract_dir=extract_dir,
        expected_entries=set(spec.expected_entries),
        max_entry_bytes=max_entry_bytes,
        max_total_bytes=max_total_bytes,
    )

    extracted_bin_sha = extracted[spec.binary_name]["sha256"]
    if actual_standalone_bin_sha != extracted_bin_sha:
        raise CandidateExtractionError(
            f"Standalone {spec.binary_name} SHA-256 ({actual_standalone_bin_sha}) != "
            f"ZIP-extracted {spec.binary_name} SHA-256 ({extracted_bin_sha})!"
        )
    if actual_standalone_bin_sha != manifest_bin_sha:
        raise CandidateExtractionError(
            f"{spec.binary_name} SHA-256 ({actual_standalone_bin_sha}) != "
            f"{spec.manifest_name} {spec.manifest_binary_sha_key} ({manifest_bin_sha})!"
        )
    if actual_zip_sha != manifest_zip_sha:
        raise CandidateExtractionError(
            f"{spec.zip_name} SHA-256 ({actual_zip_sha}) != "
            f"{spec.manifest_name} zip_sha256 ({manifest_zip_sha})!"
        )

    inner_sums_path = os.path.join(extract_dir, "SHA256SUMS.txt")
    with open(inner_sums_path, "r", encoding="utf-8") as isf:
        inner_sums = isf.read().replace("\r\n", "\n").strip()
    expected_inner = f"{extracted_bin_sha}  {spec.binary_name}"
    if inner_sums != expected_inner:
        raise CandidateExtractionError(
            f"Inner SHA256SUMS.txt mismatch: expected '{expected_inner}', got '{inner_sums}'"
        )

    with open(outer_sums_path, "r", encoding="utf-8") as osf:
        outer_sums = osf.read().replace("\r\n", "\n").strip()
    expected_outer = f"{actual_standalone_bin_sha}  {spec.binary_name}\n{actual_zip_sha}  {spec.zip_name}"
    if outer_sums != expected_outer:
        raise CandidateExtractionError(
            f"Outer {spec.outer_sums_name} mismatch: expected '{expected_outer}', got '{outer_sums}'"
        )

    required_scan_files = [
        {"role": "candidate_zip", "name": spec.zip_name, "sha256": actual_zip_sha},
        {"role": "standalone_binary", "name": spec.binary_name, "sha256": actual_standalone_bin_sha},
    ]
    for ename in sorted(extracted.keys()):
        required_scan_files.append(
            {
                "role": f"extracted:{ename}",
                "name": ename,
                "sha256": extracted[ename]["sha256"],
                "size": extracted[ename]["size"],
            }
        )

    return {
        "schema_version": 1,
        "platform": spec.platform,
        "plugin_version": plugin_version,
        "commit_sha": commit_sha,
        "zip_name": spec.zip_name,
        "zip_sha256": actual_zip_sha,
        "binary_name": spec.binary_name,
        "binary_sha256": actual_standalone_bin_sha,
        "manifest_name": spec.manifest_name,
        "manifest_sha256": actual_manifest_sha,
        "entry_count": len(extracted),
        "extracted_files": [
            {"name": k, "sha256": extracted[k]["sha256"], "size": extracted[k]["size"]}
            for k in sorted(extracted.keys())
        ],
        "required_scan_files": required_scan_files,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Safe candidate ZIP verifier and quarantine extractor (SUPPLY_CHAIN_SECURITY §1/§4)."
    )
    parser.add_argument("--platform", required=True, choices=sorted(PLATFORM_SPECS.keys()))
    parser.add_argument("--candidate-dir", required=True, help="Directory containing candidate artifact")
    parser.add_argument("--extract-dir", required=True, help="Isolated output directory for verified files")
    parser.add_argument("--expected-commit-sha", default="", help="Optional expected 40/64-hex commit SHA")
    parser.add_argument("--max-entry-bytes", type=int, default=DEFAULT_MAX_ENTRY_BYTES)
    parser.add_argument("--max-total-bytes", type=int, default=DEFAULT_MAX_TOTAL_BYTES)
    parser.add_argument("--summary-out", default="", help="Optional path to write sanitized extraction summary JSON")
    args = parser.parse_args(argv)

    try:
        summary = extract_and_verify_candidate_bundle(
            platform=args.platform,
            candidate_dir=args.candidate_dir,
            extract_dir=args.extract_dir,
            expected_commit_sha=args.expected_commit_sha or None,
            max_entry_bytes=args.max_entry_bytes,
            max_total_bytes=args.max_total_bytes,
        )
        if args.summary_out:
            out_abs = os.path.abspath(args.summary_out)
            os.makedirs(os.path.dirname(out_abs), exist_ok=True)
            with open(out_abs, "w", encoding="utf-8", newline="\n") as f:
                json.dump(summary, f, indent=2)
                f.write("\n")
        print(
            f"[PASS] Safely verified & extracted {summary['platform']} candidate "
            f"({summary['zip_name']}={summary['zip_sha256'][:16]}..., "
            f"{summary['binary_name']}={summary['binary_sha256'][:16]}..., "
            f"{summary['entry_count']} allowlisted files)."
        )
        return 0
    except CandidateExtractionError as exc:
        print(f"[CANDIDATE EXTRACTION BLOCKED] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
