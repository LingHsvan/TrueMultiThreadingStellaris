#!/usr/bin/env python3
"""
Read-only third-party source integrity verifier for TrueMultiThreadingStellaris.

Enforces SUPPLY_CHAIN_SECURITY §1 and §2 invariants against `security/dependencies.lock.json`:
  - Strictly READ-ONLY: never modifies or regenerates `security/dependencies.lock.json`.
    Any attempt to pass `--write`, `--update`, `--fix`, or `--regenerate` is rejected immediately.
  - Verifies exact file inventory (zero added files, zero missing files, zero symlinks) under
    every locked third-party directory (e.g. `mt/third_party/mimalloc`).
  - Computes LF-normalized SHA-256 (`\\r\\n` -> `\\n`) for UTF-8/ASCII text sources (and raw
    SHA-256 for binary/UTF-16 files) so Windows `core.autocrlf=true` checkouts produce zero false
    positives, while any 1-byte source modification, file addition, or deletion fails immediately.
  - When running inside a Git repository/worktree, also cross-verifies Git index blob contents
    and OIDs against the lockfile to ensure Git objects and working tree match 100%.
  - Verifies license declaration parity against `THIRD_PARTY_NOTICES.md`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^([0-9a-f]{40}|[0-9a-f]{64})$")
BLOB_OID_RE = re.compile(r"^([0-9a-f]{40}|[0-9a-f]{64})$")
FORBIDDEN_WRITE_FLAGS = {"--write", "--update", "--fix", "--regenerate", "--accept"}


class DependencyLockError(Exception):
    pass


def normalize_bytes(raw: bytes, normalization: str) -> bytes:
    if normalization == "lf":
        if b"\x00" in raw:
            raise DependencyLockError(
                "File marked with 'lf' normalization unexpectedly contains NUL bytes (binary/UTF-16)."
            )
        return raw.replace(b"\r\n", b"\n")
    if normalization == "raw":
        return raw
    raise DependencyLockError(f"Unsupported normalization mode: {normalization!r}")


def compute_normalized_sha256(path: str, normalization: str) -> Tuple[str, int]:
    with open(path, "rb") as f:
        raw = f.read()
    norm = normalize_bytes(raw, normalization)
    return hashlib.sha256(norm).hexdigest(), len(norm)


def _validate_rel_posix_path(rel_path: str) -> None:
    if not rel_path or not isinstance(rel_path, str):
        raise DependencyLockError(f"Invalid empty relative path: {rel_path!r}")
    if "\\" in rel_path or rel_path.startswith("/") or ":" in rel_path:
        raise DependencyLockError(f"Non-canonical or absolute path in lockfile: {rel_path!r}")
    parts = rel_path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise DependencyLockError(f"Directory traversal or redundant segment in lockfile path: {rel_path!r}")


def _collect_disk_files(dep_abs_dir: str, ignored_top_dirs: Optional[Set[str]] = None) -> Set[str]:
    if os.path.islink(dep_abs_dir):
        raise DependencyLockError(f"Locked dependency directory is a symlink (forbidden): {dep_abs_dir}")
    if not os.path.isdir(dep_abs_dir):
        raise DependencyLockError(f"Locked dependency directory does not exist: {dep_abs_dir}")

    skip_top = ignored_top_dirs or set()
    found: Set[str] = set()
    for root, dirs, files in os.walk(dep_abs_dir, followlinks=False):
        kept_dirs: List[str] = []
        for d in dirs:
            full_d = os.path.join(root, d)
            rel_d = os.path.relpath(full_d, dep_abs_dir).replace("\\", "/")
            if os.path.islink(full_d):
                raise DependencyLockError(
                    f"Symlinked directory forbidden inside third-party tree: {rel_d}"
                )
            if root == dep_abs_dir and d in skip_top:
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs
        for fn in files:
            full_f = os.path.join(root, fn)
            rel_f = os.path.relpath(full_f, dep_abs_dir).replace("\\", "/")
            if os.path.islink(full_f):
                raise DependencyLockError(
                    f"Symlinked file forbidden inside third-party tree: {rel_f}"
                )
            if not os.path.isfile(full_f):
                raise DependencyLockError(
                    f"Non-regular file forbidden inside third-party tree: {rel_f}"
                )
            found.add(rel_f)
    return found


def _verify_git_blobs_if_tracked(
    repo_root: str,
    dep_rel_path: str,
    expected_entries: Dict[str, Dict[str, Any]],
) -> bool:
    git_marker = os.path.join(repo_root, ".git")
    if not os.path.exists(git_marker):
        return False

    try:
        proc = subprocess.run(
            ["git", "-C", repo_root, "ls-files", "-s", "--", dep_rel_path],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return False

    if proc.returncode != 0 or not proc.stdout.strip():
        return False

    prefix = dep_rel_path.rstrip("/") + "/"
    git_blobs: Dict[str, str] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 3)
        if len(parts) != 4:
            raise DependencyLockError(f"Unexpected `git ls-files -s` line: {line!r}")
        mode, oid, _stage, tracked_path = parts
        if mode == "120000":
            raise DependencyLockError(f"Git symlink mode 120000 forbidden in third-party tree: {tracked_path}")
        if not tracked_path.startswith(prefix):
            raise DependencyLockError(f"Unexpected git tracked path outside {prefix}: {tracked_path}")
        rel_in_dep = tracked_path[len(prefix) :]
        git_blobs[rel_in_dep] = oid.lower()

    expected_set = set(expected_entries.keys())
    actual_git_set = set(git_blobs.keys())
    missing_in_git = sorted(expected_set - actual_git_set)
    extra_in_git = sorted(actual_git_set - expected_set)
    if missing_in_git or extra_in_git:
        raise DependencyLockError(
            f"Git tracked file set mismatch for {dep_rel_path}: "
            f"missing_in_git={missing_in_git}, extra_in_git={extra_in_git}"
        )

    for rel_in_dep, entry in expected_entries.items():
        oid = git_blobs[rel_in_dep]
        locked_oid = entry.get("git_blob_oid")
        if locked_oid and len(locked_oid) == len(oid) and oid != locked_oid:
            raise DependencyLockError(
                f"Git blob OID mismatch for {dep_rel_path}/{rel_in_dep}: "
                f"expected {locked_oid}, git index has {oid}"
            )
        cat = subprocess.run(
            ["git", "-C", repo_root, "cat-file", "blob", oid],
            capture_output=True,
            check=False,
        )
        if cat.returncode != 0:
            raise DependencyLockError(f"Failed to read git blob {oid} for {dep_rel_path}/{rel_in_dep}")
        norm = normalize_bytes(cat.stdout, entry["normalization"])
        blob_sha = hashlib.sha256(norm).hexdigest()
        if blob_sha != entry["sha256"]:
            raise DependencyLockError(
                f"Git blob content SHA-256 mismatch for {dep_rel_path}/{rel_in_dep}: "
                f"expected {entry['sha256']}, got {blob_sha}"
            )
    return True


def load_and_verify_dependencies_lock(
    repo_root: str,
    lockfile_path: Optional[str] = None,
    verify_git: bool = True,
) -> Dict[str, Any]:
    repo_root_abs = os.path.abspath(repo_root)
    lock_abs = (
        os.path.abspath(lockfile_path)
        if lockfile_path
        else os.path.join(repo_root_abs, "security", "dependencies.lock.json")
    )

    if not os.path.isfile(lock_abs):
        raise DependencyLockError(f"Missing third-party dependency lockfile: {lock_abs}")

    try:
        with open(lock_abs, "r", encoding="utf-8") as f:
            lock_data = json.load(f)
    except Exception as exc:
        raise DependencyLockError(f"Invalid JSON in {lock_abs}: {exc}") from exc

    if not isinstance(lock_data, dict) or lock_data.get("schema_version") != 1:
        raise DependencyLockError("dependencies.lock.json must be an object with schema_version == 1.")

    deps = lock_data.get("dependencies")
    if not isinstance(deps, list) or len(deps) == 0:
        raise DependencyLockError("dependencies.lock.json must declare a non-empty 'dependencies' array.")

    seen_ids: Set[str] = set()
    for idx, dep in enumerate(deps):
        if not isinstance(dep, dict):
            raise DependencyLockError(f"dependencies[{idx}] must be an object.")

        dep_id = str(dep.get("id", "")).strip()
        if not dep_id or dep_id in seen_ids:
            raise DependencyLockError(f"Invalid or duplicate dependency id at dependencies[{idx}]: {dep_id!r}")
        seen_ids.add(dep_id)

        for req_str in (
            "name",
            "path",
            "upstream_repo",
            "upstream_url",
            "version",
            "upstream_commit",
            "purl",
            "cpe",
            "license",
            "license_notice_path",
            "linkage",
        ):
            val = dep.get(req_str)
            if not isinstance(val, str) or not val.strip() or val.strip().lower() in ("unknown", "none", "tbd"):
                raise DependencyLockError(
                    f"Dependency '{dep_id}' has missing or unknown required string field '{req_str}': {val!r}"
                )

        dep_rel_path = dep["path"]
        _validate_rel_posix_path(dep_rel_path)
        _validate_rel_posix_path(dep["license_notice_path"])

        if not COMMIT_RE.match(dep["upstream_commit"]):
            raise DependencyLockError(
                f"Dependency '{dep_id}' has invalid upstream_commit: {dep['upstream_commit']!r}"
            )
        if not dep["purl"].startswith("pkg:"):
            raise DependencyLockError(f"Dependency '{dep_id}' has invalid Package URL (purl): {dep['purl']!r}")
        if not dep["cpe"].startswith("cpe:2.3:"):
            raise DependencyLockError(f"Dependency '{dep_id}' has invalid CPE 2.3 string: {dep['cpe']!r}")

        patches = dep.get("allowed_local_patches")
        if not isinstance(patches, list):
            raise DependencyLockError(f"Dependency '{dep_id}' must declare 'allowed_local_patches' list.")

        notice_abs = os.path.join(repo_root_abs, *dep["license_notice_path"].split("/"))
        if not os.path.isfile(notice_abs):
            raise DependencyLockError(
                f"Dependency '{dep_id}' license_notice_path does not exist: {dep['license_notice_path']}"
            )
        with open(notice_abs, "r", encoding="utf-8") as nf:
            notice_text = nf.read()
        for token in (dep["name"], dep["upstream_url"], dep["license"]):
            if token not in notice_text:
                raise DependencyLockError(
                    f"{dep['license_notice_path']} is missing required token {token!r} for dependency '{dep_id}'."
                )

        files_list = dep.get("files")
        file_count = dep.get("file_count")
        if not isinstance(files_list, list) or len(files_list) == 0:
            raise DependencyLockError(f"Dependency '{dep_id}' must contain a non-empty 'files' array.")
        if type(file_count) is not int or file_count != len(files_list):
            raise DependencyLockError(
                f"Dependency '{dep_id}' file_count ({file_count!r}) != len(files) ({len(files_list)})."
            )

        expected_entries: Dict[str, Dict[str, Any]] = {}
        for f_idx, f_entry in enumerate(files_list):
            if not isinstance(f_entry, dict):
                raise DependencyLockError(f"Dependency '{dep_id}' files[{f_idx}] must be an object.")
            f_path = f_entry.get("path", "")
            _validate_rel_posix_path(f_path)
            if f_path in expected_entries:
                raise DependencyLockError(f"Duplicate file path in '{dep_id}' lockfile: {f_path}")
            norm_mode = f_entry.get("normalization", "")
            if norm_mode not in ("lf", "raw"):
                raise DependencyLockError(
                    f"Invalid normalization {norm_mode!r} for '{dep_id}' file '{f_path}'."
                )
            sha = f_entry.get("sha256", "")
            if not isinstance(sha, str) or not SHA64_RE.match(sha):
                raise DependencyLockError(f"Invalid sha256 {sha!r} for '{dep_id}' file '{f_path}'.")
            blob_oid = f_entry.get("git_blob_oid")
            if blob_oid is not None and (not isinstance(blob_oid, str) or not BLOB_OID_RE.match(blob_oid)):
                raise DependencyLockError(
                    f"Invalid git_blob_oid {blob_oid!r} for '{dep_id}' file '{f_path}'."
                )
            norm_size = f_entry.get("normalized_size")
            if type(norm_size) is not int or norm_size < 0:
                raise DependencyLockError(
                    f"Invalid normalized_size {norm_size!r} for '{dep_id}' file '{f_path}'."
                )
            expected_entries[f_path] = f_entry

        ignored_top_dirs: Set[str] = set()
        raw_ignored = dep.get("gitignored_non_build_dirs", [])
        if not isinstance(raw_ignored, list):
            raise DependencyLockError(f"Dependency '{dep_id}' gitignored_non_build_dirs must be a list.")
        for ig in raw_ignored:
            if not isinstance(ig, str) or "/" in ig or "\\" in ig or ig in ("", ".", "..", "src", "include"):
                raise DependencyLockError(
                    f"Invalid or forbidden gitignored_non_build_dirs entry {ig!r} for '{dep_id}' "
                    "(build directories 'src' and 'include' can never be ignored)."
                )
            ignored_top_dirs.add(ig)

        in_ci = os.environ.get("GITHUB_ACTIONS", "").strip().lower() == "true"
        dep_abs_dir = os.path.join(repo_root_abs, *dep_rel_path.split("/"))
        disk_files = _collect_disk_files(
            dep_abs_dir,
            ignored_top_dirs=(set() if in_ci else ignored_top_dirs),
        )
        expected_paths = set(expected_entries.keys())

        missing_files = sorted(expected_paths - disk_files)
        extra_files = sorted(disk_files - expected_paths)
        if missing_files:
            raise DependencyLockError(
                f"Dependency '{dep_id}' ({dep_rel_path}) is missing {len(missing_files)} locked file(s): "
                f"{', '.join(missing_files[:10])}"
            )
        if extra_files:
            raise DependencyLockError(
                f"Dependency '{dep_id}' ({dep_rel_path}) contains {len(extra_files)} unlocked extra file(s): "
                f"{', '.join(extra_files[:10])}"
            )

        mismatches: List[str] = []
        for rel_f in sorted(expected_paths):
            entry = expected_entries[rel_f]
            full_f = os.path.join(dep_abs_dir, *rel_f.split("/"))
            actual_sha, actual_size = compute_normalized_sha256(full_f, entry["normalization"])
            if actual_sha != entry["sha256"] or actual_size != entry["normalized_size"]:
                mismatches.append(
                    f"{rel_f} (expected sha256={entry['sha256']} size={entry['normalized_size']}, "
                    f"got sha256={actual_sha} size={actual_size})"
                )

        if mismatches:
            raise DependencyLockError(
                f"Dependency '{dep_id}' ({dep_rel_path}) failed SHA-256 lock verification on "
                f"{len(mismatches)} file(s): {'; '.join(mismatches[:5])}"
            )

        if verify_git:
            _verify_git_blobs_if_tracked(repo_root_abs, dep_rel_path, expected_entries)

    return lock_data


def main(argv: Optional[List[str]] = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    for arg in raw_args:
        flag = arg.split("=", 1)[0]
        if flag in FORBIDDEN_WRITE_FLAGS:
            print(
                f"[DEPENDENCY LOCK BLOCKED] Flag '{flag}' is strictly forbidden: "
                "ordinary builds and verification scripts must NEVER auto-rewrite dependencies.lock.json.",
                file=sys.stderr,
            )
            return 2

    default_repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    parser = argparse.ArgumentParser(
        description="Read-only third-party dependency lockfile verifier (SUPPLY_CHAIN_SECURITY §1/§2)."
    )
    parser.add_argument("--repo-root", default=default_repo_root, help="Repository root directory")
    parser.add_argument("--lockfile", default="", help="Optional explicit path to dependencies.lock.json")
    parser.add_argument(
        "--no-git-check",
        action="store_true",
        help="Verify filesystem files only (for isolated non-git directory copies)",
    )
    args = parser.parse_args(raw_args)

    try:
        lock_data = load_and_verify_dependencies_lock(
            repo_root=args.repo_root,
            lockfile_path=args.lockfile or None,
            verify_git=(not args.no_git_check),
        )
        for dep in lock_data["dependencies"]:
            print(
                f"[PASS] Locked third-party dependency '{dep['id']}' ({dep['upstream_repo']}@{dep['version']}, "
                f"commit {dep['upstream_commit'][:12]}, {dep['file_count']} files) verified 100% intact."
            )
        return 0
    except DependencyLockError as exc:
        print(f"[DEPENDENCY LOCK FAILED] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
