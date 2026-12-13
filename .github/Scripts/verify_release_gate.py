#!/usr/bin/env python3
"""
Strict Pre-Release Verification & Immutability Gate for TrueMultiThreadingStellaris.

Enforces CI_CD_AUDIT.zh-CN.md P0-01 and P0-02 invariants BEFORE any public GitHub Release,
release note, asset, or `Latest` pointer can be created or modified:

  1. Tag rules (P0-01):
     - Non-empty explicit tag matching `^v(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$`.
     - Tag exists on remote, peels annotated/lightweight tag to exact 40-hex commit SHA.
     - Checked-out HEAD commit SHA, candidate build run `head_sha`, and `mts::kMtsPluginVersion`
       in `mt/src/version_info.h` ALL match the tag & tag commit SHA.
     - Release for `tag` does NOT already exist (immutable releases; zero `--clobber`).
     - Re-verifies remote tag SHA has not moved right before `gh release create`.

  2. Live-game verification evidence rules (P0-02):
     - Requires a structured live-verification JSON record generated after testing the EXACT
       candidate `version.dll` / `stellaris_mt_universal_win64.zip` locally against real
       `stellaris.exe`:
         * `tag`, `commit_sha`, `dll_sha256`, `zip_sha256` match the candidate artifact 100%.
         * `static_audit.v462_errors == 0` and `static_audit.v314_errors == 0`.
         * `live_runs` is non-empty, covers required targets (`4.6.2`; plus `3.14` whenever
           `require_v314_live` is true), and EVERY live run has:
             - `boot_and_load_ok is True`
             - `simulated_days >= 10`
             - `shadow_verify_mismatches == 0`
             - `engine_error_log_clean is True`

  3. SemVer `--latest` safety (P0-01):
     - Pre-release tags (`-rc.1`, `-beta`, etc.) NEVER become `Latest`.
     - Older maintenance/backport tags (e.g. `v1.1.1` when `v1.2.0` already exists) NEVER
       steal `Latest`.

Includes `--selftest` to exercise every positive and negative failure mode offline.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import zipfile
from typing import Any, Dict, List, Optional, Tuple

TAG_RE = re.compile(
    r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?$"
)
COMMIT_SHA_RE = re.compile(r"^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
SHA64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

EXPECTED_ZIP_ENTRIES = {
    "version.dll",
    "stellaris_mt.ini",
    "stellaris_mt.ini.example",
    "INSTALL.md",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "SHA256SUMS.txt",
}


class ReleaseGateError(Exception):
    pass


def parse_semver_tag(tag: str) -> Tuple[int, int, int, Optional[str]]:
    if not tag or not isinstance(tag, str):
        raise ReleaseGateError("Tag must be a non-empty string (no default/fallback allowed).")
    m = TAG_RE.match(tag.strip())
    if not m:
        raise ReleaseGateError(
            f"Invalid release tag '{tag}': expected SemVer 'vMAJOR.MINOR.PATCH' (optional '-PRERELEASE')."
        )
    if tag != tag.strip():
        raise ReleaseGateError(f"Tag '{tag}' contains leading or trailing whitespace.")
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)


def compute_should_mark_latest(tag: str, existing_release_tags: List[str]) -> bool:
    major, minor, patch, prerelease = parse_semver_tag(tag)
    if prerelease is not None:
        return False
    cand_tuple = (major, minor, patch)
    for other in existing_release_tags:
        other = other.strip()
        if not other:
            continue
        m = TAG_RE.match(other)
        if not m:
            continue
        if m.group(4) is not None:
            continue
        other_tuple = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        if other_tuple >= cand_tuple:
            return False
    return True


def parse_ls_remote_peeled_tag(ls_remote_output: str, tag: str) -> str:
    """
    Resolve `git ls-remote --tags origin refs/tags/<tag> refs/tags/<tag>^{}` output
    to the exact commit SHA (preferring peeled `^{}` for annotated tags).
    """
    parse_semver_tag(tag)
    direct_sha: Optional[str] = None
    peeled_sha: Optional[str] = None
    ref_direct = f"refs/tags/{tag}"
    ref_peeled = f"refs/tags/{tag}^{{}}"

    for raw in ls_remote_output.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2:
            continue
        sha, ref = parts[0], parts[1]
        if not COMMIT_SHA_RE.match(sha):
            continue
        if ref == ref_peeled:
            peeled_sha = sha.lower()
        elif ref == ref_direct:
            direct_sha = sha.lower()

    resolved = peeled_sha or direct_sha
    if not resolved:
        raise ReleaseGateError(f"Tag '{tag}' does not exist on remote repository.")
    return resolved


def parse_header_plugin_version(version_header_path: str) -> str:
    if not os.path.isfile(version_header_path):
        raise ReleaseGateError(f"Missing version_info.h: {version_header_path}")
    with open(version_header_path, "r", encoding="utf-8") as f:
        text = f.read()
    m = re.search(r'kMtsPluginVersion\s*=\s*"([^"]+)"', text)
    if not m:
        raise ReleaseGateError(f"Could not parse mts::kMtsPluginVersion from {version_header_path}")
    return m.group(1)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_candidate_zip_and_extract_dll_hash(zip_path: str) -> Tuple[str, str]:
    if not os.path.isfile(zip_path):
        raise ReleaseGateError(f"Candidate ZIP not found: {zip_path}")
    zip_sha = sha256_file(zip_path)
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            names = zf.namelist()
            if len(names) != len(EXPECTED_ZIP_ENTRIES) or set(names) != EXPECTED_ZIP_ENTRIES:
                raise ReleaseGateError(
                    f"ZIP flat-root entry contract violated: expected {sorted(EXPECTED_ZIP_ENTRIES)}, got {names}"
                )
            dll_bytes = zf.read("version.dll")
            inner_sums = zf.read("SHA256SUMS.txt").decode("utf-8", errors="strict").strip()
    except ReleaseGateError:
        raise
    except Exception as exc:
        raise ReleaseGateError(f"Corrupt candidate ZIP '{zip_path}': {exc}") from exc

    dll_sha = hashlib.sha256(dll_bytes).hexdigest()
    expected_inner_line = f"{dll_sha}  version.dll"
    if inner_sums != expected_inner_line:
        raise ReleaseGateError(
            f"Inner SHA256SUMS.txt mismatch: expected '{expected_inner_line}', got '{inner_sums}'"
        )
    return dll_sha, zip_sha


def validate_release_gate(
    *,
    tag: str,
    tag_commit_sha: str,
    checked_out_sha: str,
    candidate_run_sha: str,
    header_plugin_version: str,
    release_already_exists: bool,
    actual_dll_sha256: str,
    actual_zip_sha256: str,
    evidence: Dict[str, Any],
    current_remote_tag_sha: Optional[str] = None,
) -> None:
    parse_semver_tag(tag)

    for label, sha in (
        ("tag_commit_sha", tag_commit_sha),
        ("checked_out_sha", checked_out_sha),
        ("candidate_run_sha", candidate_run_sha),
    ):
        if not sha or not COMMIT_SHA_RE.match(sha):
            raise ReleaseGateError(f"Invalid 40/64-char git commit SHA {label}: {sha!r}")

    for label, h in (("actual_dll_sha256", actual_dll_sha256), ("actual_zip_sha256", actual_zip_sha256)):
        if not h or not SHA64_RE.match(h):
            raise ReleaseGateError(f"Invalid 64-char SHA-256 {label}: {h!r}")

    tag_sha = tag_commit_sha.lower()
    if checked_out_sha.lower() != tag_sha:
        raise ReleaseGateError(
            f"Checked-out HEAD ({checked_out_sha}) != resolved tag '{tag}' commit ({tag_sha})."
        )
    if candidate_run_sha.lower() != tag_sha:
        raise ReleaseGateError(
            f"Candidate CI run head_sha ({candidate_run_sha}) != resolved tag '{tag}' commit ({tag_sha})."
        )
    if current_remote_tag_sha is not None:
        if not COMMIT_SHA_RE.match(current_remote_tag_sha) or current_remote_tag_sha.lower() != tag_sha:
            raise ReleaseGateError(
                f"Tag '{tag}' moved before publish! Expected {tag_sha}, remote now points to {current_remote_tag_sha!r}."
            )

    if header_plugin_version != tag:
        raise ReleaseGateError(
            f"Version mismatch: tag is '{tag}', but mts::kMtsPluginVersion in mt/src/version_info.h is '{header_plugin_version}'."
        )

    if release_already_exists:
        raise ReleaseGateError(
            f"GitHub Release '{tag}' already exists! Overwriting published releases is forbidden."
        )

    if not isinstance(evidence, dict) or not evidence:
        raise ReleaseGateError("Missing or empty live-game verification evidence JSON.")

    ev_tag = evidence.get("tag")
    ev_sha = str(evidence.get("commit_sha", "")).lower()
    ev_dll = str(evidence.get("dll_sha256", "")).lower()
    ev_zip = str(evidence.get("zip_sha256", "")).lower()

    if ev_tag != tag:
        raise ReleaseGateError(f"Evidence tag mismatch: expected '{tag}', got {ev_tag!r}.")
    if ev_sha != tag_sha:
        raise ReleaseGateError(f"Evidence commit_sha ({ev_sha}) != tag commit_sha ({tag_sha}).")
    if ev_dll != actual_dll_sha256.lower():
        raise ReleaseGateError(
            f"Evidence dll_sha256 ({ev_dll}) != candidate version.dll SHA-256 ({actual_dll_sha256.lower()})."
        )
    if ev_zip != actual_zip_sha256.lower():
        raise ReleaseGateError(
            f"Evidence zip_sha256 ({ev_zip}) != candidate ZIP SHA-256 ({actual_zip_sha256.lower()})."
        )

    static_audit = evidence.get("static_audit")
    if not isinstance(static_audit, dict):
        raise ReleaseGateError("Evidence missing 'static_audit' section.")
    if type(static_audit.get("v462_errors")) is not int or static_audit.get("v462_errors") != 0:
        raise ReleaseGateError(
            f"Evidence static_audit.v462_errors must be integer 0, got {static_audit.get('v462_errors')!r}."
        )
    if type(static_audit.get("v314_errors")) is not int or static_audit.get("v314_errors") != 0:
        raise ReleaseGateError(
            f"Evidence static_audit.v314_errors must be integer 0, got {static_audit.get('v314_errors')!r}."
        )

    live_runs = evidence.get("live_runs")
    if not isinstance(live_runs, list) or len(live_runs) == 0:
        raise ReleaseGateError("Evidence 'live_runs' must be a non-empty list of live stellaris.exe test runs.")

    seen_targets = set()
    for idx, run in enumerate(live_runs):
        if not isinstance(run, dict):
            raise ReleaseGateError(f"live_runs[{idx}] is not an object.")
        tgt = str(run.get("target_version", "")).strip()
        if tgt not in ("4.6.2", "3.14.1592653"):
            raise ReleaseGateError(
                f"live_runs[{idx}].target_version must be '4.6.2' or '3.14.1592653', got {tgt!r}."
            )
        seen_targets.add(tgt)

        if run.get("boot_and_load_ok") is not True:
            raise ReleaseGateError(f"live_runs[{idx}] ({tgt}): boot_and_load_ok must be true.")

        sim_days = run.get("simulated_days")
        if type(sim_days) not in (int, float) or sim_days < 10:
            raise ReleaseGateError(
                f"live_runs[{idx}] ({tgt}): simulated_days must be >= 10, got {sim_days!r}."
            )

        mm = run.get("shadow_verify_mismatches")
        if type(mm) is not int or mm != 0:
            raise ReleaseGateError(
                f"live_runs[{idx}] ({tgt}): shadow_verify_mismatches must be integer 0, got {mm!r}."
            )

        if run.get("engine_error_log_clean") is not True:
            raise ReleaseGateError(f"live_runs[{idx}] ({tgt}): engine_error_log_clean must be true.")

    if "4.6.2" not in seen_targets:
        raise ReleaseGateError("Evidence 'live_runs' must include at least one verified '4.6.2' live run.")
    if evidence.get("require_v314_live", True) and "3.14.1592653" not in seen_targets:
        raise ReleaseGateError(
            "Evidence 'live_runs' is missing '3.14.1592653' live run (require_v314_live=true)."
        )


def run_selftest() -> int:
    print("=== Running verify_release_gate.py P0-01 & P0-02 Self-Test Suite ===")
    sha_a = "a" * 40
    sha_b = "b" * 40
    dll_h = "1" * 64
    zip_h = "2" * 64

    def valid_evidence() -> Dict[str, Any]:
        return {
            "tag": "v1.2.0",
            "commit_sha": sha_a,
            "dll_sha256": dll_h,
            "zip_sha256": zip_h,
            "require_v314_live": True,
            "static_audit": {"v462_errors": 0, "v314_errors": 0},
            "live_runs": [
                {
                    "target_version": "4.6.2",
                    "boot_and_load_ok": True,
                    "simulated_days": 30,
                    "shadow_verify_mismatches": 0,
                    "engine_error_log_clean": True,
                },
                {
                    "target_version": "3.14.1592653",
                    "boot_and_load_ok": True,
                    "simulated_days": 30,
                    "shadow_verify_mismatches": 0,
                    "engine_error_log_clean": True,
                },
            ],
        }

    def base_kwargs() -> Dict[str, Any]:
        return {
            "tag": "v1.2.0",
            "tag_commit_sha": sha_a,
            "checked_out_sha": sha_a,
            "candidate_run_sha": sha_a,
            "header_plugin_version": "v1.2.0",
            "release_already_exists": False,
            "actual_dll_sha256": dll_h,
            "actual_zip_sha256": zip_h,
            "evidence": valid_evidence(),
            "current_remote_tag_sha": sha_a,
        }

    # 1. Valid release passes
    validate_release_gate(**base_kwargs())
    print("  [PASS] Valid release candidate + dual-target live evidence passes")

    # 2. Annotated tag peeling test (40-char SHA-1 and 64-char Git SHA-256)
    ls_out = f"{'9' * 40}\trefs/tags/v1.2.0\n{sha_a}\trefs/tags/v1.2.0^{{}}\n"
    assert parse_ls_remote_peeled_tag(ls_out, "v1.2.0") == sha_a
    sha256_commit = "c" * 64
    ls_out_256 = f"{'d' * 64}\trefs/tags/v1.2.0\n{sha256_commit}\trefs/tags/v1.2.0^{{}}\n"
    assert parse_ls_remote_peeled_tag(ls_out_256, "v1.2.0") == sha256_commit
    print("  [PASS] Annotated tag peels refs/tags/<tag>^{} for both SHA-1 (40) and SHA-256 (64) repos")

    # 3. SemVer --latest computation test
    assert compute_should_mark_latest("v1.2.0", ["v1.0.0", "v1.1.0"]) is True
    assert compute_should_mark_latest("v1.1.1", ["v1.0.0", "v1.1.0", "v1.2.0"]) is False
    assert compute_should_mark_latest("v1.3.0-rc.1", ["v1.2.0"]) is False
    print("  [PASS] SemVer Latest policy protects higher releases and pre-releases")

    # 4. Negative tests mandated by P0-01 & P0-02
    negative_cases = [
        ("empty_tag", lambda kw: kw.update(tag="")),
        ("bad_tag_format", lambda kw: kw.update(tag="1.2.0")),
        ("version_header_mismatch", lambda kw: kw.update(header_plugin_version="v1.1.0")),
        ("checked_out_sha_mismatch", lambda kw: kw.update(checked_out_sha=sha_b)),
        ("candidate_run_sha_mismatch", lambda kw: kw.update(candidate_run_sha=sha_b)),
        ("tag_moved_before_publish", lambda kw: kw.update(current_remote_tag_sha=sha_b)),
        ("duplicate_release_exists", lambda kw: kw.update(release_already_exists=True)),
        ("missing_evidence", lambda kw: kw.update(evidence={})),
        ("dll_replaced_hash_mismatch", lambda kw: kw.update(actual_dll_sha256="f" * 64)),
        ("zip_replaced_hash_mismatch", lambda kw: kw.update(actual_zip_sha256="e" * 64)),
        (
            "nonzero_shadow_verify_mismatch",
            lambda kw: kw["evidence"]["live_runs"][0].update(shadow_verify_mismatches=1),
        ),
        (
            "dirty_engine_error_log",
            lambda kw: kw["evidence"]["live_runs"][0].update(engine_error_log_clean=False),
        ),
        (
            "missing_v314_static_audit",
            lambda kw: kw["evidence"]["static_audit"].update(v314_errors=1),
        ),
        (
            "missing_v314_live_run",
            lambda kw: kw["evidence"].update(live_runs=[kw["evidence"]["live_runs"][0]]),
        ),
    ]

    for name, mutator in negative_cases:
        kw = base_kwargs()
        mutator(kw)
        failed = False
        try:
            validate_release_gate(**kw)
        except ReleaseGateError:
            failed = True
        if not failed:
            print(f"  [FAIL] Negative case '{name}' unexpectedly passed!")
            return 1
        print(f"  [PASS] Negative case '{name}' cleanly rejected before publish")

    # Missing remote tag test
    try:
        parse_ls_remote_peeled_tag("", "v9.9.9")
        print("  [FAIL] Missing remote tag unexpectedly passed!")
        return 1
    except ReleaseGateError:
        print("  [PASS] Negative case 'missing_remote_tag' cleanly rejected")

    print("=== verify_release_gate.py Self-Test Summary: 0 failure(s) ===")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Pre-Release Immutability & Live-Evidence Gate")
    parser.add_argument("--selftest", action="store_true", help="Run offline P0-01/P0-02 self-tests")
    parser.add_argument("--parse-ls-remote", action="store_true", help="Read git ls-remote stdin and print peeled SHA")
    parser.add_argument("--compute-is-latest", action="store_true", help="Print 'true' or 'false' for --latest")
    parser.add_argument("--existing-tags-json", default="[]", help="JSON array of existing release tag names")
    parser.add_argument("--tag", default="")
    parser.add_argument("--tag-commit-sha", default="")
    parser.add_argument("--checked-out-sha", default="")
    parser.add_argument("--candidate-run-sha", default="")
    parser.add_argument("--current-remote-tag-sha", default="")
    parser.add_argument("--version-header", default="")
    parser.add_argument("--zip-path", default="")
    parser.add_argument("--release-exists", choices=["true", "false"], default="false")
    parser.add_argument("--evidence-json", default="")
    parser.add_argument("--evidence-file", default="")
    args = parser.parse_args()

    if args.selftest:
        return run_selftest()

    try:
        if args.parse_ls_remote:
            ls_text = sys.stdin.read()
            print(parse_ls_remote_peeled_tag(ls_text, args.tag))
            return 0

        if args.compute_is_latest:
            existing = json.loads(args.existing_tags_json)
            if not isinstance(existing, list):
                raise ReleaseGateError("--existing-tags-json must decode to a JSON list")
            print("true" if compute_should_mark_latest(args.tag, [str(x) for x in existing]) else "false")
            return 0

        header_ver = parse_header_plugin_version(args.version_header)
        dll_sha, zip_sha = verify_candidate_zip_and_extract_dll_hash(args.zip_path)

        if args.evidence_file:
            with open(args.evidence_file, "r", encoding="utf-8") as f:
                evidence = json.load(f)
        elif args.evidence_json:
            evidence = json.loads(args.evidence_json)
        else:
            raise ReleaseGateError("Either --evidence-file or --evidence-json must be provided.")

        remote_now = args.current_remote_tag_sha if args.current_remote_tag_sha else None
        validate_release_gate(
            tag=args.tag,
            tag_commit_sha=args.tag_commit_sha,
            checked_out_sha=args.checked_out_sha,
            candidate_run_sha=args.candidate_run_sha,
            header_plugin_version=header_ver,
            release_already_exists=(args.release_exists == "true"),
            actual_dll_sha256=dll_sha,
            actual_zip_sha256=zip_sha,
            evidence=evidence,
            current_remote_tag_sha=remote_now,
        )
        print(f"[PASS] Release gate verified for {args.tag} @ {args.tag_commit_sha}")
        print(f"       version.dll SHA-256 = {dll_sha}")
        print(f"       release ZIP SHA-256 = {zip_sha}")
        return 0
    except ReleaseGateError as exc:
        print(f"[RELEASE GATE BLOCKED] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
