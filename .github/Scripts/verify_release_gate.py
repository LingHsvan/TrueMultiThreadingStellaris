#!/usr/bin/env python3
"""
Strict Pre-Release Verification, Supply-Chain Provenance & Immutability Gate
for TrueMultiThreadingStellaris.

Enforces CI_CD_AUDIT.zh-CN.md P0-01/P0-02 AND SUPPLY_CHAIN_SECURITY.zh-CN.md §1–§5 invariants
BEFORE any public GitHub Release, attestation, release note, asset, or `Latest` pointer can be
created or modified:

  1. Tag & immutability rules (P0-01):
     - Non-empty explicit SemVer tag `^vMAJOR.MINOR.PATCH(-PRERELEASE)?$`.
     - Tag exists on remote, peels annotated/lightweight tag to exact 40/64-hex commit SHA.
     - Checked-out HEAD commit SHA, candidate build run `head_sha`, and `mts::kMtsPluginVersion`
       in `mt/src/version_info.h` ALL match the tag & tag commit SHA.
     - Release for `tag` does NOT already exist (immutable releases; zero `--clobber`).

  2. Live-game verification evidence rules (P0-02):
     - Structured live-verification JSON record matching exact `tag`, `commit_sha`, `dll_sha256`,
       `zip_sha256`, `static_audit` (`0`/`0`), and `live_runs` (`shadow_verify_mismatches == 0`).

  3. Supply-chain security & provenance rules (SUPPLY_CHAIN_SECURITY §1–§5):
     - Candidate CI run MUST originate from the same repository (`head_repository == repository`,
       no forks), `.github/workflows/ci.yml`, protected branch (`main` / `master`), and an allowed
       non-PR event (`push` or `workflow_dispatch`; `pull_request` runs/reports are rejected!).
     - Required CI security scan jobs (`Windows Defender Candidate Malware Scan (Read-Only)` and
       `Supply-Chain Security (ClamAV + CycloneDX SBOM + Grype + pip-audit)`) MUST have completed
       with `conclusion == "success"` in the candidate run attempt.
     - `security-report-win64.json` and `security-report-macos-arm64.json` MUST have
       `overall_status == "passed"`, exact matching `repository`, `commit_sha`, `workflow`,
       `event_name`, `ref`, `run_id`, `run_attempt`, and numeric `candidate_artifact_id`, zero
       blocking findings, zero expired vulnerability exceptions at release time, and 100% matching
       SHA-256 digests for both candidate ZIPs, both inner & standalone `.dll`/`.dylib` binaries,
       and both CycloneDX 1.5 SBOMs (`sbom-win64.cdx.json`, `sbom-macos-arm64.cdx.json`).
     - Both SBOMs MUST pass `generate_sbom.validate_sbom` against `security/dependencies.lock.json`
       (including static `mimalloc@2.2.7` on Windows and script hashes on macOS).

Includes `--selftest` exercising every positive and negative P0-01, P0-02, and Supply-Chain gate mode.
"""
from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import json
import os
import re
import sys
import tempfile
import zipfile
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from evaluate_vuln_reports import parse_utc_timestamp  # noqa: E402
from extract_and_verify_candidate import (  # noqa: E402
    CandidateExtractionError,
    PLATFORM_SPECS,
    safe_extract_candidate_zip,
    sha256_file,
)
from generate_sbom import (  # noqa: E402
    SbomValidationError,
    assert_no_sensitive_leaks,
    validate_sbom,
)
from verify_dependencies_lock import DependencyLockError  # noqa: E402

TAG_RE = re.compile(
    r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?$"
)
COMMIT_SHA_RE = re.compile(r"^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
SHA64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
NUMERIC_ID_RE = re.compile(r"^[1-9][0-9]*$")

EXPECTED_ZIP_ENTRIES = set(PLATFORM_SPECS["win64"].expected_entries)
EXPECTED_MACOS_ZIP_ENTRIES = set(PLATFORM_SPECS["macos-arm64"].expected_entries)

ALLOWED_CI_WORKFLOW_PATH = ".github/workflows/ci.yml"
ALLOWED_RELEASE_EVENTS = {"push", "workflow_dispatch"}
ALLOWED_RELEASE_BRANCHES = {"main", "master"}
ALLOWED_RELEASE_REFS = {"refs/heads/main", "refs/heads/master"}
REQUIRED_CI_SECURITY_JOB_NAMES = (
    "Windows Defender Candidate Malware Scan (Read-Only)",
    "Supply-Chain Security (ClamAV + CycloneDX SBOM + Grype + pip-audit)",
)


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


def _verify_platform_zip_safely(
    zip_path: str,
    platform: str,
) -> Tuple[str, str, Dict[str, str]]:
    spec = PLATFORM_SPECS[platform]
    if not os.path.isfile(zip_path):
        raise ReleaseGateError(f"Candidate ZIP not found ({platform}): {zip_path}")
    zip_sha = sha256_file(zip_path)
    tmp_extract = tempfile.mkdtemp(prefix=f"mts_relgate_{platform}_")
    try:
        extracted = safe_extract_candidate_zip(
            zip_path=zip_path,
            extract_dir=tmp_extract,
            expected_entries=set(spec.expected_entries),
        )
        bin_sha = extracted[spec.binary_name]["sha256"]
        with open(os.path.join(tmp_extract, "SHA256SUMS.txt"), "r", encoding="utf-8") as sf:
            inner_sums = sf.read().replace("\r\n", "\n").strip()
        expected_inner_line = f"{bin_sha}  {spec.binary_name}"
        if inner_sums != expected_inner_line:
            raise ReleaseGateError(
                f"Inner SHA256SUMS.txt mismatch ({platform}): expected '{expected_inner_line}', got '{inner_sums}'"
            )
        file_shas = {k: v["sha256"] for k, v in extracted.items()}
        return bin_sha, zip_sha, file_shas
    except CandidateExtractionError as exc:
        raise ReleaseGateError(f"Unsafe or corrupt {platform} candidate ZIP '{zip_path}': {exc}") from exc
    finally:
        try:
            import shutil

            shutil.rmtree(tmp_extract, ignore_errors=True)
        except Exception:
            pass


def verify_candidate_zip_and_extract_dll_hash(zip_path: str) -> Tuple[str, str]:
    dll_sha, zip_sha, _ = _verify_platform_zip_safely(zip_path, "win64")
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


def _validate_single_security_report(
    *,
    report: Dict[str, Any],
    platform: str,
    tag: str,
    tag_commit_sha: str,
    expected_repository: str,
    expected_run_id: str,
    expected_run_attempt: int,
    expected_artifact_name: str,
    expected_artifact_id: str,
    expected_zip_name: str,
    expected_zip_sha256: str,
    expected_binary_name: str,
    expected_binary_sha256: str,
    expected_sbom_name: str,
    expected_sbom_sha256: str,
    now_utc: datetime.datetime,
) -> None:
    if not isinstance(report, dict) or report.get("schema_version") != 1:
        raise ReleaseGateError(f"Invalid or missing {platform} security report JSON.")
    if report.get("platform") != platform:
        raise ReleaseGateError(
            f"Security report platform mismatch: expected {platform!r}, got {report.get('platform')!r}."
        )
    if report.get("overall_status") != "passed":
        raise ReleaseGateError(
            f"{platform} security report overall_status is {report.get('overall_status')!r} (expected 'passed')."
        )

    try:
        assert_no_sensitive_leaks(report, f"security-report-{platform}.json")
    except SbomValidationError as exc:
        raise ReleaseGateError(str(exc)) from exc

    prov = report.get("provenance")
    if not isinstance(prov, dict):
        raise ReleaseGateError(f"{platform} security report missing 'provenance' block.")

    if str(prov.get("repository", "")).strip().lower() != expected_repository.strip().lower():
        raise ReleaseGateError(
            f"{platform} security report repository ({prov.get('repository')!r}) != "
            f"expected repository ({expected_repository!r})."
        )
    if str(prov.get("commit_sha", "")).strip().lower() != tag_commit_sha.lower():
        raise ReleaseGateError(
            f"{platform} security report commit_sha ({prov.get('commit_sha')!r}) != "
            f"tag commit SHA ({tag_commit_sha.lower()!r})."
        )
    if str(prov.get("workflow", "")).strip() != ALLOWED_CI_WORKFLOW_PATH:
        raise ReleaseGateError(
            f"{platform} security report workflow ({prov.get('workflow')!r}) != {ALLOWED_CI_WORKFLOW_PATH!r}."
        )

    ev_name = str(prov.get("event_name", "")).strip()
    if ev_name not in ALLOWED_RELEASE_EVENTS:
        raise ReleaseGateError(
            f"{platform} security report originated from disallowed event {ev_name!r} "
            f"(pull_request or untrusted events cannot be used for releases!)."
        )

    ref_val = str(prov.get("ref", "")).strip()
    if ref_val not in ALLOWED_RELEASE_REFS:
        raise ReleaseGateError(
            f"{platform} security report ref ({ref_val!r}) is not a protected main branch ref "
            f"({sorted(ALLOWED_RELEASE_REFS)})."
        )

    rep_run_id = str(prov.get("run_id", "")).strip()
    if rep_run_id != str(expected_run_id).strip():
        raise ReleaseGateError(
            f"{platform} security report run_id ({rep_run_id!r}) != candidate_run_id ({expected_run_id!r}) "
            "— cross-run security report swapping is strictly forbidden!"
        )

    rep_attempt = prov.get("run_attempt")
    if type(rep_attempt) is not int or rep_attempt != expected_run_attempt:
        raise ReleaseGateError(
            f"{platform} security report run_attempt ({rep_attempt!r}) != candidate CI run_attempt ({expected_run_attempt})."
        )

    if str(prov.get("candidate_artifact_name", "")).strip() != expected_artifact_name:
        raise ReleaseGateError(
            f"{platform} security report candidate_artifact_name ({prov.get('candidate_artifact_name')!r}) != "
            f"{expected_artifact_name!r}."
        )

    rep_art_id = str(prov.get("candidate_artifact_id", "")).strip()
    if not NUMERIC_ID_RE.match(rep_art_id) or rep_art_id != str(expected_artifact_id).strip():
        raise ReleaseGateError(
            f"{platform} security report candidate_artifact_id ({rep_art_id!r}) != "
            f"actual CI artifact ID ({expected_artifact_id!r})."
        )

    subj = report.get("subject")
    if not isinstance(subj, dict):
        raise ReleaseGateError(f"{platform} security report missing 'subject' block.")

    if subj.get("plugin_version") != tag:
        raise ReleaseGateError(
            f"{platform} security report plugin_version ({subj.get('plugin_version')!r}) != tag ({tag!r})."
        )
    if subj.get("zip_name") != expected_zip_name:
        raise ReleaseGateError(
            f"{platform} security report zip_name ({subj.get('zip_name')!r}) != {expected_zip_name!r}."
        )
    if str(subj.get("zip_sha256", "")).lower() != expected_zip_sha256.lower():
        raise ReleaseGateError(
            f"{platform} security report zip_sha256 ({subj.get('zip_sha256')}) != "
            f"actual candidate ZIP SHA-256 ({expected_zip_sha256.lower()})!"
        )
    if subj.get("binary_name") != expected_binary_name:
        raise ReleaseGateError(
            f"{platform} security report binary_name ({subj.get('binary_name')!r}) != {expected_binary_name!r}."
        )
    if str(subj.get("binary_sha256", "")).lower() != expected_binary_sha256.lower():
        raise ReleaseGateError(
            f"{platform} security report binary_sha256 ({subj.get('binary_sha256')}) != "
            f"actual candidate {expected_binary_name} SHA-256 ({expected_binary_sha256.lower()})!"
        )
    if subj.get("sbom_name") != expected_sbom_name:
        raise ReleaseGateError(
            f"{platform} security report sbom_name ({subj.get('sbom_name')!r}) != {expected_sbom_name!r}."
        )
    if str(subj.get("sbom_sha256", "")).lower() != expected_sbom_sha256.lower():
        raise ReleaseGateError(
            f"{platform} security report sbom_sha256 ({subj.get('sbom_sha256')}) != "
            f"actual {expected_sbom_name} SHA-256 ({expected_sbom_sha256.lower()})!"
        )

    scanners = report.get("scanners")
    if not isinstance(scanners, dict):
        raise ReleaseGateError(f"{platform} security report missing 'scanners' block.")

    required_passed_scanners = (
        ("defender", "clamav", "grype", "pip_audit")
        if platform == "win64"
        else ("clamav", "grype", "pip_audit")
    )
    for sname in required_passed_scanners:
        sblock = scanners.get(sname)
        if not isinstance(sblock, dict) or sblock.get("status") != "passed":
            raise ReleaseGateError(
                f"{platform} security report scanner '{sname}' did not pass: {sblock!r}"
            )

    vulns = report.get("vulnerabilities")
    if not isinstance(vulns, dict):
        raise ReleaseGateError(f"{platform} security report missing 'vulnerabilities' block.")
    blocking = vulns.get("blocking_findings")
    if not isinstance(blocking, list) or len(blocking) != 0:
        raise ReleaseGateError(
            f"{platform} security report contains non-empty blocking_findings: {blocking!r}"
        )

    for exc in vulns.get("applied_exceptions", []) or []:
        if not isinstance(exc, dict):
            raise ReleaseGateError(f"{platform} security report has malformed applied_exceptions entry.")
        try:
            exp_dt = parse_utc_timestamp(str(exc.get("expires_at", "")), "applied_exceptions.expires_at")
        except Exception as err:
            raise ReleaseGateError(f"{platform} security report has invalid exception expires_at: {err}") from err
        if exp_dt <= now_utc:
            raise ReleaseGateError(
                f"Applied vulnerability exception '{exc.get('id')}' in {platform} security report "
                f"expired at {exc.get('expires_at')} before release publication!"
            )


def validate_supply_chain_release_gate(
    *,
    tag: str,
    tag_commit_sha: str,
    expected_repository: str,
    expected_candidate_run_id: str,
    ci_run_metadata: Dict[str, Any],
    repo_root: str,
    lockfile_path: Optional[str],
    actual_win64_zip_sha256: str,
    actual_win64_dll_sha256: str,
    standalone_win64_dll_sha256: str,
    win64_extracted_files_sha256: Dict[str, str],
    actual_macos_zip_sha256: str,
    actual_macos_dylib_sha256: str,
    standalone_macos_dylib_sha256: str,
    macos_extracted_files_sha256: Dict[str, str],
    sbom_win64: Dict[str, Any],
    sbom_win64_sha256: str,
    sbom_macos: Dict[str, Any],
    sbom_macos_sha256: str,
    security_report_win64: Dict[str, Any],
    security_report_macos: Dict[str, Any],
    now_utc: Optional[datetime.datetime] = None,
) -> None:
    eval_now = now_utc or datetime.datetime.now(datetime.timezone.utc)
    exp_run_id_str = str(expected_candidate_run_id).strip()
    if not NUMERIC_ID_RE.match(exp_run_id_str):
        raise ReleaseGateError(f"Invalid numeric candidate_run_id: {expected_candidate_run_id!r}")

    if actual_win64_dll_sha256.lower() != standalone_win64_dll_sha256.lower():
        raise ReleaseGateError(
            f"Standalone version.dll SHA-256 ({standalone_win64_dll_sha256}) != "
            f"ZIP-inner version.dll SHA-256 ({actual_win64_dll_sha256})!"
        )
    if actual_macos_dylib_sha256.lower() != standalone_macos_dylib_sha256.lower():
        raise ReleaseGateError(
            f"Standalone libstellaris_mt.dylib SHA-256 ({standalone_macos_dylib_sha256}) != "
            f"ZIP-inner libstellaris_mt.dylib SHA-256 ({actual_macos_dylib_sha256})!"
        )

    if not isinstance(ci_run_metadata, dict) or not ci_run_metadata:
        raise ReleaseGateError("Missing candidate CI workflow run metadata JSON.")

    meta_run_id = str(ci_run_metadata.get("id", "")).strip()
    if meta_run_id != exp_run_id_str:
        raise ReleaseGateError(
            f"CI run metadata id ({meta_run_id!r}) != requested candidate_run_id ({exp_run_id_str!r})."
        )
    if ci_run_metadata.get("status") != "completed" or ci_run_metadata.get("conclusion") != "success":
        raise ReleaseGateError(
            f"Candidate CI run {exp_run_id_str} is not completed/success "
            f"(status={ci_run_metadata.get('status')!r}, conclusion={ci_run_metadata.get('conclusion')!r})."
        )
    if ci_run_metadata.get("path") != ALLOWED_CI_WORKFLOW_PATH:
        raise ReleaseGateError(
            f"Candidate CI run {exp_run_id_str} path ({ci_run_metadata.get('path')!r}) != {ALLOWED_CI_WORKFLOW_PATH!r}."
        )

    run_event = str(ci_run_metadata.get("event", "")).strip()
    if run_event not in ALLOWED_RELEASE_EVENTS:
        raise ReleaseGateError(
            f"Candidate CI run {exp_run_id_str} was triggered by disallowed event {run_event!r} "
            f"(expected one of {sorted(ALLOWED_RELEASE_EVENTS)}; PR runs are strictly rejected)."
        )

    head_branch = str(ci_run_metadata.get("head_branch", "")).strip()
    if head_branch not in ALLOWED_RELEASE_BRANCHES:
        raise ReleaseGateError(
            f"Candidate CI run {exp_run_id_str} head_branch ({head_branch!r}) is not a protected main branch "
            f"({sorted(ALLOWED_RELEASE_BRANCHES)})."
        )

    repo_full = str(ci_run_metadata.get("repository_full_name", "")).strip()
    head_repo_full = str(ci_run_metadata.get("head_repository_full_name", repo_full)).strip()
    if repo_full.lower() != expected_repository.strip().lower() or head_repo_full.lower() != expected_repository.strip().lower():
        raise ReleaseGateError(
            f"Candidate CI run repository mismatch (repo={repo_full!r}, head_repo={head_repo_full!r}, "
            f"expected={expected_repository!r}) — fork candidates are forbidden!"
        )

    meta_sha = str(ci_run_metadata.get("head_sha", "")).strip().lower()
    if meta_sha != tag_commit_sha.lower():
        raise ReleaseGateError(
            f"Candidate CI run head_sha ({meta_sha}) != tag commit SHA ({tag_commit_sha.lower()})."
        )

    run_attempt = ci_run_metadata.get("run_attempt")
    if type(run_attempt) is not int or run_attempt < 1:
        raise ReleaseGateError(f"Candidate CI run has invalid run_attempt: {run_attempt!r}")

    # Verify mandatory security jobs completed & succeeded in this exact run_attempt
    jobs = ci_run_metadata.get("jobs")
    if not isinstance(jobs, list) or len(jobs) == 0:
        raise ReleaseGateError("CI run metadata missing 'jobs' array for security job verification.")

    job_map: Dict[str, Dict[str, Any]] = {}
    for j in jobs:
        if not isinstance(j, dict):
            continue
        j_attempt = j.get("run_attempt", run_attempt)
        if j_attempt == run_attempt and isinstance(j.get("name"), str):
            job_map[j["name"]] = j

    for req_job in REQUIRED_CI_SECURITY_JOB_NAMES:
        if req_job not in job_map:
            raise ReleaseGateError(
                f"Candidate CI run {exp_run_id_str} (attempt {run_attempt}) is missing required security job: {req_job!r}"
            )
        j_obj = job_map[req_job]
        if j_obj.get("status") != "completed" or j_obj.get("conclusion") != "success":
            raise ReleaseGateError(
                f"Required security job {req_job!r} did not succeed "
                f"(status={j_obj.get('status')!r}, conclusion={j_obj.get('conclusion')!r})!"
            )

    # Verify CI artifacts inventory & resolve exact numeric artifact IDs
    artifacts = ci_run_metadata.get("artifacts")
    if not isinstance(artifacts, list) or len(artifacts) == 0:
        raise ReleaseGateError("CI run metadata missing 'artifacts' array.")

    art_by_name: Dict[str, Dict[str, Any]] = {}
    for a in artifacts:
        if isinstance(a, dict) and isinstance(a.get("name"), str):
            if a.get("expired") is True:
                raise ReleaseGateError(f"Required CI artifact '{a['name']}' has expired!")
            art_by_name[a["name"]] = a

    for req_art in (
        "stellaris-mt-candidate-win64",
        "stellaris-mt-candidate-macos-arm64",
        "stellaris-mt-security-reports",
    ):
        if req_art not in art_by_name:
            raise ReleaseGateError(f"Candidate CI run {exp_run_id_str} is missing required artifact '{req_art}'.")

    win_art_id = str(art_by_name["stellaris-mt-candidate-win64"].get("id", "")).strip()
    mac_art_id = str(art_by_name["stellaris-mt-candidate-macos-arm64"].get("id", "")).strip()
    if not NUMERIC_ID_RE.match(win_art_id) or not NUMERIC_ID_RE.match(mac_art_id):
        raise ReleaseGateError("CI run metadata contains non-numeric candidate artifact IDs.")

    # Validate CycloneDX 1.5 SBOMs against candidate binaries, script hashes & dependencies.lock.json
    try:
        validate_sbom(
            sbom=sbom_win64,
            platform="win64",
            repo_root=repo_root,
            expected_binary_sha256=actual_win64_dll_sha256,
            expected_zip_sha256=actual_win64_zip_sha256,
            expected_plugin_version=tag,
            expected_commit_sha=tag_commit_sha,
            extracted_files_sha256=win64_extracted_files_sha256,
            lockfile_path=lockfile_path,
        )
        validate_sbom(
            sbom=sbom_macos,
            platform="macos-arm64",
            repo_root=repo_root,
            expected_binary_sha256=actual_macos_dylib_sha256,
            expected_zip_sha256=actual_macos_zip_sha256,
            expected_plugin_version=tag,
            expected_commit_sha=tag_commit_sha,
            extracted_files_sha256=macos_extracted_files_sha256,
            lockfile_path=lockfile_path,
        )
    except (SbomValidationError, DependencyLockError) as exc:
        raise ReleaseGateError(f"SBOM validation failed at release gate: {exc}") from exc

    # Validate per-platform security reports
    _validate_single_security_report(
        report=security_report_win64,
        platform="win64",
        tag=tag,
        tag_commit_sha=tag_commit_sha,
        expected_repository=expected_repository,
        expected_run_id=exp_run_id_str,
        expected_run_attempt=run_attempt,
        expected_artifact_name="stellaris-mt-candidate-win64",
        expected_artifact_id=win_art_id,
        expected_zip_name="stellaris_mt_universal_win64.zip",
        expected_zip_sha256=actual_win64_zip_sha256,
        expected_binary_name="version.dll",
        expected_binary_sha256=actual_win64_dll_sha256,
        expected_sbom_name="sbom-win64.cdx.json",
        expected_sbom_sha256=sbom_win64_sha256,
        now_utc=eval_now,
    )
    _validate_single_security_report(
        report=security_report_macos,
        platform="macos-arm64",
        tag=tag,
        tag_commit_sha=tag_commit_sha,
        expected_repository=expected_repository,
        expected_run_id=exp_run_id_str,
        expected_run_attempt=run_attempt,
        expected_artifact_name="stellaris-mt-candidate-macos-arm64",
        expected_artifact_id=mac_art_id,
        expected_zip_name="stellaris_mt_v462_macos_arm64.zip",
        expected_zip_sha256=actual_macos_zip_sha256,
        expected_binary_name="libstellaris_mt.dylib",
        expected_binary_sha256=actual_macos_dylib_sha256,
        expected_sbom_name="sbom-macos-arm64.cdx.json",
        expected_sbom_sha256=sbom_macos_sha256,
        now_utc=eval_now,
    )


def run_selftest() -> int:
    print("=== Running verify_release_gate.py P0-01, P0-02 & Supply-Chain Self-Test Suite ===")
    sha_a = "a" * 40
    sha_b = "b" * 40
    dll_h = "1" * 64
    zip_h = "2" * 64
    mac_dylib_h = "3" * 64
    mac_zip_h = "4" * 64
    sbom_w_h = "5" * 64
    sbom_m_h = "6" * 64
    script_install_h = "7" * 64
    script_launch_h = "8" * 64
    repo_root = os.path.abspath(os.path.join(SCRIPT_DIR, "..", ".."))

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

    # 1. Valid P0-01/P0-02 release passes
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

    try:
        parse_ls_remote_peeled_tag("", "v9.9.9")
        print("  [FAIL] Missing remote tag unexpectedly passed!")
        return 1
    except ReleaseGateError:
        print("  [PASS] Negative case 'missing_remote_tag' cleanly rejected")

    # 5. Supply-chain provenance, SBOM & security-report gate self-tests
    def base_sc_kwargs() -> Dict[str, Any]:
        sbom_w = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "library",
                    "bom-ref": "pkg:generic/stellaris_mt/version.dll@v1.2.0",
                    "name": "version.dll",
                    "version": "v1.2.0",
                    "hashes": [{"alg": "SHA-256", "content": dll_h}],
                    "properties": [
                        {"name": "stellaris_mt:commit_sha", "value": sha_a},
                        {"name": "stellaris_mt:zip_sha256", "value": zip_h},
                    ],
                }
            },
            "components": [
                {
                    "type": "library",
                    "bom-ref": "pkg:github/microsoft/mimalloc@2.2.7",
                    "name": "mimalloc",
                    "version": "2.2.7",
                    "purl": "pkg:github/microsoft/mimalloc@2.2.7",
                    "cpe": "cpe:2.3:a:microsoft:mimalloc:2.2.7:*:*:*:*:*:*:*",
                    "licenses": [{"license": {"id": "MIT"}}],
                    "properties": [
                        {"name": "stellaris_mt:linkage", "value": "static"},
                        {
                            "name": "stellaris_mt:upstream_commit",
                            "value": "6a53d72d46a1a641d8e5793db37cb2da60e04192",
                        },
                    ],
                },
                {
                    "type": "library",
                    "bom-ref": "pkg:generic/microsoft/msvc-static-crt@14.44",
                    "name": "msvc-static-crt",
                    "version": "14.44",
                    "properties": [{"name": "stellaris_mt:linkage", "value": "static (/MT)"}],
                },
                {
                    "type": "library",
                    "bom-ref": "pkg:generic/windows-os/KERNEL32.DLL@windows-os-provided",
                    "name": "KERNEL32.DLL",
                    "version": "windows-os-provided",
                    "scope": "excluded",
                    "properties": [{"name": "stellaris_mt:dependency_kind", "value": "external-os-runtime"}],
                },
            ],
            "dependencies": [
                {
                    "ref": "pkg:generic/stellaris_mt/version.dll@v1.2.0",
                    "dependsOn": [
                        "pkg:github/microsoft/mimalloc@2.2.7",
                        "pkg:generic/microsoft/msvc-static-crt@14.44",
                        "pkg:generic/windows-os/KERNEL32.DLL@windows-os-provided",
                    ],
                }
            ],
        }
        sbom_m = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:66666666-2222-3333-4444-555555555555",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "library",
                    "bom-ref": "pkg:generic/stellaris_mt/libstellaris_mt.dylib@v1.2.0",
                    "name": "libstellaris_mt.dylib",
                    "version": "v1.2.0",
                    "hashes": [{"alg": "SHA-256", "content": mac_dylib_h}],
                    "properties": [
                        {"name": "stellaris_mt:commit_sha", "value": sha_a},
                        {"name": "stellaris_mt:zip_sha256", "value": mac_zip_h},
                    ],
                }
            },
            "components": [
                {
                    "type": "file",
                    "bom-ref": "pkg:generic/stellaris_mt/macos/install_macos.sh@v1.2.0",
                    "name": "install_macos.sh",
                    "version": "v1.2.0",
                    "hashes": [{"alg": "SHA-256", "content": script_install_h}],
                },
                {
                    "type": "file",
                    "bom-ref": "pkg:generic/stellaris_mt/macos/run_stellaris_mt_macos.command@v1.2.0",
                    "name": "run_stellaris_mt_macos.command",
                    "version": "v1.2.0",
                    "hashes": [{"alg": "SHA-256", "content": script_launch_h}],
                },
                {
                    "type": "library",
                    "bom-ref": "pkg:generic/apple-macos/usr/lib/libSystem.B.dylib@1351.0.0",
                    "name": "/usr/lib/libSystem.B.dylib",
                    "version": "1351.0.0",
                    "scope": "excluded",
                    "properties": [{"name": "stellaris_mt:dependency_kind", "value": "external-os-runtime"}],
                },
            ],
            "dependencies": [
                {
                    "ref": "pkg:generic/stellaris_mt/libstellaris_mt.dylib@v1.2.0",
                    "dependsOn": ["pkg:generic/apple-macos/usr/lib/libSystem.B.dylib@1351.0.0"],
                }
            ],
        }
        rep_w = {
            "schema_version": 1,
            "platform": "win64",
            "overall_status": "passed",
            "provenance": {
                "repository": "tom63001/TrueMultiThreadingStellaris",
                "commit_sha": sha_a,
                "workflow": ALLOWED_CI_WORKFLOW_PATH,
                "event_name": "push",
                "ref": "refs/heads/main",
                "run_id": "90001",
                "run_attempt": 1,
                "candidate_artifact_name": "stellaris-mt-candidate-win64",
                "candidate_artifact_id": "501",
            },
            "subject": {
                "plugin_version": "v1.2.0",
                "zip_name": "stellaris_mt_universal_win64.zip",
                "zip_sha256": zip_h,
                "binary_name": "version.dll",
                "binary_sha256": dll_h,
                "sbom_name": "sbom-win64.cdx.json",
                "sbom_sha256": sbom_w_h,
            },
            "scanners": {
                "defender": {"status": "passed"},
                "clamav": {"status": "passed"},
                "grype": {"status": "passed"},
                "pip_audit": {"status": "passed"},
            },
            "vulnerabilities": {"blocking_findings": [], "applied_exceptions": []},
        }
        rep_m = {
            "schema_version": 1,
            "platform": "macos-arm64",
            "overall_status": "passed",
            "provenance": {
                "repository": "tom63001/TrueMultiThreadingStellaris",
                "commit_sha": sha_a,
                "workflow": ALLOWED_CI_WORKFLOW_PATH,
                "event_name": "push",
                "ref": "refs/heads/main",
                "run_id": "90001",
                "run_attempt": 1,
                "candidate_artifact_name": "stellaris-mt-candidate-macos-arm64",
                "candidate_artifact_id": "502",
            },
            "subject": {
                "plugin_version": "v1.2.0",
                "zip_name": "stellaris_mt_v462_macos_arm64.zip",
                "zip_sha256": mac_zip_h,
                "binary_name": "libstellaris_mt.dylib",
                "binary_sha256": mac_dylib_h,
                "sbom_name": "sbom-macos-arm64.cdx.json",
                "sbom_sha256": sbom_m_h,
            },
            "scanners": {
                "defender": {"status": "not_applicable_platform"},
                "clamav": {"status": "passed"},
                "grype": {"status": "passed"},
                "pip_audit": {"status": "passed"},
            },
            "vulnerabilities": {"blocking_findings": [], "applied_exceptions": []},
        }
        ci_meta = {
            "id": 90001,
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "success",
            "path": ALLOWED_CI_WORKFLOW_PATH,
            "event": "push",
            "head_branch": "main",
            "head_sha": sha_a,
            "repository_full_name": "tom63001/TrueMultiThreadingStellaris",
            "head_repository_full_name": "tom63001/TrueMultiThreadingStellaris",
            "jobs": [
                {"name": REQUIRED_CI_SECURITY_JOB_NAMES[0], "status": "completed", "conclusion": "success", "run_attempt": 1},
                {"name": REQUIRED_CI_SECURITY_JOB_NAMES[1], "status": "completed", "conclusion": "success", "run_attempt": 1},
            ],
            "artifacts": [
                {"id": 501, "name": "stellaris-mt-candidate-win64", "expired": False},
                {"id": 502, "name": "stellaris-mt-candidate-macos-arm64", "expired": False},
                {"id": 503, "name": "stellaris-mt-security-reports", "expired": False},
            ],
        }
        return {
            "tag": "v1.2.0",
            "tag_commit_sha": sha_a,
            "expected_repository": "tom63001/TrueMultiThreadingStellaris",
            "expected_candidate_run_id": "90001",
            "ci_run_metadata": ci_meta,
            "repo_root": repo_root,
            "lockfile_path": None,
            "actual_win64_zip_sha256": zip_h,
            "actual_win64_dll_sha256": dll_h,
            "standalone_win64_dll_sha256": dll_h,
            "win64_extracted_files_sha256": {"version.dll": dll_h},
            "actual_macos_zip_sha256": mac_zip_h,
            "actual_macos_dylib_sha256": mac_dylib_h,
            "standalone_macos_dylib_sha256": mac_dylib_h,
            "macos_extracted_files_sha256": {
                "libstellaris_mt.dylib": mac_dylib_h,
                "install_macos.sh": script_install_h,
                "run_stellaris_mt_macos.command": script_launch_h,
            },
            "sbom_win64": sbom_w,
            "sbom_win64_sha256": sbom_w_h,
            "sbom_macos": sbom_m,
            "sbom_macos_sha256": sbom_m_h,
            "security_report_win64": rep_w,
            "security_report_macos": rep_m,
            "now_utc": datetime.datetime(2026, 12, 14, 12, 0, 0, tzinfo=datetime.timezone.utc),
        }

    validate_supply_chain_release_gate(**base_sc_kwargs())
    print("  [PASS] Valid supply-chain CI provenance + dual-platform SBOMs + security reports pass")

    sc_negatives = [
        (
            "pr_event_ci_run_rejected",
            lambda kw: kw["ci_run_metadata"].update(event="pull_request"),
        ),
        (
            "pr_event_security_report_rejected",
            lambda kw: kw["security_report_win64"]["provenance"].update(event_name="pull_request"),
        ),
        (
            "swapped_other_ci_run_id_report_rejected",
            lambda kw: kw["security_report_win64"]["provenance"].update(run_id="99999"),
        ),
        (
            "swapped_other_commit_report_rejected",
            lambda kw: kw["security_report_macos"]["provenance"].update(commit_sha=sha_b),
        ),
        (
            "tampered_1byte_win64_zip_rejected",
            lambda kw: kw.update(actual_win64_zip_sha256="f" * 64),
        ),
        (
            "tampered_1byte_macos_zip_rejected",
            lambda kw: kw.update(actual_macos_zip_sha256="e" * 64),
        ),
        (
            "missing_mimalloc_in_win64_sbom_rejected",
            lambda kw: kw["sbom_win64"].update(
                components=[c for c in kw["sbom_win64"]["components"] if c["name"] != "mimalloc"]
            ),
        ),
        (
            "security_job_not_succeeded_rejected",
            lambda kw: kw["ci_run_metadata"]["jobs"][0].update(conclusion="failure"),
        ),
        (
            "expired_exception_at_release_time_rejected",
            lambda kw: kw["security_report_win64"]["vulnerabilities"].update(
                applied_exceptions=[
                    {
                        "id": "CVE-2099-0001",
                        "expires_at": "2026-12-01T00:00:00Z",
                    }
                ]
            ),
        ),
    ]

    for sc_name, sc_mut in sc_negatives:
        sc_kw = copy.deepcopy(base_sc_kwargs())
        sc_mut(sc_kw)
        sc_failed = False
        try:
            validate_supply_chain_release_gate(**sc_kw)
        except ReleaseGateError:
            sc_failed = True
        if not sc_failed:
            print(f"  [FAIL] Supply-chain negative case '{sc_name}' unexpectedly passed!")
            return 1
        print(f"  [PASS] Supply-chain negative case '{sc_name}' cleanly rejected")

    print("=== verify_release_gate.py Self-Test Summary: 0 failure(s) ===")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    default_repo_root = os.path.abspath(os.path.join(SCRIPT_DIR, "..", ".."))
    parser = argparse.ArgumentParser(description="Pre-Release Immutability, Live-Evidence & Supply-Chain Gate")
    parser.add_argument("--selftest", action="store_true", help="Run offline P0-01/P0-02/Supply-Chain self-tests")
    parser.add_argument("--parse-ls-remote", action="store_true", help="Read git ls-remote stdin and print peeled SHA")
    parser.add_argument("--compute-is-latest", action="store_true", help="Print 'true' or 'false' for --latest")
    parser.add_argument("--existing-tags-json", default="[]", help="JSON array of existing release tag names")
    parser.add_argument("--repo-root", default=default_repo_root)
    parser.add_argument("--lockfile", default="")
    parser.add_argument("--repository", default="")
    parser.add_argument("--candidate-run-id", default="")
    parser.add_argument("--ci-run-metadata-file", default="")
    parser.add_argument("--tag", default="")
    parser.add_argument("--tag-commit-sha", default="")
    parser.add_argument("--checked-out-sha", default="")
    parser.add_argument("--candidate-run-sha", default="")
    parser.add_argument("--current-remote-tag-sha", default="")
    parser.add_argument("--version-header", default="")
    parser.add_argument("--zip-path", default="")
    parser.add_argument("--standalone-dll-path", default="")
    parser.add_argument("--macos-zip-path", default="")
    parser.add_argument("--standalone-dylib-path", default="")
    parser.add_argument("--sbom-win64", default="")
    parser.add_argument("--sbom-macos", default="")
    parser.add_argument("--security-report-win64", default="")
    parser.add_argument("--security-report-macos", default="")
    parser.add_argument("--release-exists", choices=["true", "false"], default="false")
    parser.add_argument("--evidence-json", default="")
    parser.add_argument("--evidence-file", default="")
    args = parser.parse_args(argv)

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
        dll_sha, zip_sha, win_files_sha = _verify_platform_zip_safely(args.zip_path, "win64")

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

        # Mandatory supply-chain gate verification (SUPPLY_CHAIN_SECURITY §1–§5)
        for req_flag, req_val in (
            ("--repository", args.repository),
            ("--candidate-run-id", args.candidate_run_id),
            ("--ci-run-metadata-file", args.ci_run_metadata_file),
            ("--standalone-dll-path", args.standalone_dll_path),
            ("--macos-zip-path", args.macos_zip_path),
            ("--standalone-dylib-path", args.standalone_dylib_path),
            ("--sbom-win64", args.sbom_win64),
            ("--sbom-macos", args.sbom_macos),
            ("--security-report-win64", args.security_report_win64),
            ("--security-report-macos", args.security_report_macos),
        ):
            if not req_val:
                raise ReleaseGateError(
                    f"Missing mandatory supply-chain release gate input {req_flag}!"
                )

        for label, fpath in (
            ("CI run metadata", args.ci_run_metadata_file),
            ("standalone version.dll", args.standalone_dll_path),
            ("standalone libstellaris_mt.dylib", args.standalone_dylib_path),
            ("sbom-win64.cdx.json", args.sbom_win64),
            ("sbom-macos-arm64.cdx.json", args.sbom_macos),
            ("security-report-win64.json", args.security_report_win64),
            ("security-report-macos-arm64.json", args.security_report_macos),
        ):
            if not os.path.isfile(fpath):
                raise ReleaseGateError(f"Missing mandatory supply-chain file ({label}): {fpath}")

        mac_dylib_sha, mac_zip_sha, mac_files_sha = _verify_platform_zip_safely(
            args.macos_zip_path, "macos-arm64"
        )
        standalone_dll_sha = sha256_file(args.standalone_dll_path)
        standalone_dylib_sha = sha256_file(args.standalone_dylib_path)
        sbom_win_sha = sha256_file(args.sbom_win64)
        sbom_mac_sha = sha256_file(args.sbom_macos)

        with open(args.ci_run_metadata_file, "r", encoding="utf-8") as cmf:
            ci_run_meta = json.load(cmf)
        with open(args.sbom_win64, "r", encoding="utf-8") as swf:
            sbom_win_doc = json.load(swf)
        with open(args.sbom_macos, "r", encoding="utf-8") as smf:
            sbom_mac_doc = json.load(smf)
        with open(args.security_report_win64, "r", encoding="utf-8") as rwf:
            rep_win_doc = json.load(rwf)
        with open(args.security_report_macos, "r", encoding="utf-8") as rmf:
            rep_mac_doc = json.load(rmf)

        validate_supply_chain_release_gate(
            tag=args.tag,
            tag_commit_sha=args.tag_commit_sha,
            expected_repository=args.repository,
            expected_candidate_run_id=args.candidate_run_id,
            ci_run_metadata=ci_run_meta,
            repo_root=args.repo_root,
            lockfile_path=args.lockfile or None,
            actual_win64_zip_sha256=zip_sha,
            actual_win64_dll_sha256=dll_sha,
            standalone_win64_dll_sha256=standalone_dll_sha,
            win64_extracted_files_sha256=win_files_sha,
            actual_macos_zip_sha256=mac_zip_sha,
            actual_macos_dylib_sha256=mac_dylib_sha,
            standalone_macos_dylib_sha256=standalone_dylib_sha,
            macos_extracted_files_sha256=mac_files_sha,
            sbom_win64=sbom_win_doc,
            sbom_win64_sha256=sbom_win_sha,
            sbom_macos=sbom_mac_doc,
            sbom_macos_sha256=sbom_mac_sha,
            security_report_win64=rep_win_doc,
            security_report_macos=rep_mac_doc,
        )

        print(f"[PASS] Release & Supply-Chain gate verified for {args.tag} @ {args.tag_commit_sha}")
        print(f"       version.dll SHA-256            = {dll_sha}")
        print(f"       win64 ZIP SHA-256              = {zip_sha}")
        print(f"       libstellaris_mt.dylib SHA-256  = {mac_dylib_sha}")
        print(f"       macOS ZIP SHA-256              = {mac_zip_sha}")
        print(f"       sbom-win64.cdx.json SHA-256    = {sbom_win_sha}")
        print(f"       sbom-macos-arm64.cdx.json      = {sbom_mac_sha}")
        return 0
    except ReleaseGateError as exc:
        print(f"[RELEASE GATE BLOCKED] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
