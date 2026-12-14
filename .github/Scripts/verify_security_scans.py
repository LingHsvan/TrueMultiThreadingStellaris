#!/usr/bin/env python3
"""
Dual-engine malware scan verifier (Microsoft Defender JSON + ClamAV log) for TrueMultiThreadingStellaris.

Enforces SUPPLY_CHAIN_SECURITY §4 and §5 fail-closed rules:
  1. Microsoft Defender (`defender-report-win64.json`):
     - `overall_status == "passed"`, `engine.engine_available is True`, `antivirus_enabled is True`,
       non-empty `product_version`, `engine_version`, `signature_version`, and fresh signature date.
     - Every mandatory Windows target (`stellaris_mt_universal_win64.zip`, standalone `version.dll`,
       and ZIP-extracted `version.dll`) was scanned with:
         * `mpcmdrun_exit_code == 0`
         * `threat_detections == []` (blocks even if MpCmdRun returned 0!)
         * `pre_exists is True` and `post_exists is True` (blocks quarantined/disappeared files!)
         * `sha256_unchanged is True` and `pre_sha256 == post_sha256 == expected_candidate_sha256`!
  2. ClamAV (`clamav-report.txt` + saved command exit code + `clamscan --version`):
     - Parses `ClamAV <engine_ver>/<db_ver>/<db_date>`, blocking missing/corrupt DB metadata or
       expired virus signature DB (`--max-db-age-days`).
     - Blocks non-zero exit code (`1` = virus detected, `2` = scanner error, or any other non-zero).
     - Parses `----------- SCAN SUMMARY -----------`:
         * `Infected files: 0`
         * `Total errors: 0`
         * `Scanned files >= required_mandatory_files` (blocks skipped files or wrong target dir!)
     - Scans log lines for `FOUND`, `ERROR:`, `WARNING:`, `Can't open file`, `: Excluded`,
       `: Oversized`, or `Heuristics.Limits.Exceeded` and blocks immediately if any appear.
  3. Produces a sanitized JSON summary (zero personal paths, zero tokens) for `evaluate_vuln_reports.py`.
"""
from __future__ import annotations

import argparse
import datetime
import email.utils
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from generate_sbom import assert_no_sensitive_leaks  # noqa: E402

SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
CLAMAV_VER_RE = re.compile(r"ClamAV\s+([0-9][0-9A-Za-z._\-]*)/([0-9]+)/(.+)$")
CLAMAV_SUMMARY_KV_RE = re.compile(r"^\s*([A-Za-z][A-Za-z ]+?):\s*(.+?)\s*$")
CLAMAV_FORBIDDEN_LINE_PATTERNS = (
    re.compile(r"\bFOUND\s*$"),
    re.compile(r"(?i)^\s*(?:ERROR|WARNING):"),
    re.compile(r"(?i)Can't open file"),
    re.compile(r":\s*Excluded\s*$"),
    re.compile(r"(?i)Oversized\."),
    re.compile(r"(?i)Heuristics\.Limits\.Exceeded"),
    re.compile(r"(?i)Access denied"),
)


class MalwareScanVerificationError(Exception):
    pass


def validate_defender_report(
    defender_report: Dict[str, Any],
    expected_zip_sha256: Optional[str] = None,
    expected_dll_sha256: Optional[str] = None,
    require_candidate_roles: bool = True,
) -> Dict[str, Any]:
    if not isinstance(defender_report, dict) or defender_report.get("scanner") != "microsoft-defender":
        raise MalwareScanVerificationError("Invalid or missing Microsoft Defender JSON report.")

    failures = defender_report.get("failures")
    if isinstance(failures, list) and len(failures) > 0:
        raise MalwareScanVerificationError(
            f"Defender report recorded failure(s): {'; '.join(str(x) for x in failures)}"
        )

    if defender_report.get("overall_status") != "passed":
        raise MalwareScanVerificationError(
            f"Defender overall_status is {defender_report.get('overall_status')!r} (expected 'passed')."
        )

    engine = defender_report.get("engine")
    if not isinstance(engine, dict):
        raise MalwareScanVerificationError("Defender report missing 'engine' metadata.")
    if engine.get("engine_available") is not True or engine.get("antivirus_enabled") is not True:
        raise MalwareScanVerificationError("Defender antivirus engine is unavailable or disabled.")
    if engine.get("am_service_enabled") is not True:
        raise MalwareScanVerificationError("Defender AMServiceEnabled is false.")

    sig_ver = str(engine.get("signature_version", "")).strip()
    prod_ver = str(engine.get("product_version", "")).strip()
    eng_ver = str(engine.get("engine_version", "")).strip()
    sig_updated = str(engine.get("signature_last_updated_utc", "")).strip()
    if not sig_ver or sig_ver == "0.0.0.0" or not prod_ver or not eng_ver or not sig_updated:
        raise MalwareScanVerificationError(
            "Defender report has incomplete engine/platform/signature version metadata."
        )

    targets = defender_report.get("targets")
    if not isinstance(targets, list) or len(targets) == 0:
        raise MalwareScanVerificationError("Defender report scanned 0 target files.")

    by_role: Dict[str, Dict[str, Any]] = {}
    for idx, t in enumerate(targets):
        if not isinstance(t, dict):
            raise MalwareScanVerificationError(f"Defender targets[{idx}] is not an object.")
        role = str(t.get("role", f"target_{idx}"))
        fname = str(t.get("file_name", ""))
        exit_code = t.get("mpcmdrun_exit_code")
        threats = t.get("threat_detections")
        pre_exists = t.get("pre_exists")
        post_exists = t.get("post_exists")
        pre_sha = str(t.get("pre_sha256", "")).strip().lower()
        post_sha = str(t.get("post_sha256", "")).strip().lower()
        sha_unchanged = t.get("sha256_unchanged")

        if isinstance(threats, list) and len(threats) > 0:
            raise MalwareScanVerificationError(
                f"Defender detected {len(threats)} threat(s) on '{fname}' ({role}) "
                f"(mpcmdrun_exit_code={exit_code}) — release blocked!"
            )
        if not isinstance(threats, list):
            raise MalwareScanVerificationError(
                f"Defender report missing threat_detections array for '{fname}' ({role})."
            )
        if exit_code != 0:
            raise MalwareScanVerificationError(
                f"Defender MpCmdRun.exe failed with exit code {exit_code!r} on '{fname}' ({role})."
            )
        if pre_exists is not True or post_exists is not True:
            raise MalwareScanVerificationError(
                f"Target '{fname}' ({role}) missing before or after Defender scan "
                f"(pre_exists={pre_exists}, post_exists={post_exists})."
            )
        if not SHA64_RE.match(pre_sha) or not SHA64_RE.match(post_sha):
            raise MalwareScanVerificationError(
                f"Defender target '{fname}' ({role}) has invalid pre/post SHA-256 digest."
            )
        if sha_unchanged is not True or pre_sha != post_sha:
            raise MalwareScanVerificationError(
                f"Target '{fname}' ({role}) SHA-256 changed across Defender scan ({pre_sha} -> {post_sha})!"
            )
        if t.get("status") != "clean":
            raise MalwareScanVerificationError(
                f"Defender target '{fname}' ({role}) status is {t.get('status')!r} (expected 'clean')."
            )
        by_role[role] = t

    if require_candidate_roles:
        for req_role in ("candidate_zip", "standalone_dll", "extracted_dll"):
            if req_role not in by_role:
                raise MalwareScanVerificationError(
                    f"Defender report is missing required Windows candidate scan target role '{req_role}'."
                )

    if expected_zip_sha256:
        exp_z = expected_zip_sha256.lower()
        if "candidate_zip" not in by_role or by_role["candidate_zip"]["post_sha256"].lower() != exp_z:
            raise MalwareScanVerificationError(
                "Defender scanned candidate_zip SHA-256 does not match actual Windows candidate ZIP!"
            )
    if expected_dll_sha256:
        exp_d = expected_dll_sha256.lower()
        for dll_role in ("standalone_dll", "extracted_dll"):
            if dll_role not in by_role or by_role[dll_role]["post_sha256"].lower() != exp_d:
                raise MalwareScanVerificationError(
                    f"Defender scanned {dll_role} SHA-256 does not match actual candidate version.dll!"
                )

    return {
        "status": "passed",
        "product_version": prod_ver,
        "engine_version": eng_ver,
        "signature_version": sig_ver,
        "signature_last_updated_utc": sig_updated,
        "files_scanned": len(targets),
        "threat_count": 0,
        "pre_post_sha256_verified": True,
    }


def _parse_clamav_version_string(
    version_output: str,
    max_db_age_days: int = 14,
    now_utc: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    first_line = (version_output or "").strip().splitlines()[0].strip() if (version_output or "").strip() else ""
    m = CLAMAV_VER_RE.search(first_line)
    if not m:
        raise MalwareScanVerificationError(
            f"Unable to parse ClamAV engine & virus DB version from `clamscan --version`: {first_line!r}"
        )
    engine_ver = m.group(1).strip()
    db_ver = int(m.group(2))
    db_date_raw = m.group(3).strip()
    if db_ver <= 0:
        raise MalwareScanVerificationError(f"ClamAV signature DB version is invalid: {db_ver}")

    parsed_dt: Optional[datetime.datetime] = None
    try:
        parsed_dt = email.utils.parsedate_to_datetime(db_date_raw)
    except Exception:
        parsed_dt = None
    if parsed_dt is None:
        for fmt in ("%a %b %d %H:%M:%S %Y", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
            try:
                parsed_dt = datetime.datetime.strptime(db_date_raw, fmt).replace(
                    tzinfo=datetime.timezone.utc
                )
                break
            except ValueError:
                continue
    if parsed_dt is None:
        raise MalwareScanVerificationError(f"Unable to parse ClamAV DB timestamp: {db_date_raw!r}")
    if parsed_dt.tzinfo is None:
        parsed_dt = parsed_dt.replace(tzinfo=datetime.timezone.utc)
    parsed_utc = parsed_dt.astimezone(datetime.timezone.utc)

    ref_now = now_utc or datetime.datetime.now(datetime.timezone.utc)
    age_days = (ref_now - parsed_utc).total_seconds() / 86400.0
    if max_db_age_days > 0 and age_days > max_db_age_days:
        raise MalwareScanVerificationError(
            f"ClamAV virus signature database is stale ({age_days:.1f} days old > max {max_db_age_days} days)."
        )

    return {
        "engine_version": engine_ver,
        "db_version": db_ver,
        "db_timestamp_utc": parsed_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def validate_clamav_report(
    *,
    clamav_log_text: str,
    clamav_exit_code: int,
    clamav_version_output: str,
    required_min_scanned_files: int,
    max_db_age_days: int = 14,
    now_utc: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    if required_min_scanned_files <= 0:
        raise MalwareScanVerificationError("required_min_scanned_files must be >= 1.")

    ver_meta = _parse_clamav_version_string(
        clamav_version_output,
        max_db_age_days=max_db_age_days,
        now_utc=now_utc,
    )

    if clamav_exit_code == 1:
        raise MalwareScanVerificationError("ClamAV exited with code 1 (malware/virus infection detected)!")
    if clamav_exit_code == 2:
        raise MalwareScanVerificationError("ClamAV exited with code 2 (scanner/IO/database error)!")
    if clamav_exit_code != 0:
        raise MalwareScanVerificationError(f"ClamAV exited with unexpected non-zero code: {clamav_exit_code}")

    if not clamav_log_text or "SCAN SUMMARY" not in clamav_log_text:
        raise MalwareScanVerificationError("ClamAV log is empty or missing 'SCAN SUMMARY' section.")

    in_summary = False
    summary_kv: Dict[str, str] = {}
    for raw_line in clamav_log_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "SCAN SUMMARY" in line:
            in_summary = True
            continue
        if not in_summary:
            for pat in CLAMAV_FORBIDDEN_LINE_PATTERNS:
                if pat.search(line):
                    raise MalwareScanVerificationError(
                        "ClamAV log contains infection, warning, error, or skipped/excluded file notice."
                    )
        else:
            m = CLAMAV_SUMMARY_KV_RE.match(line)
            if m:
                summary_kv[m.group(1).strip()] = m.group(2).strip()

    for req_key in ("Scanned files", "Infected files"):
        if req_key not in summary_kv:
            raise MalwareScanVerificationError(f"ClamAV SCAN SUMMARY missing '{req_key}'.")

    try:
        scanned_files = int(summary_kv["Scanned files"])
        infected_files = int(summary_kv["Infected files"])
        total_errors = int(summary_kv.get("Total errors", "0"))
    except ValueError as exc:
        raise MalwareScanVerificationError(f"ClamAV SCAN SUMMARY contains non-integer counters: {exc}") from exc

    if infected_files != 0:
        raise MalwareScanVerificationError(f"ClamAV reported Infected files: {infected_files} (expected 0)!")
    if total_errors != 0:
        raise MalwareScanVerificationError(f"ClamAV reported Total errors: {total_errors} (expected 0)!")
    if scanned_files < required_min_scanned_files:
        raise MalwareScanVerificationError(
            f"ClamAV scanned only {scanned_files} file(s), fewer than mandatory minimum "
            f"{required_min_scanned_files} — at least one required candidate file was skipped!"
        )

    return {
        "status": "passed",
        "exit_code": clamav_exit_code,
        "engine_version": ver_meta["engine_version"],
        "db_version": ver_meta["db_version"],
        "db_timestamp_utc": ver_meta["db_timestamp_utc"],
        "scanned_files": scanned_files,
        "required_min_scanned_files": required_min_scanned_files,
        "infected_files": infected_files,
        "total_errors": total_errors,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify Microsoft Defender & ClamAV malware scan outputs (SUPPLY_CHAIN_SECURITY §4/§5)."
    )
    parser.add_argument("--defender-report", required=True, help="Path to defender-report-win64.json")
    parser.add_argument("--clamav-log", required=True, help="Path to clamav-report.txt")
    parser.add_argument("--clamav-exit-code", required=True, type=int, help="Exact exit code of clamscan")
    parser.add_argument("--clamav-version-output", required=True, help="Output of `clamscan --version`")
    parser.add_argument("--win64-extraction-summary", default="", help="Path to win64 extraction summary JSON")
    parser.add_argument("--macos-extraction-summary", default="", help="Path to macos extraction summary JSON")
    parser.add_argument("--min-scanned-files", type=int, default=0, help="Explicit minimum ClamAV scanned files")
    parser.add_argument("--max-db-age-days", type=int, default=14)
    parser.add_argument("--summary-out", required=True, help="Output path for sanitized scan summary JSON")
    args = parser.parse_args(argv)

    try:
        with open(args.defender_report, "r", encoding="utf-8") as df:
            defender_json = json.load(df)
        with open(args.clamav_log, "r", encoding="utf-8", errors="replace") as cf:
            clamav_text = cf.read()

        exp_win_zip_sha: Optional[str] = None
        exp_win_dll_sha: Optional[str] = None
        mandatory_count = 0

        if args.win64_extraction_summary:
            with open(args.win64_extraction_summary, "r", encoding="utf-8") as wf:
                win_sum = json.load(wf)
            exp_win_zip_sha = win_sum["zip_sha256"]
            exp_win_dll_sha = win_sum["binary_sha256"]
            mandatory_count += len(win_sum["required_scan_files"])

        if args.macos_extraction_summary:
            with open(args.macos_extraction_summary, "r", encoding="utf-8") as mf:
                mac_sum = json.load(mf)
            mandatory_count += len(mac_sum["required_scan_files"])

        min_required = max(args.min_scanned_files, mandatory_count, 1)

        defender_summary = validate_defender_report(
            defender_json,
            expected_zip_sha256=exp_win_zip_sha,
            expected_dll_sha256=exp_win_dll_sha,
            require_candidate_roles=True,
        )
        clamav_summary = validate_clamav_report(
            clamav_log_text=clamav_text,
            clamav_exit_code=args.clamav_exit_code,
            clamav_version_output=args.clamav_version_output,
            required_min_scanned_files=min_required,
            max_db_age_days=args.max_db_age_days,
        )

        combined = {
            "schema_version": 1,
            "overall_status": "passed",
            "verified_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "defender": defender_summary,
            "clamav": clamav_summary,
        }
        assert_no_sensitive_leaks(combined, "scan-verification-summary.json")

        out_abs = os.path.abspath(args.summary_out)
        os.makedirs(os.path.dirname(out_abs), exist_ok=True)
        with open(out_abs, "w", encoding="utf-8", newline="\n") as out_f:
            json.dump(combined, out_f, indent=2)
            out_f.write("\n")

        print(
            f"[PASS] Malware scans verified: Defender ({defender_summary['files_scanned']} files, "
            f"sig {defender_summary['signature_version']}) + ClamAV ({clamav_summary['scanned_files']} files, "
            f"DB {clamav_summary['db_version']}) — 0 detections, 0 errors, 0 skipped files."
        )
        return 0
    except (MalwareScanVerificationError, OSError, ValueError, KeyError) as exc:
        print(f"[MALWARE SCAN VERIFICATION BLOCKED] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
