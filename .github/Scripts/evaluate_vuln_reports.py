#!/usr/bin/env python3
"""
Known-vulnerability report evaluator, time-bounded exception enforcer, and security-report generator.

Enforces SUPPLY_CHAIN_SECURITY §3 and §5 fail-closed rules:
  - Evaluates each scanner command independently with its saved exit code (`grype` on Windows SBOM,
    `grype` on macOS SBOM, and `pip-audit` on Python requirement lockfiles) so a later zero exit
    code NEVER masks an earlier failure.
  - Blocks immediately on:
      * Missing/invalid JSON report, missing vulnerability DB descriptor, or scanner error exit code.
      * Any `Critical` or `High` vulnerability not covered by a valid, UNEXPIRED entry in
        `security/vuln-exceptions.json`.
      * Any vulnerability with missing, empty, or `Unknown` severity (never auto-downgraded to Low!).
      * Any matched exception whose `expires_at` is `<= evaluation_time_utc` (expired exceptions fail closed!).
  - Inventories SBOM components not covered by public OSV/NVD ecosystem matchers under
    `unrecognized_components`.
  - Produces sanitized, privacy-checked `security-report-win64.json` and
    `security-report-macos-arm64.json` binding exact CI run provenance (`repository`, `commit_sha`,
    `workflow`, `event_name`, `ref`, `run_id`, `run_attempt`, `candidate_artifact_id`), candidate
    ZIP & binary SHA-256 digests, SBOM SHA-256 digests, Defender/ClamAV/Grype/pip-audit versions,
    findings, and applied exceptions.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from extract_and_verify_candidate import sha256_file  # noqa: E402
from generate_sbom import assert_no_sensitive_leaks  # noqa: E402

SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^([0-9a-f]{40}|[0-9a-f]{64})$")
RECOGNIZED_PURL_PREFIXES = (
    "pkg:github/",
    "pkg:pypi/",
    "pkg:cargo/",
    "pkg:npm/",
    "pkg:golang/",
    "pkg:maven/",
    "pkg:nuget/",
    "pkg:deb/",
    "pkg:rpm/",
    "pkg:apk/",
)
NON_BLOCKING_SEVERITIES = {"medium", "low", "negligible"}
BLOCKING_KNOWN_SEVERITIES = {"critical", "high"}


class VulnerabilityEvaluationError(Exception):
    pass


def parse_utc_timestamp(ts_str: str, field_name: str = "timestamp") -> datetime.datetime:
    if not isinstance(ts_str, str) or not ts_str.strip():
        raise VulnerabilityEvaluationError(f"Missing or empty {field_name}.")
    raw = ts_str.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%d"):
        try:
            dt = datetime.datetime.strptime(raw, fmt)
            return dt.replace(tzinfo=datetime.timezone.utc)
        except ValueError:
            continue
    try:
        iso = raw.replace("Z", "+00:00")
        dt = datetime.datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            raise VulnerabilityEvaluationError(f"{field_name} must include UTC timezone ('Z'): {raw!r}")
        return dt.astimezone(datetime.timezone.utc)
    except VulnerabilityEvaluationError:
        raise
    except Exception as exc:
        raise VulnerabilityEvaluationError(
            f"Invalid ISO-8601 UTC timestamp in {field_name}: {raw!r}"
        ) from exc


def load_and_validate_exceptions(exceptions_path: str) -> List[Dict[str, Any]]:
    if not os.path.isfile(exceptions_path):
        raise VulnerabilityEvaluationError(f"Missing vulnerability exceptions file: {exceptions_path}")
    try:
        with open(exceptions_path, "r", encoding="utf-8") as f:
            doc = json.load(f)
    except Exception as exc:
        raise VulnerabilityEvaluationError(f"Invalid JSON in {exceptions_path}: {exc}") from exc

    if not isinstance(doc, dict) or doc.get("schema_version") != 1:
        raise VulnerabilityEvaluationError("vuln-exceptions.json must have schema_version == 1.")
    entries = doc.get("exceptions")
    if not isinstance(entries, list):
        raise VulnerabilityEvaluationError("vuln-exceptions.json 'exceptions' must be a JSON list.")

    validated: List[Dict[str, Any]] = []
    seen_keys: Set[Tuple[str, str, str]] = set()
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise VulnerabilityEvaluationError(f"exceptions[{idx}] must be an object.")
        for req in ("id", "purl", "component", "affected_version", "evidence", "approved_by", "expires_at"):
            val = entry.get(req)
            if not isinstance(val, str) or not val.strip():
                raise VulnerabilityEvaluationError(
                    f"exceptions[{idx}] has missing or empty required field '{req}'."
                )
        if not entry["purl"].startswith("pkg:"):
            raise VulnerabilityEvaluationError(
                f"exceptions[{idx}] ('{entry['id']}') purl must start with 'pkg:': {entry['purl']!r}"
            )
        expires_dt = parse_utc_timestamp(entry["expires_at"], f"exceptions[{idx}].expires_at")
        dedup_key = (entry["id"].strip(), entry["purl"].strip(), entry["affected_version"].strip())
        if dedup_key in seen_keys:
            raise VulnerabilityEvaluationError(f"Duplicate exception entry: {dedup_key}")
        seen_keys.add(dedup_key)

        normalized = {k: entry[k].strip() for k in (
            "id",
            "purl",
            "component",
            "affected_version",
            "evidence",
            "approved_by",
            "expires_at",
        )}
        normalized["_expires_dt"] = expires_dt
        validated.append(normalized)
    return validated


def _match_exception(
    *,
    vuln_ids: Set[str],
    component_name: str,
    component_version: str,
    component_purl: str,
    exceptions: List[Dict[str, Any]],
    eval_time_utc: datetime.datetime,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Search for a matching exception.
    Returns `(public_exception_record, expired_error_message)`.
    """
    norm_ids = {v.upper() for v in vuln_ids if v}
    for exc in exceptions:
        if exc["id"].upper() not in norm_ids:
            continue
        if exc["affected_version"] != component_version:
            continue
        comp_matches = exc["component"].lower() == component_name.lower()
        purl_matches = bool(component_purl) and (exc["purl"] == component_purl)
        if not (comp_matches or purl_matches):
            continue

        if exc["_expires_dt"] <= eval_time_utc:
            return None, (
                f"Vulnerability exception '{exc['id']}' for {component_name}@{component_version} "
                f"EXPIRED at {exc['expires_at']} (evaluated at {eval_time_utc.strftime('%Y-%m-%dT%H:%M:%SZ')})!"
            )

        return (
            {
                "id": exc["id"],
                "purl": exc["purl"],
                "component": exc["component"],
                "affected_version": exc["affected_version"],
                "approved_by": exc["approved_by"],
                "expires_at": exc["expires_at"],
                "evidence": exc["evidence"],
            },
            None,
        )
    return None, None


def evaluate_grype_report(
    *,
    platform: str,
    grype_json_path: str,
    grype_exit_code: int,
    exceptions: List[Dict[str, Any]],
    eval_time_utc: datetime.datetime,
) -> Dict[str, Any]:
    if not os.path.isfile(grype_json_path):
        raise VulnerabilityEvaluationError(f"Missing Grype report for {platform}: {grype_json_path}")

    try:
        with open(grype_json_path, "r", encoding="utf-8") as gf:
            doc = json.load(gf)
    except Exception as exc:
        raise VulnerabilityEvaluationError(
            f"Grype report for {platform} is empty or invalid JSON (exit_code={grype_exit_code}): {exc}"
        ) from exc

    if not isinstance(doc, dict):
        raise VulnerabilityEvaluationError(f"Grype report for {platform} must be a JSON object.")

    descriptor = doc.get("descriptor")
    if not isinstance(descriptor, dict):
        raise VulnerabilityEvaluationError(
            f"Grype report for {platform} missing 'descriptor' metadata (database unavailable)."
        )
    grype_version = str(descriptor.get("version", "")).strip()
    db_info = descriptor.get("db")
    if not grype_version or not isinstance(db_info, dict) or not db_info:
        raise VulnerabilityEvaluationError(
            f"Grype report for {platform} missing tool version or vulnerability database status."
        )
    # In Grype <=0.87 `descriptor.db` has `built`/`schemaVersion`/`checksum`; in newer Grype `descriptor.db.status`
    db_built = str(
        db_info.get("built")
        or (db_info.get("status", {}) if isinstance(db_info.get("status"), dict) else {}).get("built", "")
    ).strip()
    db_schema = db_info.get("schemaVersion") or (
        (db_info.get("status", {}) if isinstance(db_info.get("status"), dict) else {}).get("schemaVersion")
    )
    if not db_built and db_schema is None:
        raise VulnerabilityEvaluationError(
            f"Grype vulnerability database metadata incomplete/unavailable for {platform}."
        )
    if db_info.get("error"):
        raise VulnerabilityEvaluationError(
            f"Grype vulnerability database reported error for {platform}: {db_info.get('error')}"
        )

    # Grype returns 0 on clean/below-threshold, 2 when --fail-on threshold is reached, and 1 (or other) on runtime/DB errors
    if grype_exit_code not in (0, 2):
        raise VulnerabilityEvaluationError(
            f"Grype command for {platform} failed with error exit code {grype_exit_code} (DB or runtime error)."
        )

    matches = doc.get("matches")
    if not isinstance(matches, list):
        raise VulnerabilityEvaluationError(f"Grype report for {platform} missing 'matches' array.")

    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "negligible": 0, "unknown": 0}
    blocking: List[Dict[str, Any]] = []
    non_blocking: List[Dict[str, Any]] = []
    applied_exceptions: List[Dict[str, Any]] = []
    expired_errors: List[str] = []
    saw_high_or_above_raw = False

    for idx, m in enumerate(matches):
        if not isinstance(m, dict):
            raise VulnerabilityEvaluationError(f"Grype {platform} matches[{idx}] is not an object.")
        vuln = m.get("vulnerability")
        artifact = m.get("artifact")
        if not isinstance(vuln, dict) or not isinstance(artifact, dict):
            raise VulnerabilityEvaluationError(
                f"Grype {platform} matches[{idx}] missing 'vulnerability' or 'artifact'."
            )

        vid = str(vuln.get("id", "")).strip()
        if not vid:
            raise VulnerabilityEvaluationError(f"Grype {platform} matches[{idx}] missing vulnerability.id.")
        raw_sev = str(vuln.get("severity", "")).strip()
        sev_lower = raw_sev.lower()

        all_ids: Set[str] = {vid}
        for rel in m.get("relatedVulnerabilities", []) or []:
            if isinstance(rel, dict) and rel.get("id"):
                all_ids.add(str(rel["id"]).strip())

        comp_name = str(artifact.get("name", "")).strip() or "<unnamed>"
        comp_ver = str(artifact.get("version", "")).strip() or "<unversioned>"
        comp_purl = str(artifact.get("purl", "")).strip()
        fix_versions = (
            vuln.get("fix", {}).get("versions", [])
            if isinstance(vuln.get("fix"), dict)
            else []
        )

        record = {
            "source": "grype",
            "id": vid,
            "aliases": sorted(all_ids - {vid}),
            "severity": raw_sev or "MISSING",
            "component": comp_name,
            "version": comp_ver,
            "purl": comp_purl,
            "fix_versions": list(fix_versions) if isinstance(fix_versions, list) else [],
        }

        if sev_lower in counts and sev_lower != "unknown":
            counts[sev_lower] += 1
        else:
            counts["unknown"] += 1

        if sev_lower in NON_BLOCKING_SEVERITIES:
            non_blocking.append(record)
            continue

        # Critical, High, Unknown, or missing severity are ALL blocking unless validly excepted!
        saw_high_or_above_raw = True
        exc_rec, expired_msg = _match_exception(
            vuln_ids=all_ids,
            component_name=comp_name,
            component_version=comp_ver,
            component_purl=comp_purl,
            exceptions=exceptions,
            eval_time_utc=eval_time_utc,
        )
        if expired_msg:
            expired_errors.append(expired_msg)
            blocking.append(record)
        elif exc_rec:
            applied_exceptions.append(exc_rec)
        else:
            if sev_lower not in BLOCKING_KNOWN_SEVERITIES:
                record["block_reason"] = "missing_or_unknown_severity_requires_manual_review"
            else:
                record["block_reason"] = f"unexcepted_{sev_lower}_severity"
            blocking.append(record)

    if grype_exit_code == 2 and not saw_high_or_above_raw:
        raise VulnerabilityEvaluationError(
            f"Grype exited with code 2 on {platform}, but 0 High/Critical/Unknown findings were "
            "present in JSON output — refusing ambiguous scanner failure."
        )

    if expired_errors:
        raise VulnerabilityEvaluationError(" ".join(expired_errors))

    return {
        "scanner_meta": {
            "status": "passed" if not blocking else "blocked",
            "version": grype_version,
            "db_built": db_built,
            "db_schema": db_schema,
            "exit_code": grype_exit_code,
            "severity_counts": counts,
        },
        "blocking": blocking,
        "non_blocking": non_blocking,
        "applied_exceptions": applied_exceptions,
    }


def evaluate_pip_audit_reports(
    *,
    pip_audit_runs: List[Tuple[str, str, int]],
    pip_audit_version: str,
    exceptions: List[Dict[str, Any]],
    eval_time_utc: datetime.datetime,
) -> Dict[str, Any]:
    """
    `pip_audit_runs`: list of `(label, json_path, exit_code)`.
    Enforces SUPPLY_CHAIN_SECURITY §3: missing severity data in pip-audit NEVER auto-downgrades
    to low risk; it blocks for manual review unless covered by an unexpired exception.
    """
    if not pip_audit_runs:
        raise VulnerabilityEvaluationError("At least one pip-audit report is required.")

    total_pkgs = 0
    blocking: List[Dict[str, Any]] = []
    non_blocking: List[Dict[str, Any]] = []
    applied_exceptions: List[Dict[str, Any]] = []
    expired_errors: List[str] = []
    run_summaries: List[Dict[str, Any]] = []

    for label, json_path, exit_code in pip_audit_runs:
        if not os.path.isfile(json_path):
            raise VulnerabilityEvaluationError(
                f"Missing pip-audit JSON report for '{label}' (exit_code={exit_code}): {json_path}"
            )
        try:
            with open(json_path, "r", encoding="utf-8") as pf:
                raw_doc = json.load(pf)
        except Exception as exc:
            raise VulnerabilityEvaluationError(
                f"Invalid JSON in pip-audit report '{label}' (exit_code={exit_code}, DB/network failure): {exc}"
            ) from exc

        if isinstance(raw_doc, dict):
            deps = raw_doc.get("dependencies")
        elif isinstance(raw_doc, list):
            deps = raw_doc
        else:
            deps = None

        if not isinstance(deps, list) or len(deps) == 0:
            raise VulnerabilityEvaluationError(
                f"pip-audit report '{label}' contains 0 audited dependencies (exit_code={exit_code})."
            )

        run_vuln_count = 0
        for idx, dep in enumerate(deps):
            if not isinstance(dep, dict):
                raise VulnerabilityEvaluationError(f"pip-audit '{label}' dependencies[{idx}] is not an object.")
            pkg_name = str(dep.get("name", "")).strip()
            if dep.get("skip_reason"):
                raise VulnerabilityEvaluationError(
                    f"pip-audit '{label}' skipped dependency '{pkg_name}': {dep.get('skip_reason')}"
                )
            pkg_ver = str(dep.get("version", "")).strip()
            if not pkg_name or not pkg_ver:
                raise VulnerabilityEvaluationError(
                    f"pip-audit '{label}' dependencies[{idx}] missing name or version."
                )
            total_pkgs += 1
            pkg_purl = f"pkg:pypi/{pkg_name.lower()}@{pkg_ver}"

            vulns = dep.get("vulns", [])
            if not isinstance(vulns, list):
                raise VulnerabilityEvaluationError(
                    f"pip-audit '{label}' dependency '{pkg_name}' has invalid 'vulns' field."
                )

            for v in vulns:
                if not isinstance(v, dict):
                    raise VulnerabilityEvaluationError(f"pip-audit '{label}' vuln entry is not an object.")
                run_vuln_count += 1
                vid = str(v.get("id", "")).strip()
                if not vid:
                    raise VulnerabilityEvaluationError(f"pip-audit '{label}' vuln on '{pkg_name}' missing 'id'.")
                aliases = [str(a).strip() for a in (v.get("aliases") or []) if str(a).strip()]
                all_ids: Set[str] = {vid} | set(aliases)
                raw_sev = str(v.get("severity", "")).strip()
                sev_lower = raw_sev.lower()
                fix_vers = [str(fv).strip() for fv in (v.get("fix_versions") or []) if str(fv).strip()]

                rec = {
                    "source": f"pip-audit:{label}",
                    "id": vid,
                    "aliases": sorted(set(aliases) - {vid}),
                    "severity": raw_sev or "MISSING",
                    "component": pkg_name,
                    "version": pkg_ver,
                    "purl": pkg_purl,
                    "fix_versions": fix_vers,
                }

                if sev_lower in NON_BLOCKING_SEVERITIES:
                    non_blocking.append(rec)
                    continue

                exc_rec, expired_msg = _match_exception(
                    vuln_ids=all_ids,
                    component_name=pkg_name,
                    component_version=pkg_ver,
                    component_purl=pkg_purl,
                    exceptions=exceptions,
                    eval_time_utc=eval_time_utc,
                )
                if expired_msg:
                    expired_errors.append(expired_msg)
                    blocking.append(rec)
                elif exc_rec:
                    applied_exceptions.append(exc_rec)
                else:
                    if not sev_lower or sev_lower not in BLOCKING_KNOWN_SEVERITIES:
                        rec["block_reason"] = "missing_or_unknown_severity_requires_manual_review"
                    else:
                        rec["block_reason"] = f"unexcepted_{sev_lower}_severity"
                    blocking.append(rec)

        if exit_code != 0 and run_vuln_count == 0:
            raise VulnerabilityEvaluationError(
                f"pip-audit '{label}' failed with exit code {exit_code} and 0 JSON findings "
                "(vulnerability service/network/hash failure)."
            )

        run_summaries.append(
            {
                "target": label,
                "exit_code": exit_code,
                "dependencies_audited": len(deps),
                "vulnerabilities_found": run_vuln_count,
            }
        )

    if expired_errors:
        raise VulnerabilityEvaluationError(" ".join(expired_errors))

    return {
        "scanner_meta": {
            "status": "passed" if not blocking else "blocked",
            "version": pip_audit_version.strip() or "2.9.0",
            "total_dependencies_audited": total_pkgs,
            "runs": run_summaries,
        },
        "blocking": blocking,
        "non_blocking": non_blocking,
        "applied_exceptions": applied_exceptions,
    }


def collect_unrecognized_sbom_components(sbom: Dict[str, Any]) -> List[Dict[str, str]]:
    unrecognized: List[Dict[str, str]] = []
    root = sbom.get("metadata", {}).get("component", {})
    if isinstance(root, dict) and root.get("name"):
        unrecognized.append(
            {
                "name": str(root.get("name")),
                "version": str(root.get("version", "")),
                "bom_ref": str(root.get("bom-ref", "")),
                "reason": "first_party_compiled_binary_covered_by_source_lock_and_malware_scans",
            }
        )

    for comp in sbom.get("components", []) or []:
        if not isinstance(comp, dict):
            continue
        purl = str(comp.get("purl", "")).strip()
        cpe = str(comp.get("cpe", "")).strip()
        has_public_ecosystem = any(purl.startswith(p) for p in RECOGNIZED_PURL_PREFIXES) or cpe.startswith(
            "cpe:2.3:"
        )
        if has_public_ecosystem:
            continue

        props = {
            p["name"]: p["value"]
            for p in (comp.get("properties") or [])
            if isinstance(p, dict) and isinstance(p.get("name"), str) and isinstance(p.get("value"), str)
        }
        if props.get("stellaris_mt:dependency_kind") == "external-os-runtime":
            reason = "external_os_provided_runtime_library_not_bundled"
        elif comp.get("name") == "msvc-static-crt":
            reason = "static_compiler_runtime_requires_msvc_sdk_security_advisory_tracking"
        elif comp.get("type") == "file":
            reason = "first_party_bundled_config_doc_or_shell_script_hashed_in_sbom"
        else:
            reason = "no_public_purl_or_cpe_identifier_in_osv_nvd"

        unrecognized.append(
            {
                "name": str(comp.get("name", "")),
                "version": str(comp.get("version", "")),
                "bom_ref": str(comp.get("bom-ref", "")),
                "reason": reason,
            }
        )
    return unrecognized


def normalize_workflow_path(raw_workflow: str) -> str:
    val = (raw_workflow or "").strip()
    # Convert GITHUB_WORKFLOW_REF like "owner/repo/.github/workflows/ci.yml@refs/heads/main"
    if "@" in val and ".github/workflows/" in val:
        val = val.split("@", 1)[0]
    idx = val.find(".github/workflows/")
    if idx >= 0:
        return val[idx:]
    return val


def build_platform_security_report(
    *,
    platform: str,
    eval_time_utc: datetime.datetime,
    provenance: Dict[str, Any],
    subject: Dict[str, Any],
    defender_meta: Dict[str, Any],
    clamav_meta: Dict[str, Any],
    grype_eval: Dict[str, Any],
    pip_audit_eval: Dict[str, Any],
    unrecognized_components: List[Dict[str, str]],
) -> Dict[str, Any]:
    combined_blocking = list(grype_eval["blocking"]) + list(pip_audit_eval["blocking"])
    combined_non_blocking = list(grype_eval["non_blocking"]) + list(pip_audit_eval["non_blocking"])

    # Deduplicate applied exceptions by (id, purl, affected_version)
    seen_exc: Set[Tuple[str, str, str]] = set()
    combined_exc: List[Dict[str, Any]] = []
    for exc in list(grype_eval["applied_exceptions"]) + list(pip_audit_eval["applied_exceptions"]):
        key = (exc["id"], exc["purl"], exc["affected_version"])
        if key not in seen_exc:
            seen_exc.add(key)
            combined_exc.append(exc)

    overall = "passed" if len(combined_blocking) == 0 else "blocked"

    report = {
        "schema_version": 1,
        "platform": platform,
        "overall_status": overall,
        "generated_at_utc": eval_time_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "provenance": provenance,
        "subject": subject,
        "scanners": {
            "defender": defender_meta,
            "clamav": clamav_meta,
            "grype": grype_eval["scanner_meta"],
            "pip_audit": pip_audit_eval["scanner_meta"],
        },
        "vulnerabilities": {
            "blocking_findings": combined_blocking,
            "non_blocking_findings": combined_non_blocking,
            "applied_exceptions": combined_exc,
        },
        "unrecognized_components": unrecognized_components,
    }
    assert_no_sensitive_leaks(report, f"security-report-{platform}.json")
    return report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate Grype & pip-audit reports with time-bounded exceptions and emit security-report-*.json."
    )
    parser.add_argument("--exceptions-file", required=True, help="Path to security/vuln-exceptions.json")
    parser.add_argument("--grype-win64-json", required=True)
    parser.add_argument("--grype-win64-exit-code", required=True, type=int)
    parser.add_argument("--grype-macos-json", required=True)
    parser.add_argument("--grype-macos-exit-code", required=True, type=int)
    parser.add_argument(
        "--pip-audit-run",
        action="append",
        default=[],
        help="Repeatable '<label>:<json_path>:<exit_code>' (e.g. 'requirements-ci:pip-audit.json:0')",
    )
    parser.add_argument("--pip-audit-version", default="2.9.0")
    parser.add_argument("--sbom-win64", required=True)
    parser.add_argument("--sbom-macos", required=True)
    parser.add_argument("--scan-summary-json", default="", help="Output of verify_security_scans.py")
    parser.add_argument("--win64-extraction-summary", default="")
    parser.add_argument("--macos-extraction-summary", default="")
    parser.add_argument("--rescan-mode", action="store_true", help="Weekly rescan of published Release SBOMs")
    parser.add_argument("--previous-report-win64", default="")
    parser.add_argument("--previous-report-macos", default="")
    parser.add_argument("--repository", required=True)
    parser.add_argument("--commit-sha", required=True)
    parser.add_argument("--workflow", required=True)
    parser.add_argument("--event-name", required=True)
    parser.add_argument("--ref", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True, type=int)
    parser.add_argument("--win64-artifact-id", default="")
    parser.add_argument("--win64-artifact-digest", default="")
    parser.add_argument("--macos-artifact-id", default="")
    parser.add_argument("--macos-artifact-digest", default="")
    parser.add_argument("--evaluation-time-utc", default="")
    parser.add_argument("--report-win64-out", required=True)
    parser.add_argument("--report-macos-out", required=True)
    args = parser.parse_args(argv)

    try:
        eval_dt = (
            parse_utc_timestamp(args.evaluation_time_utc, "--evaluation-time-utc")
            if args.evaluation_time_utc
            else datetime.datetime.now(datetime.timezone.utc)
        )

        commit_sha = args.commit_sha.strip().lower()
        if not COMMIT_RE.match(commit_sha):
            raise VulnerabilityEvaluationError(f"Invalid --commit-sha: {args.commit_sha!r}")

        exceptions = load_and_validate_exceptions(args.exceptions_file)

        parsed_pip_runs: List[Tuple[str, str, int]] = []
        for item in args.pip_audit_run:
            # Split from right twice (`label:path:rc`) so Windows drive letters like `C:\...` work!
            parts = item.rsplit(":", 1)
            if len(parts) != 2:
                raise VulnerabilityEvaluationError(f"Invalid --pip-audit-run spec: {item!r}")
            left, rc_str = parts
            first_colon = left.find(":")
            if first_colon <= 0:
                raise VulnerabilityEvaluationError(f"Invalid --pip-audit-run label:path spec: {item!r}")
            lbl = left[:first_colon].strip()
            jpath = left[first_colon + 1 :].strip()
            parsed_pip_runs.append((lbl, jpath, int(rc_str)))

        with open(args.sbom_win64, "r", encoding="utf-8") as swf:
            sbom_win_doc = json.load(swf)
        with open(args.sbom_macos, "r", encoding="utf-8") as smf:
            sbom_mac_doc = json.load(smf)
        sbom_win_sha = sha256_file(args.sbom_win64)
        sbom_mac_sha = sha256_file(args.sbom_macos)

        grype_win = evaluate_grype_report(
            platform="win64",
            grype_json_path=args.grype_win64_json,
            grype_exit_code=args.grype_win64_exit_code,
            exceptions=exceptions,
            eval_time_utc=eval_dt,
        )
        grype_mac = evaluate_grype_report(
            platform="macos-arm64",
            grype_json_path=args.grype_macos_json,
            grype_exit_code=args.grype_macos_exit_code,
            exceptions=exceptions,
            eval_time_utc=eval_dt,
        )
        pip_eval = evaluate_pip_audit_reports(
            pip_audit_runs=parsed_pip_runs,
            pip_audit_version=args.pip_audit_version,
            exceptions=exceptions,
            eval_time_utc=eval_dt,
        )

        if args.rescan_mode:
            if not args.previous_report_win64 or not args.previous_report_macos:
                raise VulnerabilityEvaluationError(
                    "--rescan-mode requires --previous-report-win64 and --previous-report-macos."
                )
            with open(args.previous_report_win64, "r", encoding="utf-8") as pwf:
                prev_win = json.load(pwf)
            with open(args.previous_report_macos, "r", encoding="utf-8") as pmf:
                prev_mac = json.load(pmf)
            win_subject = dict(prev_win["subject"])
            mac_subject = dict(prev_mac["subject"])
            if win_subject.get("sbom_sha256") != sbom_win_sha:
                raise VulnerabilityEvaluationError(
                    f"Downloaded sbom-win64.cdx.json SHA-256 ({sbom_win_sha}) != "
                    f"published security-report-win64.json sbom_sha256 ({win_subject.get('sbom_sha256')})!"
                )
            if mac_subject.get("sbom_sha256") != sbom_mac_sha:
                raise VulnerabilityEvaluationError(
                    f"Downloaded sbom-macos-arm64.cdx.json SHA-256 ({sbom_mac_sha}) != "
                    f"published security-report-macos-arm64.json sbom_sha256 ({mac_subject.get('sbom_sha256')})!"
                )
            defender_win_meta = prev_win.get("scanners", {}).get("defender", {"status": "historical_release"})
            clamav_meta = prev_win.get("scanners", {}).get("clamav", {"status": "historical_release"})
        else:
            if not args.scan_summary_json or not os.path.isfile(args.scan_summary_json):
                raise VulnerabilityEvaluationError(
                    "Candidate scan evaluation requires verified --scan-summary-json from verify_security_scans.py."
                )
            if not args.win64_extraction_summary or not args.macos_extraction_summary:
                raise VulnerabilityEvaluationError(
                    "Candidate scan evaluation requires --win64-extraction-summary and --macos-extraction-summary."
                )
            with open(args.scan_summary_json, "r", encoding="utf-8") as ssf:
                scan_sum = json.load(ssf)
            if scan_sum.get("overall_status") != "passed":
                raise VulnerabilityEvaluationError("Malware scan summary overall_status is not 'passed'.")
            defender_win_meta = scan_sum["defender"]
            clamav_meta = scan_sum["clamav"]

            with open(args.win64_extraction_summary, "r", encoding="utf-8") as wef:
                win_ext = json.load(wef)
            with open(args.macos_extraction_summary, "r", encoding="utf-8") as mef:
                mac_ext = json.load(mef)

            if win_ext["commit_sha"] != commit_sha or mac_ext["commit_sha"] != commit_sha:
                raise VulnerabilityEvaluationError(
                    "Candidate extraction commit_sha does not match workflow --commit-sha!"
                )

            win_subject = {
                "plugin_version": win_ext["plugin_version"],
                "zip_name": win_ext["zip_name"],
                "zip_sha256": win_ext["zip_sha256"],
                "binary_name": win_ext["binary_name"],
                "binary_sha256": win_ext["binary_sha256"],
                "manifest_name": win_ext["manifest_name"],
                "manifest_sha256": win_ext["manifest_sha256"],
                "sbom_name": "sbom-win64.cdx.json",
                "sbom_sha256": sbom_win_sha,
            }
            mac_subject = {
                "plugin_version": mac_ext["plugin_version"],
                "zip_name": mac_ext["zip_name"],
                "zip_sha256": mac_ext["zip_sha256"],
                "binary_name": mac_ext["binary_name"],
                "binary_sha256": mac_ext["binary_sha256"],
                "manifest_name": mac_ext["manifest_name"],
                "manifest_sha256": mac_ext["manifest_sha256"],
                "sbom_name": "sbom-macos-arm64.cdx.json",
                "sbom_sha256": sbom_mac_sha,
            }

        norm_wf = normalize_workflow_path(args.workflow)
        win_prov = {
            "repository": args.repository.strip(),
            "commit_sha": commit_sha,
            "workflow": norm_wf,
            "event_name": args.event_name.strip(),
            "ref": args.ref.strip(),
            "run_id": str(args.run_id).strip(),
            "run_attempt": int(args.run_attempt),
            "candidate_artifact_name": "stellaris-mt-candidate-win64",
            "candidate_artifact_id": str(args.win64_artifact_id).strip(),
            "candidate_artifact_digest": str(args.win64_artifact_digest).strip(),
        }
        mac_prov = {
            "repository": args.repository.strip(),
            "commit_sha": commit_sha,
            "workflow": norm_wf,
            "event_name": args.event_name.strip(),
            "ref": args.ref.strip(),
            "run_id": str(args.run_id).strip(),
            "run_attempt": int(args.run_attempt),
            "candidate_artifact_name": "stellaris-mt-candidate-macos-arm64",
            "candidate_artifact_id": str(args.macos_artifact_id).strip(),
            "candidate_artifact_digest": str(args.macos_artifact_digest).strip(),
        }

        defender_mac_meta = {
            "status": "not_applicable_platform",
            "note": "macOS arm64 Mach-O bundle is scanned by ClamAV; Microsoft Defender covers Windows PE64 candidate.",
        }

        win_report = build_platform_security_report(
            platform="win64",
            eval_time_utc=eval_dt,
            provenance=win_prov,
            subject=win_subject,
            defender_meta=defender_win_meta,
            clamav_meta=clamav_meta,
            grype_eval=grype_win,
            pip_audit_eval=pip_eval,
            unrecognized_components=collect_unrecognized_sbom_components(sbom_win_doc),
        )
        mac_report = build_platform_security_report(
            platform="macos-arm64",
            eval_time_utc=eval_dt,
            provenance=mac_prov,
            subject=mac_subject,
            defender_meta=defender_mac_meta,
            clamav_meta=clamav_meta,
            grype_eval=grype_mac,
            pip_audit_eval=pip_eval,
            unrecognized_components=collect_unrecognized_sbom_components(sbom_mac_doc),
        )

        if win_report["overall_status"] != "passed" or mac_report["overall_status"] != "passed":
            all_blocking = (
                win_report["vulnerabilities"]["blocking_findings"]
                + mac_report["vulnerabilities"]["blocking_findings"]
            )
            summary_items = [
                f"{b['id']} ({b['component']}@{b['version']}, severity={b['severity']}, reason={b.get('block_reason')})"
                for b in all_blocking
            ]
            raise VulnerabilityEvaluationError(
                f"Blocking vulnerability finding(s) detected ({len(all_blocking)}): "
                + "; ".join(summary_items)
            )

        for out_path, doc in ((args.report_win64_out, win_report), (args.report_macos_out, mac_report)):
            out_abs = os.path.abspath(out_path)
            os.makedirs(os.path.dirname(out_abs), exist_ok=True)
            with open(out_abs, "w", encoding="utf-8", newline="\n") as f:
                json.dump(doc, f, indent=2)
                f.write("\n")

        print(
            f"[PASS] Vulnerability evaluation succeeded: 0 unexcepted Critical/High/Unknown findings "
            f"(applied_exceptions: win64={len(win_report['vulnerabilities']['applied_exceptions'])}, "
            f"macos={len(mac_report['vulnerabilities']['applied_exceptions'])})."
        )
        return 0
    except (VulnerabilityEvaluationError, OSError, ValueError, KeyError) as exc:
        print(f"[VULNERABILITY GATE BLOCKED] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
