# Code Signing & Privacy Policy (`TrueMultiThreadingStellaris` / `stellaris_mt`)

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

---

## 1. Scope & Onboarding Transparency

- **Signed Windows Artifact Scope**: Authenticode code signing (SHA-256 digest with RFC 3161 trusted timestamping) applies to the Windows x64 runtime optimizer binary **`version.dll`** packaged inside **`stellaris_mt_universal_win64.zip`** on official [GitHub Releases](https://github.com/tom63001/TrueMultiThreadingStellaris/releases).
- **Pre- vs. Post-Activation Releases**:
  - Releases published **before** SignPath Foundation onboarding activation (including `v1.0.0` through `v1.2.0`) do not carry an Authenticode certificate and are cryptographically verified via **GitHub SLSA Build Provenance Attestations** (`gh attestation verify`) and published `SHA256SUMS.txt` digests.
  - Releases published **after** SignPath Foundation activation (`vars.SIGNPATH_ORGANIZATION_ID` enabled on protected `release.yml` runs) carry **both** a SignPath Foundation Authenticode signature on `version.dll` and GitHub SLSA Build Provenance Attestations covering `version.dll` and `stellaris_mt_universal_win64.zip`.
- **macOS Scope Note**: The macOS Apple Silicon (`arm64`) build (`libstellaris_mt.dylib` inside `stellaris_mt_v462_macos_arm64.zip`, targeting Stellaris v4.6.2 `9281` only) uses standard ad-hoc Mach-O code signing and is cryptographically verified via GitHub SLSA Build Provenance Attestations (`gh attestation verify libstellaris_mt.dylib --repo tom63001/TrueMultiThreadingStellaris`).

---

## 2. Team Roles & Governance

All code changes, supply-chain definitions, and production release approvals are governed under protected branch review and [`.github/CODEOWNERS`](.github/CODEOWNERS):

- **Committers & Reviewers**: [`@tom63001`](https://github.com/tom63001) (repository owner & maintainer)
- **Release Approvers**: [`@tom63001`](https://github.com/tom63001) (repository owner & maintainer)

Only builds originating from protected `main` commits inside [`tom63001/TrueMultiThreadingStellaris`](https://github.com/tom63001/TrueMultiThreadingStellaris) — never pull requests or external forks — are eligible for signing or release publication.

---

## 3. Build Provenance & Artifact Integrity Controls

Every official binary is produced and verified exclusively on ephemeral GitHub-hosted runners from public [MIT-licensed](LICENSE) source code:

1. **Trusted Build Pipeline**: Compiled from clean checkouts in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and promoted via [`.github/workflows/release.yml`](.github/workflows/release.yml), with 100% of external GitHub Actions pinned to immutable 40-character commit SHAs and minimal explicit `permissions:` blocks (enforced by [`.github/Scripts/test_supply_chain.py`](.github/Scripts/test_supply_chain.py)).
2. **SHA-256-Locked Third-Party Source**: All 63 tracked source files of the sole vendored C library — Microsoft [`mimalloc`](https://github.com/microsoft/mimalloc) `v2.2.7` (MIT License, documented in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)) — are locked by LF-normalized SHA-256 and Git blob OID in [`security/dependencies.lock.json`](security/dependencies.lock.json) and verified read-only in CI ([`.github/Scripts/verify_dependencies_lock.py`](.github/Scripts/verify_dependencies_lock.py)).
3. **SBOM, Malware & Vulnerability Gates**: Before any signing request or release publication, every candidate passes:
   - Per-platform **CycloneDX 1.5 SBOM** generation and validation (`sbom-win64.cdx.json`, `sbom-macos-arm64.cdx.json` via [`.github/Scripts/generate_sbom.py`](.github/Scripts/generate_sbom.py));
   - Dual-engine malware scanning via **Microsoft Defender** ([`.github/Scripts/scan_defender.ps1`](.github/Scripts/scan_defender.ps1)) and **ClamAV** ([`.github/Scripts/verify_security_scans.py`](.github/Scripts/verify_security_scans.py));
   - Automated vulnerability gating via **Grype** and **`pip-audit`** ([`.github/Scripts/evaluate_vuln_reports.py`](.github/Scripts/evaluate_vuln_reports.py), plus weekly rescan monitoring in [`.github/workflows/security-rescan.yml`](.github/workflows/security-rescan.yml)).
4. **Strict SignPath Artifact Allowlist & Post-Signing Byte-Equivalence Verification**:
   - SignPath signing is restricted by [`.github/signpath/artifact-configuration.xml`](.github/signpath/artifact-configuration.xml) to Authenticode-sign `version.dll` while preserving only the allowlisted plain-text distribution files.
   - Immediately upon receiving the signed `version.dll` from SignPath, `release.yml` runs [`.github/Scripts/verify_authenticode_equivalence.py`](.github/Scripts/verify_authenticode_equivalence.py) to zero out only the 4-byte PE `OptionalHeader.CheckSum` and 8-byte `OptionalHeader.DataDirectory[4]` (`IMAGE_DIRECTORY_ENTRY_SECURITY`) fields and assert **100.000% SHA-256 bit-identity** across every remaining byte (`.text`, `.rdata`, `.data`, `.pdata`, `.reloc`, imports, exports, and headers) against the pre-signing candidate, validates `Get-AuthenticodeSignature == Valid`, re-scans the repackaged bundle with Microsoft Defender, refreshes `sbom-win64.cdx.json` and `SHA256SUMS.txt`, and issues GitHub SLSA Build Provenance Attestations (`actions/attest-build-provenance`) for both the signed `version.dll` and `stellaris_mt_universal_win64.zip`.

---

## 4. Privacy Policy

This program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it.

Specifically, `stellaris_mt` (`version.dll` on Windows x64 and `libstellaris_mt.dylib` on macOS Apple Silicon `arm64`):

- **Strictly Offline In-Process Execution**: Operates purely inside the local Stellaris game process to accelerate simulation, multi-threading, memory allocation, and UI/combat frame pacing.
- **Zero Network Connections**: Contains no networking code, no HTTP/socket clients, and no auto-update checks. Static binary verification (`mt/verify_all.py` on Windows and `mt/verify_macos.py` on macOS) strictly enforces an OS import allowlist (`KERNEL32.dll`, `USER32.dll`, and `ADVAPI32.dll` on Windows; `libSystem.B.dylib` / `libc++.1.dylib` on macOS) and fails CI if any networking library (such as `ws2_32.dll`, `winhttp.dll`, or `wininet.dll`) is imported.
- **Zero Telemetry or Data Collection**: Collects, stores, or transmits zero telemetry, analytics, crash reports, hardware identifiers, Steam/Paradox account data, or save-game contents to any external server.
- **Local-Only Configuration & Optional Diagnostic Log**: Reads local configuration exclusively from `stellaris_mt.ini` (and local `MTS_*` process environment variables) and writes a local plain-text diagnostic log (`stellaris_mt.log`) next to the game executable **only** when `MTS_MT_LOG` is enabled in `stellaris_mt.ini`.
