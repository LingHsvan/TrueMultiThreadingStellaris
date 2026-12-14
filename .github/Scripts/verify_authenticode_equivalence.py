#!/usr/bin/env python3
"""
Cryptographic PE64 Authenticode post-signing byte-equivalence verifier (pure Python 3 stdlib).

Proves that an Authenticode-signed 64-bit Windows PE (`version.dll`) returned by an external
signing service (e.g. SignPath Foundation) is 100.000% bit-for-bit identical to the pre-signing
candidate across ALL executable code, read-only data, exception tables, relocations, imports,
exports, TLS metadata, and PE headers — permitting modifications ONLY to:
  1. `OptionalHeader.CheckSum` (4 bytes at `opt_hdr_off + 64`)
  2. `OptionalHeader.DataDirectory[4]` (`IMAGE_DIRECTORY_ENTRY_SECURITY`, 8 bytes at `opt_hdr_off + 144`)
  3. Optional 0..7 zero-padding bytes (`0x00`) aligning `len(unsigned)` up to an 8-byte boundary
  4. The appended `WIN_CERTIFICATE` PKCS#7 `SignedData` blob (`wRevision == 0x0200`,
     `wCertificateType == 0x0002`, `dwLength == sec_size`, `sec_off + sec_size == len(signed)`).

Fails closed with a non-zero exit code if even 1 byte outside those exact Authenticode fields differs.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import struct
import sys
from typing import Any, Dict, List, Optional, Tuple

IMAGE_DOS_SIGNATURE = 0x5A4D       # 'MZ'
IMAGE_NT_SIGNATURE = 0x00004550    # 'PE\0\0'
IMAGE_FILE_MACHINE_AMD64 = 0x8664  # x86_64
PE32_PLUS_MAGIC = 0x020B           # PE32+ (64-bit OptionalHeader)

OPT_CHECKSUM_REL_OFFSET = 64
OPT_NUM_RVA_AND_SIZES_REL_OFFSET = 108
OPT_DATA_DIR_REL_OFFSET = 112
SECURITY_DIR_INDEX = 4
OPT_SECURITY_DIR_REL_OFFSET = OPT_DATA_DIR_REL_OFFSET + SECURITY_DIR_INDEX * 8  # 144
MIN_PE32_PLUS_OPT_SIZE = OPT_SECURITY_DIR_REL_OFFSET + 8                        # 152

WIN_CERT_REVISION_2_0 = 0x0200
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002
WIN_CERT_HEADER_SIZE = 8
ASN1_DER_SEQUENCE_TAG = 0x30


class AuthenticodeEquivalenceError(Exception):
    pass


@dataclasses.dataclass(frozen=True)
class ParsedPe64Header:
    file_size: int
    e_lfanew: int
    opt_hdr_off: int
    opt_hdr_size: int
    num_sections: int
    checksum: int
    num_rva_and_sizes: int
    security_dir_offset: int
    security_dir_size: int


def parse_pe64_header(raw: bytes, label: str) -> ParsedPe64Header:
    if len(raw) < 0x100:
        raise AuthenticodeEquivalenceError(
            f"{label}: file is too small ({len(raw)} bytes) to be a valid 64-bit PE image."
        )

    mz = struct.unpack_from("<H", raw, 0x00)[0]
    if mz != IMAGE_DOS_SIGNATURE:
        raise AuthenticodeEquivalenceError(
            f"{label}: missing DOS 'MZ' signature (got 0x{mz:04x}, expected 0x{IMAGE_DOS_SIGNATURE:04x})."
        )

    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew + 24 > len(raw):
        raise AuthenticodeEquivalenceError(
            f"{label}: out-of-bounds e_lfanew (0x{e_lfanew:x}) for file length {len(raw)}."
        )

    nt_sig = struct.unpack_from("<I", raw, e_lfanew)[0]
    if nt_sig != IMAGE_NT_SIGNATURE:
        raise AuthenticodeEquivalenceError(
            f"{label}: missing NT 'PE\\0\\0' signature at 0x{e_lfanew:x} (got 0x{nt_sig:08x})."
        )

    machine, num_sections, _ts, _sym_ptr, _num_sym, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", raw, e_lfanew + 4
    )
    if machine != IMAGE_FILE_MACHINE_AMD64:
        raise AuthenticodeEquivalenceError(
            f"{label}: unexpected COFF Machine 0x{machine:04x} (expected 0x{IMAGE_FILE_MACHINE_AMD64:04x} AMD64)."
        )
    if num_sections < 1:
        raise AuthenticodeEquivalenceError(f"{label}: PE image has 0 sections.")
    if opt_size < MIN_PE32_PLUS_OPT_SIZE:
        raise AuthenticodeEquivalenceError(
            f"{label}: SizeOfOptionalHeader ({opt_size}) < minimum PE32+ requirement ({MIN_PE32_PLUS_OPT_SIZE})."
        )

    opt_off = e_lfanew + 24
    if opt_off + opt_size > len(raw):
        raise AuthenticodeEquivalenceError(
            f"{label}: OptionalHeader [0x{opt_off:x}..0x{opt_off + opt_size:x}) exceeds file bounds ({len(raw)})."
        )

    magic = struct.unpack_from("<H", raw, opt_off)[0]
    if magic != PE32_PLUS_MAGIC:
        raise AuthenticodeEquivalenceError(
            f"{label}: OptionalHeader.Magic is 0x{magic:04x} (expected 0x{PE32_PLUS_MAGIC:04x} PE32+)."
        )

    checksum = struct.unpack_from("<I", raw, opt_off + OPT_CHECKSUM_REL_OFFSET)[0]
    num_rva_and_sizes = struct.unpack_from("<I", raw, opt_off + OPT_NUM_RVA_AND_SIZES_REL_OFFSET)[0]
    if num_rva_and_sizes <= SECURITY_DIR_INDEX:
        raise AuthenticodeEquivalenceError(
            f"{label}: OptionalHeader.NumberOfRvaAndSizes ({num_rva_and_sizes}) <= {SECURITY_DIR_INDEX} "
            "(missing DataDirectory[4] IMAGE_DIRECTORY_ENTRY_SECURITY)."
        )

    sec_off, sec_size = struct.unpack_from("<II", raw, opt_off + OPT_SECURITY_DIR_REL_OFFSET)

    sec_table_end = opt_off + opt_size + num_sections * 40
    if sec_table_end > len(raw):
        raise AuthenticodeEquivalenceError(
            f"{label}: section table end (0x{sec_table_end:x}) exceeds file bounds ({len(raw)})."
        )

    return ParsedPe64Header(
        file_size=len(raw),
        e_lfanew=e_lfanew,
        opt_hdr_off=opt_off,
        opt_hdr_size=opt_size,
        num_sections=num_sections,
        checksum=checksum,
        num_rva_and_sizes=num_rva_and_sizes,
        security_dir_offset=sec_off,
        security_dir_size=sec_size,
    )


def _zero_authenticode_header_fields(image_prefix: bytes, opt_hdr_off: int) -> bytes:
    buf = bytearray(image_prefix)
    chk_off = opt_hdr_off + OPT_CHECKSUM_REL_OFFSET
    sec_dd_off = opt_hdr_off + OPT_SECURITY_DIR_REL_OFFSET
    buf[chk_off : chk_off + 4] = b"\x00\x00\x00\x00"
    buf[sec_dd_off : sec_dd_off + 8] = b"\x00" * 8
    return bytes(buf)


def _first_diff_offset(a: bytes, b: bytes) -> Tuple[int, int, int]:
    for idx, (ba, bb) in enumerate(zip(a, b)):
        if ba != bb:
            return idx, ba, bb
    return -1, 0, 0


def verify_authenticode_byte_equivalence(unsigned_bytes: bytes, signed_bytes: bytes) -> Dict[str, Any]:
    """
    Verify that `signed_bytes` is an Authenticode-signed equivalent of `unsigned_bytes`
    with 100.000% bit-identical PE payload outside CheckSum, DataDirectory[4], 8-byte zero pad,
    and appended WIN_CERTIFICATE PKCS#7 SignedData.
    """
    u_hdr = parse_pe64_header(unsigned_bytes, "unsigned PE64")
    s_hdr = parse_pe64_header(signed_bytes, "signed PE64")

    if u_hdr.security_dir_offset != 0 or u_hdr.security_dir_size != 0:
        raise AuthenticodeEquivalenceError(
            f"unsigned PE64 already has non-empty DataDirectory[4] "
            f"(offset=0x{u_hdr.security_dir_offset:x}, size={u_hdr.security_dir_size}); "
            "expected VirtualAddress == 0 and Size == 0."
        )

    if s_hdr.e_lfanew != u_hdr.e_lfanew or s_hdr.opt_hdr_off != u_hdr.opt_hdr_off:
        raise AuthenticodeEquivalenceError(
            f"PE header layout shifted during signing: unsigned e_lfanew=0x{u_hdr.e_lfanew:x} "
            f"vs signed e_lfanew=0x{s_hdr.e_lfanew:x}."
        )

    pre_len = len(unsigned_bytes)
    post_len = len(signed_bytes)
    if post_len <= pre_len:
        raise AuthenticodeEquivalenceError(
            f"signed PE64 ({post_len} bytes) is not larger than unsigned PE64 ({pre_len} bytes)."
        )

    align8_pre_len = (pre_len + 7) & ~7
    sec_off = s_hdr.security_dir_offset
    sec_size = s_hdr.security_dir_size

    if sec_off == 0 or sec_size == 0:
        raise AuthenticodeEquivalenceError(
            f"signed PE64 has empty DataDirectory[4] (offset=0x{sec_off:x}, size={sec_size})."
        )

    allowed_sec_offsets = {pre_len, align8_pre_len}
    if sec_off not in allowed_sec_offsets:
        raise AuthenticodeEquivalenceError(
            f"signed PE64 DataDirectory[4] offset (0x{sec_off:x} / {sec_off}) does not start at "
            f"pre_sign_len ({pre_len}) or align8(pre_sign_len) ({align8_pre_len})!"
        )

    pad_bytes = signed_bytes[pre_len:sec_off]
    if any(b != 0 for b in pad_bytes):
        bad_rel = next(i for i, b in enumerate(pad_bytes) if b != 0)
        raise AuthenticodeEquivalenceError(
            f"non-zero byte 0x{pad_bytes[bad_rel]:02x} in 8-byte alignment padding at offset "
            f"0x{pre_len + bad_rel:x} (between pre_sign_len={pre_len} and sec_off={sec_off})!"
        )

    if sec_size <= WIN_CERT_HEADER_SIZE:
        raise AuthenticodeEquivalenceError(
            f"signed PE64 DataDirectory[4].Size ({sec_size}) is too small for a WIN_CERTIFICATE header + PKCS#7 blob."
        )

    if sec_off + sec_size != post_len:
        raise AuthenticodeEquivalenceError(
            f"signed PE64 contains trailing or truncated bytes outside WIN_CERTIFICATE: "
            f"sec_off ({sec_off}) + sec_size ({sec_size}) = {sec_off + sec_size} != len(signed) ({post_len})!"
        )

    dw_length, w_revision, w_cert_type = struct.unpack_from("<IHH", signed_bytes, sec_off)
    if dw_length != sec_size:
        raise AuthenticodeEquivalenceError(
            f"WIN_CERTIFICATE.dwLength ({dw_length}) != DataDirectory[4].Size ({sec_size})!"
        )
    if w_revision != WIN_CERT_REVISION_2_0:
        raise AuthenticodeEquivalenceError(
            f"WIN_CERTIFICATE.wRevision is 0x{w_revision:04x} (expected 0x{WIN_CERT_REVISION_2_0:04x} WIN_CERT_REVISION_2_0)!"
        )
    if w_cert_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA:
        raise AuthenticodeEquivalenceError(
            f"WIN_CERTIFICATE.wCertificateType is 0x{w_cert_type:04x} "
            f"(expected 0x{WIN_CERT_TYPE_PKCS_SIGNED_DATA:04x} PKCS#7 SignedData)!"
        )

    pkcs7_first_byte = signed_bytes[sec_off + WIN_CERT_HEADER_SIZE]
    if pkcs7_first_byte != ASN1_DER_SEQUENCE_TAG:
        raise AuthenticodeEquivalenceError(
            f"WIN_CERTIFICATE payload does not begin with ASN.1 DER SEQUENCE tag 0x30 "
            f"(got 0x{pkcs7_first_byte:02x})!"
        )

    norm_unsigned = _zero_authenticode_header_fields(unsigned_bytes, u_hdr.opt_hdr_off)
    norm_signed_prefix = _zero_authenticode_header_fields(signed_bytes[:pre_len], s_hdr.opt_hdr_off)

    norm_unsigned_sha = hashlib.sha256(norm_unsigned).hexdigest()
    norm_signed_sha = hashlib.sha256(norm_signed_prefix).hexdigest()

    if norm_unsigned_sha != norm_signed_sha or norm_unsigned != norm_signed_prefix:
        diff_off, ub, sb = _first_diff_offset(norm_unsigned, norm_signed_prefix)
        raise AuthenticodeEquivalenceError(
            f"CRITICAL TAMPER DETECTED: byte mismatch outside CheckSum/DataDirectory[4] at "
            f"offset 0x{diff_off:x} (unsigned=0x{ub:02x}, signed=0x{sb:02x}; "
            f"norm_unsigned_sha256={norm_unsigned_sha}, norm_signed_sha256={norm_signed_sha})!"
        )

    return {
        "schema_version": 1,
        "status": "passed",
        "unsigned_size": pre_len,
        "signed_size": post_len,
        "unsigned_sha256": hashlib.sha256(unsigned_bytes).hexdigest(),
        "signed_sha256": hashlib.sha256(signed_bytes).hexdigest(),
        "normalized_payload_sha256": norm_unsigned_sha,
        "unsigned_checksum": f"0x{u_hdr.checksum:08x}",
        "signed_checksum": f"0x{s_hdr.checksum:08x}",
        "alignment_pad_bytes": len(pad_bytes),
        "win_certificate": {
            "offset": sec_off,
            "size": sec_size,
            "dw_length": dw_length,
            "w_revision": f"0x{w_revision:04x}",
            "w_certificate_type": f"0x{w_cert_type:04x}",
            "pkcs7_sha256": hashlib.sha256(
                signed_bytes[sec_off + WIN_CERT_HEADER_SIZE : sec_off + sec_size]
            ).hexdigest(),
        },
    }


def verify_authenticode_files(unsigned_path: str, signed_path: str) -> Dict[str, Any]:
    if not os.path.isfile(unsigned_path) or os.path.islink(unsigned_path):
        raise AuthenticodeEquivalenceError(f"--unsigned file missing or symbolic link: {unsigned_path}")
    if not os.path.isfile(signed_path) or os.path.islink(signed_path):
        raise AuthenticodeEquivalenceError(f"--signed file missing or symbolic link: {signed_path}")

    with open(unsigned_path, "rb") as uf:
        u_bytes = uf.read()
    with open(signed_path, "rb") as sf:
        s_bytes = sf.read()

    return verify_authenticode_byte_equivalence(u_bytes, s_bytes)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cryptographic PE64 Authenticode post-signing byte-equivalence verifier."
    )
    parser.add_argument("--unsigned", required=True, help="Path to pre-signing unsigned PE64 binary (version.dll)")
    parser.add_argument("--signed", required=True, help="Path to post-signing Authenticode-signed PE64 binary")
    parser.add_argument("--json-out", default="", help="Optional path to write verification summary JSON")
    args = parser.parse_args(argv)

    try:
        summary = verify_authenticode_files(args.unsigned, args.signed)
        if args.json_out:
            out_abs = os.path.abspath(args.json_out)
            os.makedirs(os.path.dirname(out_abs), exist_ok=True)
            with open(out_abs, "w", encoding="utf-8", newline="\n") as f:
                json.dump(summary, f, indent=2)
                f.write("\n")
        print(
            f"[PASS] Verified 100.000% PE64 Authenticode byte-equivalence "
            f"(payload_sha256={summary['normalized_payload_sha256']}, "
            f"unsigned={summary['unsigned_size']}B -> signed={summary['signed_size']}B, "
            f"pad={summary['alignment_pad_bytes']}B, cert={summary['win_certificate']['size']}B)."
        )
        return 0
    except AuthenticodeEquivalenceError as exc:
        print(f"[AUTHENTICODE EQUIVALENCE BLOCKED] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
