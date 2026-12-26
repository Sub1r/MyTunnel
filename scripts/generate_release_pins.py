#!/usr/bin/env python3
"""Generate `core/_release_pins.py` deterministically from exact build inputs.

Stdlib-only. Never reads or trusts `install_manifest.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import stat
import struct
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT = REPO_ROOT / "core" / "_release_pins.py"
REPARSE_POINT_ATTR = 0x0400


def _validate_optional_signer(value: str | None) -> str | None:
    if value is None:
        return None
    if any(ord(ch) < 32 or ord(ch) > 126 for ch in value):
        raise ValueError("EXPECTED_LAUNCHER_SIGNER must be a non-empty printable ASCII name.")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("EXPECTED_LAUNCHER_SIGNER must be a non-empty printable ASCII name.")
    return cleaned


def _validate_regular_non_symlink(path: Path, *, label: str) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"{label} is missing or unreadable: {path}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"{label} must not be a symlink: {path}")
    if getattr(st, "st_file_attributes", 0) & REPARSE_POINT_ATTR:
        raise ValueError(f"{label} must not be a reparse point: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} must be a regular file: {path}")


def _validate_pe64_x64_header(path: Path, first_chunk: bytes) -> None:
    if len(first_chunk) < 64 or first_chunk[:2] != b"MZ":
        raise ValueError(f"Launcher executable does not start with an MZ PE header: {path}")
    pe_offset = struct.unpack_from("<I", first_chunk, 0x3C)[0]
    if pe_offset < 0x40:
        raise ValueError(f"Launcher executable has invalid PE header offset: {path}")
    if pe_offset + 26 <= len(first_chunk):
        pe_header = first_chunk[pe_offset : pe_offset + 26]
    else:
        with path.open("rb") as pe_fh:
            pe_fh.seek(pe_offset)
            pe_header = pe_fh.read(26)
    if len(pe_header) < 26 or pe_header[:4] != b"PE\x00\x00":
        raise ValueError(f"Launcher executable is missing a valid PE signature: {path}")
    machine = struct.unpack_from("<H", pe_header, 4)[0]
    magic = struct.unpack_from("<H", pe_header, 24)[0]
    if machine != 0x8664:
        raise ValueError(f"Launcher executable must be AMD64 (0x8664), got 0x{machine:04X}: {path}")
    if magic != 0x020B:
        raise ValueError(f"Launcher executable must be PE32+ (0x020B), got 0x{magic:04X}: {path}")


def _sha256_file(path: Path, *, require_pe64_header: bool, label: str) -> str:
    _validate_regular_non_symlink(path, label=label)
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        first_chunk = fh.read(65536)
        if require_pe64_header:
            _validate_pe64_x64_header(path, first_chunk)
        if first_chunk:
            digest.update(first_chunk)
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest().lower()


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate deterministic core/_release_pins.py for frozen builds.")
    parser.add_argument(
        "--launcher-exe",
        required=True,
        type=Path,
        help="Path to the exact built (or already-signed) mytunnel_launcher.exe.",
    )
    parser.add_argument(
        "--helper-py",
        required=True,
        type=Path,
        help="Path to exact core/elevated_helper.py.",
    )
    parser.add_argument(
        "--require-authenticode",
        required=True,
        type=str.lower,
        choices=("true", "false"),
        help="Whether frozen builds must enforce Authenticode leaf CN verification ('true' or 'false').",
    )
    parser.add_argument(
        "--expected-signer",
        default=None,
        help="Expected Authenticode leaf CN (required when --require-authenticode true).",
    )
    parser.add_argument(
        "--output",
        default=DEFAULT_OUTPUT,
        type=Path,
        help="Destination path for generated module (default: core/_release_pins.py).",
    )
    return parser.parse_args(argv)


def _render_module(
    *,
    helper_sha256: str,
    launcher_sha256: str,
    require_authenticode: bool,
    expected_signer: str | None,
) -> str:
    return (
        '"""Auto-generated release integrity pins for frozen MyTunnel builds.\n'
        "\n"
        "DO NOT COMMIT. This file is gitignored and generated at build time from exact inputs.\n"
        '"""\n'
        "\n"
        "from __future__ import annotations\n"
        "\n"
        f'EXPECTED_HELPER_SHA256: str = "{helper_sha256}"\n'
        f'EXPECTED_LAUNCHER_SHA256: str = "{launcher_sha256}"\n'
        f"REQUIRE_LAUNCHER_AUTHENTICODE: bool = {require_authenticode!r}\n"
        f"EXPECTED_LAUNCHER_SIGNER: str | None = {expected_signer!r}\n"
    )


def _write_atomic(output_path: Path, content: str) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=output_path.parent,
            prefix=f".{output_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tmp_fh:
            tmp_path = Path(tmp_fh.name)
            tmp_fh.write(content)
            tmp_fh.flush()
            os.fsync(tmp_fh.fileno())
        os.replace(tmp_path, output_path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        require_auth = args.require_authenticode == "true"
        if not require_auth and args.expected_signer is not None:
            raise ValueError("--expected-signer must not be provided when --require-authenticode is false.")
        expected_signer = _validate_optional_signer(args.expected_signer)
        if require_auth and expected_signer is None:
            raise ValueError("--expected-signer is required when --require-authenticode is true.")

        launcher_sha256 = _sha256_file(args.launcher_exe, require_pe64_header=True, label="Launcher executable")
        helper_sha256 = _sha256_file(args.helper_py, require_pe64_header=False, label="Helper script")

        module_text = _render_module(
            helper_sha256=helper_sha256,
            launcher_sha256=launcher_sha256,
            require_authenticode=require_auth,
            expected_signer=expected_signer,
        )
        _write_atomic(args.output, module_text)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(f"Generated {args.output}")
    print(f"EXPECTED_HELPER_SHA256={helper_sha256}")
    print(f"EXPECTED_LAUNCHER_SHA256={launcher_sha256}")
    print(f"REQUIRE_LAUNCHER_AUTHENTICODE={require_auth}")
    print(f"EXPECTED_LAUNCHER_SIGNER={expected_signer!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
