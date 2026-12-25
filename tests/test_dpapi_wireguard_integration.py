"""Controlled DPAPI compatibility & WireGuard 1.1.1 integration tests.

Uses ONLY runtime-generated dummy keys, a non-routable RFC 5737 endpoint
(192.0.2.1:51820), a narrow interface address (10.254.254.2/32), and a
narrow peer AllowedIPs subnet (10.254.254.3/32), with no default route,
no custom DNS, and no PreUp/PostUp/PreDown/PostDown hooks.

- Non-admin tests verify Win32 `CryptProtectData` / `CryptUnprotectData` with
  `CRYPTPROTECT_LOCAL_MACHINE` and `szDataDescr` tunnel-name matching.
- Elevated tests (run only when executed in an Administrator PowerShell) verify
  NTFS ACL lockdown, `LocalSystem` decryption via `WireGuard 1.1.1`, adapter
  creation, mismatch rejection, verified service & adapter removal, and safe
  runtime file cleanup.
"""

from __future__ import annotations

import base64
import ctypes
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from core.wireguard_manager import WireGuardManager

if sys.platform == "win32":
    from ctypes import wintypes
else:  # pragma: no cover
    wintypes = None  # type: ignore[assignment]

CRYPTPROTECT_UI_FORBIDDEN = 0x1
CRYPTPROTECT_LOCAL_MACHINE = 0x4
WIREGUARD_EXE = Path(r"C:\Program Files\WireGuard\wireguard.exe")
WG_EXE = Path(r"C:\Program Files\WireGuard\wg.exe")


def _dpapi_protect_with_description(
    plaintext: bytes,
    description: str,
    local_machine: bool = False,
) -> bytes:
    """Protect bytes using Win32 CryptProtectData with explicit szDataDescr and flags."""
    if sys.platform != "win32":
        pytest.skip("Windows DPAPI requires win32.")

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(DATA_BLOB),
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    flags = CRYPTPROTECT_UI_FORBIDDEN | (CRYPTPROTECT_LOCAL_MACHINE if local_machine else 0)
    src = (ctypes.c_ubyte * len(plaintext)).from_buffer_copy(plaintext)
    in_blob = DATA_BLOB(len(plaintext), src)
    out_blob = DATA_BLOB()

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        description,
        None,
        None,
        None,
        flags,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"CryptProtectData failed: Win32 error {ctypes.get_last_error()}")

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect_with_description(protected_blob: bytes) -> tuple[bytes, str]:
    """Decrypt a DPAPI blob and return `(plaintext_bytes, stored_description)`."""
    if sys.platform != "win32":
        pytest.skip("Windows DPAPI requires win32.")

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DATA_BLOB),
        wintypes.LPVOID,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL

    src = (ctypes.c_ubyte * len(protected_blob)).from_buffer_copy(protected_blob)
    in_blob = DATA_BLOB(len(protected_blob), src)
    out_blob = DATA_BLOB()
    out_descr = wintypes.LPWSTR()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        ctypes.byref(out_descr),
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"CryptUnprotectData failed: Win32 error {ctypes.get_last_error()}")

    try:
        data = ctypes.string_at(out_blob.pbData, out_blob.cbData)
        descr = out_descr.value or ""
        return data, descr
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)
        if out_descr:
            kernel32.LocalFree(out_descr)


def _dummy_wireguard_config() -> tuple[str, str]:
    """Generate a synthetic dummy WireGuard config with narrow /32 routes and no DNS/scripts."""
    fake_priv = base64.b64encode(os.urandom(32)).decode("ascii")
    fake_pub = base64.b64encode(os.urandom(32)).decode("ascii")
    text = (
        "[Interface]\n"
        f"PrivateKey = {fake_priv}\n"
        "Address = 10.254.254.2/32\n"
        "\n"
        "[Peer]\n"
        f"PublicKey = {fake_pub}\n"
        "Endpoint = 192.0.2.1:51820\n"
        "AllowedIPs = 10.254.254.3/32\n"
    )
    return text, fake_priv


def _is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def _query_service_state(service_name: str) -> str:
    proc = subprocess.run(
        ["sc.exe", "query", service_name],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    if proc.returncode == 1060:
        return "ABSENT"
    for line in (proc.stdout or "").splitlines():
        if "STATE" in line:
            return line.strip()
    return f"UNKNOWN (rc={proc.returncode})"


def _query_service_identity(service_name: str) -> str:
    proc = subprocess.run(
        ["sc.exe", "qc", service_name],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    for line in (proc.stdout or "").splitlines():
        if "SERVICE_START_NAME" in line:
            return line.strip()
    return ""


def _list_wg_interfaces() -> list[str]:
    if not WG_EXE.is_file():
        return []
    proc = subprocess.run(
        [str(WG_EXE), "show", "interfaces"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=5.0,
        check=False,
    )
    if proc.returncode != 0:
        return []
    return [tok.strip() for tok in (proc.stdout or "").split() if tok.strip()]


def _uninstall_and_verify_removal(
    wireguard_exe: Path,
    tunnel_name: str,
    service_name: str,
    timeout_seconds: float = 10.0,
) -> tuple[bool, str, bool]:
    """Uninstall `service_name` if present and verify both service and adapter removal.

    Returns:
        `(service_absent, last_service_state, adapter_absent)`
    """
    initial_state = _query_service_state(service_name)
    if initial_state != "ABSENT":
        subprocess.run(
            [str(wireguard_exe), "/uninstalltunnelservice", tunnel_name],
            shell=False,
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )

    deadline = time.monotonic() + timeout_seconds
    service_state = _query_service_state(service_name)
    adapter_present = tunnel_name in _list_wg_interfaces()

    while time.monotonic() < deadline and (service_state != "ABSENT" or adapter_present):
        time.sleep(0.2)
        service_state = _query_service_state(service_name)
        adapter_present = tunnel_name in _list_wg_interfaces()

    return service_state == "ABSENT", service_state, not adapter_present


def test_dpapi_local_machine_preserves_tunnel_name_description() -> None:
    tunnel_name = "mytunnel-dummy"
    conf_text, fake_priv = _dummy_wireguard_config()

    blob = _dpapi_protect_with_description(
        conf_text.encode("utf-8"),
        description=tunnel_name,
        local_machine=True,
    )
    assert fake_priv.encode("utf-8") not in blob

    decrypted, stored_descr = _dpapi_unprotect_with_description(blob)
    assert stored_descr == tunnel_name
    assert decrypted.decode("utf-8") == conf_text
    assert stored_descr != "renamed-tunnel"


@pytest.mark.skipif(
    not _is_admin() or not WIREGUARD_EXE.is_file(),
    reason="Live WireGuard 1.1.1 LocalSystem DPAPI verification requires elevated Administrator PowerShell.",
)
def test_wireguard_111_localsystem_dpapi_and_ntfs_acl_integration() -> None:
    """Controlled elevated test verifying WireGuard 1.1.1 + LocalSystem + DPAPI + ACLs."""
    installation = WireGuardManager().detect_installation()
    assert installation.installed is True
    assert installation.wireguard_exe is not None

    tunnel_name = f"mt_test_{uuid.uuid4().hex[:8]}"
    service_name = f"WireGuardTunnel${tunnel_name}"
    program_data = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
    parent_test_root = program_data / "MyTunnelDpapiTest"
    runtime_dir = parent_test_root / uuid.uuid4().hex[:8]
    dpapi_file = runtime_dir / f"{tunnel_name}.conf.dpapi"

    test_exception: BaseException | None = None

    try:
        # Step 1 & 3: Create isolated runtime directory and lock NTFS ACLs inside protected try/finally
        runtime_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                "icacls.exe",
                str(runtime_dir),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
            ],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=True,
        )
        verify_acl = subprocess.run(
            ["icacls.exe", str(runtime_dir)],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=True,
        )
        assert "BUILTIN\\Users" not in verify_acl.stdout
        assert "Authenticated Users" not in verify_acl.stdout
        assert "NT AUTHORITY\\SYSTEM:(OI)(CI)(F)" in verify_acl.stdout
        assert "BUILTIN\\Administrators:(OI)(CI)(F)" in verify_acl.stdout

        # Step 1 & 2: Generate dummy config and encrypt with machine-scoped DPAPI + exact tunnel_name
        conf_text, fake_priv = _dummy_wireguard_config()
        dpapi_file.write_bytes(
            _dpapi_protect_with_description(
                conf_text.encode("utf-8"),
                description=tunnel_name,
                local_machine=True,
            )
        )
        assert fake_priv.encode("utf-8") not in dpapi_file.read_bytes()

        file_acl = subprocess.run(
            ["icacls.exe", str(dpapi_file)],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=True,
        )
        assert "BUILTIN\\Users" not in file_acl.stdout
        assert "Authenticated Users" not in file_acl.stdout

        # Step 4: Install actual WireGuard tunnel service
        install_proc = subprocess.run(
            [str(installation.wireguard_exe), "/installtunnelservice", str(dpapi_file)],
            shell=False,
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
        assert install_proc.returncode == 0, install_proc.stderr

        # Step 5 & 6: Verify LocalSystem identity, RUNNING service state, and Wintun adapter creation
        assert "LocalSystem" in _query_service_identity(service_name)
        state = ""
        for _ in range(25):
            state = _query_service_state(service_name)
            if "RUNNING" in state:
                break
            time.sleep(0.2)
        assert "RUNNING" in state, f"Expected RUNNING service after LocalSystem DPAPI decrypt, got: {state}"

        interfaces: list[str] = []
        for _ in range(15):
            interfaces = _list_wg_interfaces()
            if tunnel_name in interfaces:
                break
            time.sleep(0.2)
        assert tunnel_name in interfaces, (
            f"Adapter '{tunnel_name}' not found in wg show interfaces: {interfaces}"
        )

        # Verify complete service + adapter removal before overwriting config for mismatch test
        svc_absent, svc_state, adapter_absent = _uninstall_and_verify_removal(
            installation.wireguard_exe,
            tunnel_name,
            service_name,
        )
        assert svc_absent, f"Service {service_name} failed to uninstall before mismatch test ({svc_state})."
        assert adapter_absent, f"Adapter {tunnel_name} remained present before mismatch test."

        # Step 7: Confirm mismatched DPAPI description is rejected in either startup phase
        dpapi_file.write_bytes(
            _dpapi_protect_with_description(
                conf_text.encode("utf-8"),
                description="wrong-tunnel-name",
                local_machine=True,
            )
        )
        bad_install = subprocess.run(
            [str(installation.wireguard_exe), "/installtunnelservice", str(dpapi_file)],
            shell=False,
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )

        if bad_install.returncode != 0:
            # Outcome A: installation rejected immediately
            assert "RUNNING" not in _query_service_state(service_name)
            assert tunnel_name not in _list_wg_interfaces()
        else:
            # Outcome B: installation initially accepted, then service fails to start/run
            settled_state = ""
            for _ in range(15):
                settled_state = _query_service_state(service_name)
                assert "RUNNING" not in settled_state, (
                    "Mismatched DPAPI description unexpectedly started a RUNNING WireGuard service!"
                )
                if settled_state == "ABSENT" or "STOPPED" in settled_state:
                    break
                time.sleep(0.2)
            assert "RUNNING" not in settled_state
            assert tunnel_name not in _list_wg_interfaces(), (
                f"Adapter '{tunnel_name}' unexpectedly created despite wrong DPAPI description!"
            )

    except BaseException as exc:
        test_exception = exc
        print(
            f"\n[Cleanup] Integration test aborted due to {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        raise
    finally:
        cleanup_issues: list[str] = []

        # Steps 8 & 9: Uninstall service and verify service + adapter removal BEFORE file deletion
        try:
            svc_absent, svc_state, adapter_absent = _uninstall_and_verify_removal(
                installation.wireguard_exe,
                tunnel_name,
                service_name,
            )
        except BaseException as uninstall_exc:
            svc_absent = False
            svc_state = f"uninstall check raised {type(uninstall_exc).__name__}: {uninstall_exc}"
            adapter_absent = tunnel_name not in _list_wg_interfaces()

        if not svc_absent or not adapter_absent:
            # Never delete runtime config while the service or adapter may still depend on it
            cleanup_issues.append(
                f"Service/adapter cleanup incomplete — service '{service_name}' state={svc_state}, "
                f"adapter_absent={adapter_absent}; retained encrypted config at '{dpapi_file}'."
            )
        else:
            # Step 10: Only after verified service and adapter removal, remove runtime config
            try:
                if dpapi_file.exists():
                    dpapi_file.unlink()
                if dpapi_file.exists():
                    cleanup_issues.append(f"Encrypted runtime config still exists after unlink: '{dpapi_file}'.")
            except OSError as exc:
                cleanup_issues.append(f"Failed to delete encrypted config '{dpapi_file}': {exc}")

            if not cleanup_issues:
                try:
                    if runtime_dir.exists() and not any(runtime_dir.iterdir()):
                        runtime_dir.rmdir()
                    if runtime_dir.exists():
                        cleanup_issues.append(f"Runtime directory still exists: '{runtime_dir}'.")
                    if parent_test_root.exists() and not any(parent_test_root.iterdir()):
                        parent_test_root.rmdir()
                except OSError as exc:
                    cleanup_issues.append(f"Failed to remove runtime directory '{runtime_dir}': {exc}")

        if cleanup_issues:
            summary = " | ".join(cleanup_issues)
            print(f"\n[Cleanup ERROR] {summary}", file=sys.stderr)
            if test_exception is None:
                raise AssertionError(summary)
        elif test_exception is not None:
            print(
                f"\n[Cleanup] Verified service '{service_name}' ABSENT, adapter '{tunnel_name}' "
                f"removed, and runtime config '{dpapi_file}' deleted cleanly.",
                file=sys.stderr,
            )
