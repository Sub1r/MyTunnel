"""Tests for `core.config_manager` (validation, secret protection, unsafe hooks, DPAPI vault)."""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

import pytest

from core.config_manager import (
    ConfigManager,
    ConfigValidationError,
    ProfileExistsError,
    ProfileStorageError,
    dpapi_protect,
    dpapi_unprotect,
)


def _sample_key(seed_byte: int) -> str:
    return base64.b64encode(bytes([seed_byte]) * 32).decode("ascii")


PRIVATE_KEY_SECRET = _sample_key(0xAA)
PRESHARED_KEY_SECRET = _sample_key(0xBB)
SERVER_PUBLIC_KEY = _sample_key(0xCC)

VALID_CONF = f"""# Sample WireGuard Client Config
[Interface]
PrivateKey = {PRIVATE_KEY_SECRET}
Address = 10.8.0.2/32, fd86:ea04:1115::2/128
DNS = 1.1.1.1, 9.9.9.9
MTU = 1420

[Peer]
PublicKey = {SERVER_PUBLIC_KEY}
PresharedKey = {PRESHARED_KEY_SECRET}
Endpoint = 203.0.113.50:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""


def _mock_protect(data: bytes) -> bytes:
    return b"MOCK_DPAPI:" + data[::-1]


def _mock_unprotect(blob: bytes) -> bytes:
    assert blob.startswith(b"MOCK_DPAPI:")
    return blob[len(b"MOCK_DPAPI:") :][::-1]


def test_forbidden_script_directives_are_blocked() -> None:
    expected = {"preup", "postup", "predown", "postdown", "table"}
    assert expected.issubset(ConfigManager.FORBIDDEN_DIRECTIVES)


def test_valid_configuration_parsing_extracts_safe_metadata_only(tmp_path: Path) -> None:
    manager = ConfigManager(vault_dir=tmp_path, protect_fn=_mock_protect, unprotect_fn=_mock_unprotect)
    profile = manager.validate_config_text(VALID_CONF, profile_name="Home Ubuntu")

    assert profile.name == "Home-Ubuntu"
    assert profile.endpoint == "203.0.113.50:51820"
    assert profile.interface_address == "10.8.0.2/32, fd86:ea04:1115::2/128"
    assert profile.dns_servers == ("1.1.1.1", "9.9.9.9")
    assert profile.allowed_ips == ("0.0.0.0/0", "::/0")
    assert profile.peer_public_key == SERVER_PUBLIC_KEY
    assert profile.persistent_keepalive == 25

    # Client PrivateKey and PresharedKey must never appear in TunnelProfile
    assert not hasattr(profile, "private_key")
    assert PRIVATE_KEY_SECRET not in repr(profile)
    assert PRESHARED_KEY_SECRET not in repr(profile)


def test_optional_dns_and_keepalive_can_be_omitted(tmp_path: Path) -> None:
    minimal_conf = f"""[Interface]
PrivateKey = {PRIVATE_KEY_SECRET}
Address = 10.8.0.5/32

[Peer]
PublicKey = {SERVER_PUBLIC_KEY}
Endpoint = [2001:db8::1]:51820
AllowedIPs = 10.8.0.0/24
"""
    manager = ConfigManager(vault_dir=tmp_path, protect_fn=_mock_protect, unprotect_fn=_mock_unprotect)
    profile = manager.validate_config_text(minimal_conf, profile_name="minimal")
    assert profile.dns_servers == ()
    assert profile.persistent_keepalive is None
    assert profile.endpoint == "[2001:db8::1]:51820"


@pytest.mark.parametrize(
    "bad_conf",
    [
        "",
        "   \n# only comments\n",
        "PrivateKey = " + PRIVATE_KEY_SECRET,  # outside section
        "[UnknownSection]\nFoo = bar\n",
        "[Interface]\nMalformedLineWithoutEquals\n",
        f"[Interface]\nPrivateKey = {PRIVATE_KEY_SECRET}\nAddress = not-an-ip\n[Peer]\nPublicKey = {SERVER_PUBLIC_KEY}\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n",
        f"[Interface]\nPrivateKey = {PRIVATE_KEY_SECRET}\nAddress = 10.0.0.2/32\nDNS = not.a.dns.ip\n[Peer]\nPublicKey = {SERVER_PUBLIC_KEY}\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n",
        f"[Interface]\nPrivateKey = {PRIVATE_KEY_SECRET}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {SERVER_PUBLIC_KEY}\nEndpoint = 1.2.3.4:99999\nAllowedIPs = 0.0.0.0/0\n",
        f"[Interface]\nPrivateKey = {PRIVATE_KEY_SECRET}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {SERVER_PUBLIC_KEY}\nEndpoint = missing-port.example.com\nAllowedIPs = 0.0.0.0/0\n",
    ],
)
def test_invalid_configuration_parsing_raises(tmp_path: Path, bad_conf: str) -> None:
    manager = ConfigManager(vault_dir=tmp_path, protect_fn=_mock_protect, unprotect_fn=_mock_unprotect)
    with pytest.raises(ConfigValidationError):
        manager.validate_config_text(bad_conf)


@pytest.mark.parametrize(
    "incomplete_conf",
    [
        # Missing [Peer]
        f"[Interface]\nPrivateKey = {PRIVATE_KEY_SECRET}\nAddress = 10.8.0.2/32\n",
        # Missing [Interface]
        f"[Peer]\nPublicKey = {SERVER_PUBLIC_KEY}\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n",
        # Missing PrivateKey
        f"[Interface]\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = {SERVER_PUBLIC_KEY}\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n",
        # Missing Address
        f"[Interface]\nPrivateKey = {PRIVATE_KEY_SECRET}\n[Peer]\nPublicKey = {SERVER_PUBLIC_KEY}\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n",
        # Missing PublicKey
        f"[Interface]\nPrivateKey = {PRIVATE_KEY_SECRET}\nAddress = 10.8.0.2/32\n[Peer]\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n",
        # Missing Endpoint
        f"[Interface]\nPrivateKey = {PRIVATE_KEY_SECRET}\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = {SERVER_PUBLIC_KEY}\nAllowedIPs = 0.0.0.0/0\n",
        # Missing AllowedIPs
        f"[Interface]\nPrivateKey = {PRIVATE_KEY_SECRET}\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = {SERVER_PUBLIC_KEY}\nEndpoint = 1.2.3.4:51820\n",
    ],
)
def test_missing_required_fields_rejected(tmp_path: Path, incomplete_conf: str) -> None:
    manager = ConfigManager(vault_dir=tmp_path, protect_fn=_mock_protect, unprotect_fn=_mock_unprotect)
    with pytest.raises(ConfigValidationError):
        manager.validate_config_text(incomplete_conf)


def test_private_key_and_preshared_key_never_exposed_in_errors(tmp_path: Path) -> None:
    bad_priv = "SUPER_SECRET_INVALID_KEY_DO_NOT_LEAK_12345"
    conf_bad_priv = f"""[Interface]
PrivateKey = {bad_priv}
Address = 10.8.0.2/32

[Peer]
PublicKey = {SERVER_PUBLIC_KEY}
Endpoint = 203.0.113.50:51820
AllowedIPs = 0.0.0.0/0
"""
    manager = ConfigManager(vault_dir=tmp_path, protect_fn=_mock_protect, unprotect_fn=_mock_unprotect)
    with pytest.raises(ConfigValidationError) as exc_info:
        manager.validate_config_text(conf_bad_priv)
    assert bad_priv not in str(exc_info.value)

    bad_psk = "INVALID_PRESHARED_SECRET_VALUE_999"
    conf_bad_psk = f"""[Interface]
PrivateKey = {PRIVATE_KEY_SECRET}
Address = 10.8.0.2/32

[Peer]
PublicKey = {SERVER_PUBLIC_KEY}
PresharedKey = {bad_psk}
Endpoint = 203.0.113.50:51820
AllowedIPs = 0.0.0.0/0
"""
    with pytest.raises(ConfigValidationError) as psk_exc:
        manager.validate_config_text(conf_bad_psk)
    assert bad_psk not in str(psk_exc.value)


@pytest.mark.parametrize("directive", ["PreUp", "PostUp", "PreDown", "PostDown", "Table"])
def test_unsafe_directives_rejected_without_executing_or_leaking_payload(
    tmp_path: Path, directive: str
) -> None:
    sentinel_file = tmp_path / "should_not_exist.txt"
    payload_cmd = f"powershell -Command New-Item '{sentinel_file}'"
    unsafe_conf = f"""[Interface]
PrivateKey = {PRIVATE_KEY_SECRET}
Address = 10.8.0.2/32
{directive} = {payload_cmd}

[Peer]
PublicKey = {SERVER_PUBLIC_KEY}
Endpoint = 203.0.113.50:51820
AllowedIPs = 0.0.0.0/0
"""
    manager = ConfigManager(vault_dir=tmp_path, protect_fn=_mock_protect, unprotect_fn=_mock_unprotect)
    with pytest.raises(ConfigValidationError) as exc_info:
        manager.validate_config_text(unsafe_conf)

    assert directive in str(exc_info.value)
    assert "powershell" not in str(exc_info.value)
    assert not sentinel_file.exists()


def test_import_list_overwrite_protection_and_remove_profile(tmp_path: Path) -> None:
    src_dir = tmp_path / "user_downloads"
    vault_dir = tmp_path / "vault"
    src_dir.mkdir()
    src_file = src_dir / "my-ubuntu.conf"
    src_file.write_text(VALID_CONF, encoding="utf-8")

    unprotect_called = False

    def fail_if_unprotect_called(_blob: bytes) -> bytes:
        nonlocal unprotect_called
        unprotect_called = True
        return b""

    manager = ConfigManager(
        vault_dir=vault_dir,
        protect_fn=_mock_protect,
        unprotect_fn=fail_if_unprotect_called,
    )

    imported = manager.import_profile(src_file)
    assert imported.name == "my-ubuntu"
    assert imported.dpapi_protected is True

    # Original file remains untouched; vault holds only .conf.dpapi + .meta.json (no plaintext .conf!)
    assert src_file.is_file()
    assert not (vault_dir / "my-ubuntu.conf").exists()
    dpapi_path = vault_dir / "my-ubuntu.conf.dpapi"
    meta_path = vault_dir / "my-ubuntu.meta.json"
    assert dpapi_path.is_file()
    assert meta_path.is_file()

    # Vault files never contain plaintext private key
    assert PRIVATE_KEY_SECRET.encode("utf-8") not in dpapi_path.read_bytes()
    meta_text = meta_path.read_text(encoding="utf-8")
    assert PRIVATE_KEY_SECRET not in meta_text
    assert PRESHARED_KEY_SECRET not in meta_text
    assert json.loads(meta_text)["endpoint"] == "203.0.113.50:51820"

    # Listing profiles must NOT decrypt private keys
    listed = manager.list_profiles()
    assert len(listed) == 1
    assert listed[0].name == "my-ubuntu"
    assert unprotect_called is False

    # Importing duplicate name without overwrite=True raises ProfileExistsError
    with pytest.raises(ProfileExistsError):
        manager.import_profile(src_file)

    # Explicit overwrite succeeds
    overwritten = manager.import_profile(src_file, overwrite=True)
    assert overwritten.name == "my-ubuntu"

    # Removal deletes vault entries without touching source .conf
    manager.remove_profile("my-ubuntu")
    assert manager.list_profiles() == []
    assert not dpapi_path.exists()
    assert not meta_path.exists()
    assert src_file.is_file()


def test_real_windows_dpapi_round_trip(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows DPAPI test requires win32.")

    src_file = tmp_path / "dpapi-test.conf"
    src_file.write_text(VALID_CONF, encoding="utf-8")
    vault_dir = tmp_path / "dpapi_vault"

    manager = ConfigManager(vault_dir=vault_dir)
    profile = manager.import_profile(src_file)

    encrypted_blob = (vault_dir / f"{profile.name}.conf.dpapi").read_bytes()
    assert PRIVATE_KEY_SECRET.encode("utf-8") not in encrypted_blob

    decrypted = dpapi_unprotect(encrypted_blob).decode("utf-8")
    assert f"PrivateKey = {PRIVATE_KEY_SECRET}" in decrypted
    assert "Endpoint = 203.0.113.50:51820" in decrypted

    # Direct protect/unprotect sanity check on random bytes
    raw = os.urandom(64)
    protected = dpapi_protect(raw)
    assert dpapi_unprotect(protected) == raw

    # Tampering with DPAPI ciphertext must fail decryption with ProfileStorageError
    tampered = bytearray(protected)
    tampered[len(tampered) // 2] ^= 0xFF
    with pytest.raises(ProfileStorageError):
        dpapi_unprotect(bytes(tampered))


def test_dpapi_protect_supports_user_and_machine_scopes(tmp_path: Path) -> None:
    if sys.platform != "win32":
        pytest.skip("Windows DPAPI test requires win32.")

    payload = b"dummy-wireguard-runtime-bytes"
    user_blob = dpapi_protect(payload)  # default user-scoped
    assert dpapi_unprotect(user_blob) == payload

    machine_blob = dpapi_protect(payload, description="mytunnel-runtime", local_machine=True)
    assert dpapi_unprotect(machine_blob) == payload


def test_export_validated_config_bytes_returns_clean_config(tmp_path: Path) -> None:
    src_file = tmp_path / "export-ok.conf"
    src_file.write_text(VALID_CONF, encoding="utf-8")
    vault_dir = tmp_path / "vault"

    manager = ConfigManager(vault_dir=vault_dir, protect_fn=_mock_protect, unprotect_fn=_mock_unprotect)
    manager.import_profile(src_file)

    exported = manager.export_validated_config_bytes("export-ok")
    text = exported.decode("utf-8")
    assert f"PrivateKey = {PRIVATE_KEY_SECRET}" in text
    assert "Endpoint = 203.0.113.50:51820" in text
    assert "AllowedIPs = 0.0.0.0/0, ::/0" in text

    with pytest.raises(FileNotFoundError):
        manager.export_validated_config_bytes("does-not-exist")


@pytest.mark.parametrize("directive", ["PreUp", "PostUp", "PreDown", "PostDown", "Table"])
def test_export_validated_config_bytes_rejects_tampered_vault_hooks_without_leaking_key(
    tmp_path: Path, directive: str
) -> None:
    src_file = tmp_path / "tamper-test.conf"
    src_file.write_text(VALID_CONF, encoding="utf-8")
    vault_dir = tmp_path / "vault"

    manager = ConfigManager(vault_dir=vault_dir, protect_fn=_mock_protect, unprotect_fn=_mock_unprotect)
    manager.import_profile(src_file)

    # Simulate tampered vault blob injecting an untrusted directive
    tampered_conf = VALID_CONF + f"\n{directive} = cmd.exe /c whoami\n"
    (vault_dir / "tamper-test.conf.dpapi").write_bytes(_mock_protect(tampered_conf.encode("utf-8")))

    with pytest.raises(ConfigValidationError) as exc_info:
        manager.export_validated_config_bytes("tamper-test")

    err_msg = str(exc_info.value)
    assert directive in err_msg
    assert "whoami" not in err_msg
    assert PRIVATE_KEY_SECRET not in err_msg
    assert PRESHARED_KEY_SECRET not in err_msg


def test_export_validated_config_bytes_never_exposes_corrupted_private_key(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    vault_dir.mkdir()
    bad_secret = "UNSAFE_RAW_PRIVATE_KEY_LEAK_CHECK_98765"
    bad_conf = (
        f"[Interface]\nPrivateKey = {bad_secret}\nAddress = 10.8.0.2/32\n"
        f"[Peer]\nPublicKey = {SERVER_PUBLIC_KEY}\nEndpoint = 203.0.113.50:51820\nAllowedIPs = 0.0.0.0/0\n"
    )
    (vault_dir / "corrupt.conf.dpapi").write_bytes(_mock_protect(bad_conf.encode("utf-8")))

    manager = ConfigManager(vault_dir=vault_dir, protect_fn=_mock_protect, unprotect_fn=_mock_unprotect)
    with pytest.raises(ConfigValidationError) as exc_info:
        manager.export_validated_config_bytes("corrupt")

    assert bad_secret not in str(exc_info.value)

    # Non-UTF8 decrypted bytes also fail safely without echoing bytes
    (vault_dir / "nonutf8.conf.dpapi").write_bytes(_mock_protect(b"\xff\xfe\xfd" + bad_secret.encode("ascii")))
    with pytest.raises(ConfigValidationError) as utf_exc:
        manager.export_validated_config_bytes("nonutf8")
    assert bad_secret not in str(utf_exc.value)
