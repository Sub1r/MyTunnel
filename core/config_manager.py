"""WireGuard configuration validation and DPAPI-backed profile management.

Milestone 2 implements:
- Safe, non-executing parsing and structural validation of WireGuard `.conf` files.
- Strict rejection of untrusted script hooks (`PreUp`, `PostUp`, `PreDown`, `PostDown`, `Table`)
  and unrecognized directives.
- Extraction of safe display metadata (endpoint, interface IP/CIDR, DNS, peer public key,
  allowed IPs, persistent keepalive) while NEVER logging, storing in UI models, or
  exposing client private keys or preshared keys in error messages.
- Protected profile persistence in `%LOCALAPPDATA%\\MyTunnel\\profiles` (configurable)
  using Windows DPAPI (`CryptProtectData` -> `.conf.dpapi`) plus separate non-secret
  `.meta.json` index files.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import ipaddress
import json
import os
import re
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from models.connection import TunnelProfile

if sys.platform == "win32":
    from ctypes import wintypes
else:  # pragma: no cover
    wintypes = None  # type: ignore[assignment]


MAX_CONFIG_BYTES = 65_536
SAFE_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
VALID_INTERFACE_KEYS = frozenset({"privatekey", "address", "dns", "mtu", "listenport", "fwmark"})
VALID_PEER_KEYS = frozenset({"publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"})
SECRET_KEYS = frozenset({"privatekey", "presharedkey"})

CRYPTPROTECT_UI_FORBIDDEN = 0x1
CRYPTPROTECT_LOCAL_MACHINE = 0x4
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x00000800


class ConfigValidationError(ValueError):
    """Raised when an imported WireGuard configuration fails safety or syntax checks."""


class ProfileExistsError(FileExistsError):
    """Raised when importing a profile name that already exists without explicit overwrite."""


class ProfileStorageError(OSError):
    """Raised when DPAPI protection or vault I/O fails."""


@dataclass(frozen=True)
class _ValidatedConfig:
    """Internal validated result holding sanitized config text alongside safe UI metadata."""

    profile: TunnelProfile
    normalized_config_text: str


# --- Windows DPAPI Wrappers -------------------------------------------------


def dpapi_protect(
    plaintext: bytes,
    description: str = "MyTunnel WireGuard Profile",
    local_machine: bool = False,
) -> bytes:
    """Protect sensitive configuration bytes using Windows DPAPI (`CryptProtectData`).

    By default (`local_machine=False`), uses user-scoped DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`).
    When `local_machine=True`, adds `CRYPTPROTECT_LOCAL_MACHINE` so `LocalSystem` tunnel
    services can decrypt protected runtime blobs inside ACL-restricted directories.
    """
    if sys.platform != "win32":
        raise ProfileStorageError("Windows DPAPI storage is only available on Windows.")

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
        ]

    crypt32 = ctypes.WinDLL("crypt32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)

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
    src_buf = (ctypes.c_ubyte * len(plaintext)).from_buffer_copy(plaintext)
    in_blob = DATA_BLOB(len(plaintext), src_buf)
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
        err_code = ctypes.get_last_error()
        raise ProfileStorageError(f"Windows DPAPI encryption failed (Win32 error {err_code}).")

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(protected_blob: bytes) -> bytes:
    """Decrypt DPAPI-protected bytes via Windows `CryptUnprotectData`."""
    if sys.platform != "win32":
        raise ProfileStorageError("Windows DPAPI storage is only available on Windows.")

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
        ]

    crypt32 = ctypes.WinDLL("crypt32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
    kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)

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

    src_buf = (ctypes.c_ubyte * len(protected_blob)).from_buffer_copy(protected_blob)
    in_blob = DATA_BLOB(len(protected_blob), src_buf)
    out_blob = DATA_BLOB()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        err_code = ctypes.get_last_error()
        raise ProfileStorageError(f"Windows DPAPI decryption failed (Win32 error {err_code}).")

    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            kernel32.LocalFree(out_blob.pbData)


# --- Validation Helpers -----------------------------------------------------


def sanitize_profile_name(raw_name: str) -> str:
    """Normalize a user/file name into a safe Windows WireGuard tunnel name."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", raw_name.strip()).strip("-_")
    if not cleaned:
        raise ConfigValidationError(
            "Profile name must contain at least one letter or digit (A-Z, 0-9, _, -)."
        )
    truncated = cleaned[:32]
    if not SAFE_PROFILE_NAME_RE.match(truncated):
        raise ConfigValidationError("Profile name contains invalid characters.")
    return truncated


def _validate_wireguard_key(value: str, key_label: str) -> str:
    """Validate a base64-encoded 32-byte WireGuard key without echoing its value in errors."""
    cleaned = value.strip()
    if len(cleaned) != 44 or not cleaned.endswith("="):
        raise ConfigValidationError(
            f"{key_label} is invalid (must be a 44-character base64 WireGuard key)."
        )
    try:
        decoded = base64.b64decode(cleaned.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ConfigValidationError(f"{key_label} is not valid base64.") from exc
    if len(decoded) != 32:
        raise ConfigValidationError(f"{key_label} must decode to exactly 32 bytes.")
    return cleaned


def _format_public_key_preview(public_key: str) -> str:
    if len(public_key) <= 16:
        return public_key
    return f"{public_key[:10]}...{public_key[-6:]}"


def _validate_cidr_list(raw: str, field_name: str) -> tuple[str, ...]:
    items = [item.strip() for item in raw.split(",") if item.strip()]
    if not items:
        raise ConfigValidationError(f"{field_name} cannot be empty.")
    validated: list[str] = []
    for item in items:
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise ConfigValidationError(f"{field_name} contains an invalid IP/CIDR entry.") from exc
        validated.append(item)
    return tuple(validated)


def _validate_dns_list(raw: str) -> tuple[str, ...]:
    items = [item.strip() for item in raw.split(",") if item.strip()]
    if not items:
        raise ConfigValidationError("DNS directive cannot be empty if specified.")
    validated: list[str] = []
    for item in items:
        try:
            ipaddress.ip_address(item)
        except ValueError as exc:
            raise ConfigValidationError("DNS must contain valid IPv4 or IPv6 addresses.") from exc
        validated.append(item)
    return tuple(validated)


def _validate_endpoint(raw: str) -> str:
    endpoint = raw.strip()
    if not endpoint:
        raise ConfigValidationError("Peer Endpoint cannot be empty.")

    if endpoint.startswith("["):
        end_bracket = endpoint.find("]")
        if end_bracket == -1 or not endpoint[end_bracket + 1 :].startswith(":"):
            raise ConfigValidationError("Peer Endpoint IPv6 format must be [address]:port.")
        host = endpoint[1:end_bracket]
        port_str = endpoint[end_bracket + 2 :]
        try:
            ipaddress.IPv6Address(host)
        except ValueError as exc:
            raise ConfigValidationError("Peer Endpoint contains an invalid IPv6 address.") from exc
    else:
        if ":" not in endpoint:
            raise ConfigValidationError("Peer Endpoint must include a port (host:port).")
        host, port_str = endpoint.rsplit(":", 1)
        host = host.strip()
        if not host or any(ch.isspace() for ch in host):
            raise ConfigValidationError("Peer Endpoint hostname/IP is invalid.")

    try:
        port = int(port_str)
    except ValueError as exc:
        raise ConfigValidationError("Peer Endpoint port must be a valid integer (1–65535).") from exc
    if not (1 <= port <= 65535):
        raise ConfigValidationError("Peer Endpoint port must be between 1 and 65535.")

    return endpoint


def _strip_comment(line: str) -> str:
    """Strip WireGuard `#` or `;` comments cleanly."""
    for marker in ("#", ";"):
        idx = line.find(marker)
        if idx != -1:
            line = line[:idx]
    return line.strip()


def _default_vault_dir() -> Path:
    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app_data:
        return Path(local_app_data) / "MyTunnel" / "profiles"
    return Path.home() / ".mytunnel" / "profiles"


# --- ConfigManager ----------------------------------------------------------


class ConfigManager:
    """Validates, stores, lists, and deletes WireGuard tunnel profiles safely."""

    FORBIDDEN_DIRECTIVES: frozenset[str] = frozenset(
        {"preup", "postup", "predown", "postdown", "table"}
    )

    def __init__(
        self,
        vault_dir: Path | None = None,
        protect_fn: Callable[[bytes], bytes] | None = None,
        unprotect_fn: Callable[[bytes], bytes] | None = None,
    ) -> None:
        self.vault_dir = vault_dir if vault_dir is not None else _default_vault_dir()
        self._protect = protect_fn or dpapi_protect
        self._unprotect = unprotect_fn or dpapi_unprotect

    def _parse_and_validate(self, raw_text: str, profile_name: str = "imported") -> _ValidatedConfig:
        """Strictly parse a WireGuard `.conf` text without executing anything or leaking secrets."""
        if not isinstance(raw_text, str) or not raw_text.strip():
            raise ConfigValidationError("Configuration file is empty.")

        encoded_bytes = raw_text.encode("utf-8", errors="strict")
        if len(encoded_bytes) > MAX_CONFIG_BYTES:
            raise ConfigValidationError(
                f"Configuration exceeds maximum safe size ({MAX_CONFIG_BYTES} bytes)."
            )

        current_section: str | None = None
        interface_seen = 0
        interface_data: dict[str, str] = {}
        peers_data: list[dict[str, str]] = []

        for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
            line = _strip_comment(raw_line)
            if not line:
                continue

            if line.startswith("[") and line.endswith("]"):
                section_name = line[1:-1].strip().lower()
                if section_name == "interface":
                    interface_seen += 1
                    if interface_seen > 1:
                        raise ConfigValidationError("Configuration must contain only one [Interface] section.")
                    current_section = "interface"
                elif section_name == "peer":
                    peers_data.append({})
                    current_section = "peer"
                else:
                    raise ConfigValidationError(
                        f"Unsupported section '[{line[1:-1].strip()}]' on line {line_no}."
                    )
                continue

            if current_section is None:
                raise ConfigValidationError(
                    f"Line {line_no} appears outside any [Interface] or [Peer] section."
                )

            if "=" not in line:
                raise ConfigValidationError(f"Malformed configuration syntax on line {line_no} (missing '=').")

            raw_key, raw_value = line.split("=", 1)
            key = raw_key.strip()
            key_lower = key.lower()
            value = raw_value.strip()

            # Block dangerous script/routing directives explicitly before anything else
            if key_lower in self.FORBIDDEN_DIRECTIVES:
                raise ConfigValidationError(
                    f"Unsafe directive '{key}' on line {line_no} is blocked for security "
                    "(command hooks and custom routing tables are not permitted)."
                )

            if current_section == "interface":
                if key_lower not in VALID_INTERFACE_KEYS:
                    raise ConfigValidationError(
                        f"Unsupported [Interface] directive '{key}' on line {line_no}."
                    )
                if key_lower in interface_data:
                    raise ConfigValidationError(f"Duplicate [Interface] directive '{key}' on line {line_no}.")
                interface_data[key_lower] = value
            else:
                if key_lower not in VALID_PEER_KEYS:
                    raise ConfigValidationError(
                        f"Unsupported [Peer] directive '{key}' on line {line_no}."
                    )
                current_peer = peers_data[-1]
                if key_lower in current_peer:
                    raise ConfigValidationError(f"Duplicate [Peer] directive '{key}' on line {line_no}.")
                current_peer[key_lower] = value

        if interface_seen != 1:
            raise ConfigValidationError("Configuration must include an [Interface] section.")
        if not peers_data:
            raise ConfigValidationError("Configuration must include at least one [Peer] section.")

        # Validate [Interface] fields
        if "privatekey" not in interface_data:
            raise ConfigValidationError("[Interface] is missing required PrivateKey.")
        validated_privkey = _validate_wireguard_key(interface_data["privatekey"], "Interface PrivateKey")

        if "address" not in interface_data:
            raise ConfigValidationError("[Interface] is missing required Address.")
        addresses = _validate_cidr_list(interface_data["address"], "[Interface] Address")

        dns_servers: tuple[str, ...] = ()
        if "dns" in interface_data:
            dns_servers = _validate_dns_list(interface_data["dns"])

        if "mtu" in interface_data:
            try:
                mtu = int(interface_data["mtu"])
            except ValueError as exc:
                raise ConfigValidationError("[Interface] MTU must be an integer.") from exc
            if not (576 <= mtu <= 65535):
                raise ConfigValidationError("[Interface] MTU must be between 576 and 65535.")

        if "listenport" in interface_data:
            try:
                lport = int(interface_data["listenport"])
            except ValueError as exc:
                raise ConfigValidationError("[Interface] ListenPort must be an integer.") from exc
            if not (1 <= lport <= 65535):
                raise ConfigValidationError("[Interface] ListenPort must be between 1 and 65535.")

        # Validate [Peer] sections
        validated_peers: list[dict[str, object]] = []
        for idx, peer in enumerate(peers_data, start=1):
            if "publickey" not in peer:
                raise ConfigValidationError(f"[Peer] #{idx} is missing required PublicKey.")
            pub_key = _validate_wireguard_key(peer["publickey"], f"[Peer] #{idx} PublicKey")

            psk: str | None = None
            if "presharedkey" in peer:
                psk = _validate_wireguard_key(peer["presharedkey"], f"[Peer] #{idx} PresharedKey")

            if "endpoint" not in peer:
                raise ConfigValidationError(f"[Peer] #{idx} is missing required Endpoint.")
            endpoint = _validate_endpoint(peer["endpoint"])

            if "allowedips" not in peer:
                raise ConfigValidationError(f"[Peer] #{idx} is missing required AllowedIPs.")
            allowed_ips = _validate_cidr_list(peer["allowedips"], f"[Peer] #{idx} AllowedIPs")

            keepalive: int | None = None
            if "persistentkeepalive" in peer:
                raw_ka = peer["persistentkeepalive"].lower()
                if raw_ka != "off":
                    try:
                        keepalive = int(raw_ka)
                    except ValueError as exc:
                        raise ConfigValidationError(
                            f"[Peer] #{idx} PersistentKeepalive must be an integer or 'off'."
                        ) from exc
                    if not (0 <= keepalive <= 65535):
                        raise ConfigValidationError(
                            f"[Peer] #{idx} PersistentKeepalive must be between 0 and 65535."
                        )

            validated_peers.append(
                {
                    "publickey": pub_key,
                    "presharedkey": psk,
                    "endpoint": endpoint,
                    "allowedips": allowed_ips,
                    "persistentkeepalive": keepalive,
                }
            )

        # Build canonical normalized config text (only validated directives, zero comments/hooks)
        norm_lines = [
            "[Interface]",
            f"PrivateKey = {validated_privkey}",
            f"Address = {', '.join(addresses)}",
        ]
        if dns_servers:
            norm_lines.append(f"DNS = {', '.join(dns_servers)}")
        if "mtu" in interface_data:
            norm_lines.append(f"MTU = {interface_data['mtu']}")
        if "listenport" in interface_data:
            norm_lines.append(f"ListenPort = {interface_data['listenport']}")

        for peer_info in validated_peers:
            norm_lines.extend(
                [
                    "",
                    "[Peer]",
                    f"PublicKey = {peer_info['publickey']}",
                ]
            )
            if peer_info["presharedkey"]:
                norm_lines.append(f"PresharedKey = {peer_info['presharedkey']}")
            norm_lines.append(f"Endpoint = {peer_info['endpoint']}")
            allowed_tuple = peer_info["allowedips"]
            assert isinstance(allowed_tuple, tuple)
            norm_lines.append(f"AllowedIPs = {', '.join(allowed_tuple)}")
            if peer_info["persistentkeepalive"] is not None:
                norm_lines.append(f"PersistentKeepalive = {peer_info['persistentkeepalive']}")

        primary_peer = validated_peers[0]
        primary_pub = str(primary_peer["publickey"])
        primary_allowed = primary_peer["allowedips"]
        assert isinstance(primary_allowed, tuple)
        primary_ka = primary_peer["persistentkeepalive"]
        assert primary_ka is None or isinstance(primary_ka, int)

        profile = TunnelProfile(
            name=profile_name,
            endpoint=str(primary_peer["endpoint"]),
            interface_address=", ".join(addresses),
            dns_servers=dns_servers,
            allowed_ips=primary_allowed,
            peer_public_key=primary_pub,
            peer_public_key_preview=_format_public_key_preview(primary_pub),
            persistent_keepalive=primary_ka,
            dpapi_protected=False,
            storage_label="Validated (not stored)",
            imported_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        )
        return _ValidatedConfig(
            profile=profile,
            normalized_config_text="\n".join(norm_lines) + "\n",
        )

    def validate_config_text(self, raw_text: str, profile_name: str = "imported") -> TunnelProfile:
        """Parse and validate a WireGuard `.conf` payload without storing secrets in the returned model."""
        sanitized_name = sanitize_profile_name(profile_name)
        return self._parse_and_validate(raw_text, profile_name=sanitized_name).profile

    def _dpapi_path(self, safe_name: str) -> Path:
        return self.vault_dir / f"{safe_name}.conf.dpapi"

    def _meta_path(self, safe_name: str) -> Path:
        return self.vault_dir / f"{safe_name}.meta.json"

    def profile_exists(self, profile_name: str) -> bool:
        """Return True if a stored profile with the sanitized name already exists."""
        safe_name = sanitize_profile_name(profile_name)
        return self._dpapi_path(safe_name).exists() or self._meta_path(safe_name).exists()

    def import_profile(
        self,
        source_path: Path,
        profile_name: str | None = None,
        overwrite: bool = False,
    ) -> TunnelProfile:
        """Validate a user `.conf` file and store it encrypted via Windows DPAPI.

        Never modifies or deletes `source_path`. Never writes plaintext `.conf` copies
        into the vault, and never echoes private keys in errors.
        """
        if not source_path.is_file():
            raise ConfigValidationError("Selected configuration file does not exist.")
        if source_path.stat().st_size > MAX_CONFIG_BYTES:
            raise ConfigValidationError(
                f"Configuration file exceeds maximum safe size ({MAX_CONFIG_BYTES} bytes)."
            )

        try:
            raw_text = source_path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as exc:
            raise ConfigValidationError("Unable to read configuration file as UTF-8 text.") from exc

        safe_name = sanitize_profile_name(profile_name or source_path.stem)
        if not overwrite and self.profile_exists(safe_name):
            raise ProfileExistsError(
                f"Profile '{safe_name}' already exists. Explicit confirmation is required to overwrite."
            )

        validated = self._parse_and_validate(raw_text, profile_name=safe_name)

        # Encrypt normalized configuration via Windows DPAPI before writing to disk
        protected_bytes = self._protect(validated.normalized_config_text.encode("utf-8"))

        self.vault_dir.mkdir(parents=True, exist_ok=True)
        dpapi_file = self._dpapi_path(safe_name)
        meta_file = self._meta_path(safe_name)

        stored_profile = TunnelProfile(
            name=validated.profile.name,
            endpoint=validated.profile.endpoint,
            interface_address=validated.profile.interface_address,
            dns_servers=validated.profile.dns_servers,
            allowed_ips=validated.profile.allowed_ips,
            peer_public_key=validated.profile.peer_public_key,
            peer_public_key_preview=validated.profile.peer_public_key_preview,
            persistent_keepalive=validated.profile.persistent_keepalive,
            dpapi_protected=True,
            storage_label="Windows DPAPI (.conf.dpapi)",
            imported_at=validated.profile.imported_at,
        )

        metadata_payload = {
            "name": stored_profile.name,
            "endpoint": stored_profile.endpoint,
            "interface_address": stored_profile.interface_address,
            "dns_servers": list(stored_profile.dns_servers),
            "allowed_ips": list(stored_profile.allowed_ips),
            "peer_public_key": stored_profile.peer_public_key,
            "peer_public_key_preview": stored_profile.peer_public_key_preview,
            "persistent_keepalive": stored_profile.persistent_keepalive,
            "dpapi_protected": stored_profile.dpapi_protected,
            "storage_label": stored_profile.storage_label,
            "imported_at": stored_profile.imported_at,
        }

        dpapi_file.write_bytes(protected_bytes)
        meta_file.write_text(json.dumps(metadata_payload, indent=2), encoding="utf-8")
        return stored_profile

    def list_profiles(self) -> list[TunnelProfile]:
        """List stored tunnel profiles from `.meta.json` without decrypting private keys."""
        if not self.vault_dir.exists():
            return []

        profiles: list[TunnelProfile] = []
        for meta_file in sorted(self.vault_dir.glob("*.meta.json")):
            try:
                data = json.loads(meta_file.read_text(encoding="utf-8"))
                safe_name = sanitize_profile_name(str(data["name"]))
                if not self._dpapi_path(safe_name).is_file():
                    continue
                profiles.append(
                    TunnelProfile(
                        name=safe_name,
                        endpoint=str(data.get("endpoint", "Not specified")),
                        interface_address=str(data.get("interface_address", "Not specified")),
                        dns_servers=tuple(str(x) for x in data.get("dns_servers", ())),
                        allowed_ips=tuple(str(x) for x in data.get("allowed_ips", ())),
                        peer_public_key=str(data.get("peer_public_key", "")),
                        peer_public_key_preview=str(data.get("peer_public_key_preview", "Unavailable")),
                        persistent_keepalive=data.get("persistent_keepalive"),
                        dpapi_protected=bool(data.get("dpapi_protected", True)),
                        storage_label=str(data.get("storage_label", "Windows DPAPI (.conf.dpapi)")),
                        imported_at=str(data.get("imported_at", "")),
                    )
                )
            except (OSError, ValueError, KeyError, TypeError):
                continue
        return profiles

    def remove_profile(self, profile_name: str) -> None:
        """Remove a stored profile's DPAPI file and metadata from the vault."""
        safe_name = sanitize_profile_name(profile_name)
        dpapi_file = self._dpapi_path(safe_name)
        meta_file = self._meta_path(safe_name)
        if not dpapi_file.exists() and not meta_file.exists():
            raise FileNotFoundError(f"Profile '{safe_name}' does not exist in vault.")
        if dpapi_file.exists():
            dpapi_file.unlink()
        if meta_file.exists():
            meta_file.unlink()

    def export_validated_config_bytes(self, profile_name: str) -> bytes:
        """Decrypt a stored profile into memory and re-validate before handoff.

        Ensures tampered vault payloads containing unsafe script hooks or invalid
        syntax are rejected without exposing private keys or raw secrets in errors.
        """
        safe_name = sanitize_profile_name(profile_name)
        dpapi_file = self._dpapi_path(safe_name)

        vault_resolved = self.vault_dir.resolve()
        dpapi_resolved = dpapi_file.resolve()
        if dpapi_resolved.parent != vault_resolved:
            raise ConfigValidationError("Resolved profile path escaped the configured vault directory.")

        if not dpapi_file.is_file():
            raise FileNotFoundError(f"Profile '{safe_name}' does not exist in vault.")

        try:
            encrypted_blob = dpapi_file.read_bytes()
        except OSError as exc:
            raise ProfileStorageError(f"Failed to read protected profile '{safe_name}'.") from exc

        try:
            decrypted_bytes = self._unprotect(encrypted_blob)
        except ProfileStorageError:
            raise
        except Exception as exc:
            raise ProfileStorageError(f"Failed to decrypt protected profile '{safe_name}'.") from exc

        if len(decrypted_bytes) > MAX_CONFIG_BYTES:
            raise ConfigValidationError(
                f"Decrypted configuration exceeds maximum safe size ({MAX_CONFIG_BYTES} bytes)."
            )

        try:
            raw_text = decrypted_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ConfigValidationError(
                f"Stored configuration for '{safe_name}' is not valid UTF-8 text."
            ) from exc

        validated = self._parse_and_validate(raw_text, profile_name=safe_name)
        return validated.normalized_config_text.encode("utf-8")
