# MyTunnel — Code Signing Policy (Draft)

> **Status: Draft — not yet submitted to or approved by SignPath Foundation.**
> MyTunnel release binaries are **not** currently code-signed. This policy documents the intended signing scope and governance model for a future SignPath Foundation application.

## Attribution

If approved by SignPath Foundation, release signing will display:

> Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

## Roles (SignPath Foundation)

- **Committers:** Netro (`Sub1r/MyTunnel`). Code and release-workflow changes affecting signed artifacts must be committed to the public `main` branch of `https://github.com/Sub1r/MyTunnel` with reviewable build provenance.
- **Reviewers:** All external pull requests must be reviewed before merge. (Until additional maintainers join, solo-maintainer governance is disclosed explicitly in the SignPath application.)
- **Approvers:** Manual approval is required for each signing request before a release binary is signed.
- **Account Security:** Two-factor / multi-factor authentication (2FA/MFA) is required on both GitHub and SignPath accounts used for this project.

## Intended Signed Artifacts

Only binaries authored and built directly from this repository in automated, reproducible CI/CD workflows (such as GitHub Actions) will be submitted for signing:

1. `mytunnel_launcher.exe` — native Windows x64 bootstrap launcher compiled from `native/mytunnel_launcher.c`.
2. `MyTunnel.exe` — packaged desktop GUI executable (built from this repository's Python sources; Qt/PySide6 libraries remain replaceable alongside it).
3. `MyTunnelSetup-<version>-x64.exe` — Windows installer produced from this repository's packaging script.

**Not signed by MyTunnel:**

- Official CPython 3.13.x embeddable runtime binaries (retain upstream Python Software Foundation signatures/provenance or are bundled unmodified as documented).
- Official `PySide6-Essentials` / `shiboken6` / Qt 6 DLLs and plugins (kept replaceable under LGPL-3.0-only).
- WireGuard for Windows (`wireguard.exe`, `wg.exe`, Wintun driver) — installed separately by the user from WireGuard's official distribution.
- Microsoft Visual C++ Redistributable (`vc_redist.x64.exe`) — upstream Microsoft package.

## Build Provenance and Integrity

- All signed builds must originate from clean, tagged commits in the public repository through automated CI/CD rather than developer workstations.
- SHA-256 checksums for all release artifacts are published alongside each GitHub release.
- Source/developer runs accept optional `--expected-launcher-sha256` and `--expected-helper-sha256` CLI arguments. Frozen release builds reject CLI pin overrides, require compiled-in `core._release_pins` values generated during the release build, and never trust `install_manifest.json` as a root of trust.

## Privacy and Security Policy

- MyTunnel performs **no background telemetry**, analytics, or automatic crash reporting.
- The only outbound network request initiated by MyTunnel itself is the **on-demand** Public IP Check when the user clicks **Check IP**, which sends a standard HTTPS request to `api.ipify.org` (certificate-validated, bounded timeout and size). `api.ipify.org` observes the current egress IP address; MyTunnel does not log or persist the returned IP address.
- Authenticode signature verification uses cache-only chain-excluding-root revocation checking (`WTD_CACHE_ONLY_URL_RETRIEVAL`), so MyTunnel emits no background OCSP/CRL network traffic during verification.
- VPN private keys are stored using user-scoped Windows DPAPI (`.conf.dpapi`) and are never logged, printed, or transmitted by MyTunnel outside WireGuard for Windows.
- Dangerous WireGuard script hooks (`PreUp`, `PostUp`, `PreDown`, `PostDown`) and `Table` overrides are rejected before import and before config export.
- **Installation, System Changes, and Uninstallation:** Future Windows installers will clearly disclose all system changes during setup (protected `Program Files` directories and runtime files) and provide automated clean uninstallation.
- **Security Contact:** Report vulnerabilities through GitHub Security Advisories at `https://github.com/Sub1r/MyTunnel/security/advisories`.
- All software distributed under this policy must remain free of malware, adware, and potentially unwanted programs.

## License Eligibility Note

- MyTunnel's own source code is licensed under the **MIT License** (see [`../LICENSE`](../LICENSE)).
- The packaged GUI dynamically uses `PySide6-Essentials` and `shiboken6` under their **LGPL-3.0-only** open-source license option (see [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) and [`QT_RELINKING.md`](QT_RELINKING.md)), keeping Qt/PySide6 libraries replaceable in `--onedir` layout.
- Commercial dual-licensing options offered by The Qt Company are **not** used by MyTunnel.
