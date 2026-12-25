# MyTunnel — Personal WireGuard VPN Desktop Client

**MyTunnel** is a Windows 11 desktop GUI built with **Python 3.13** and **PySide6** to manage personal VPN connections via the official **WireGuard for Windows** engine.

## Current Status

> **Pre-release notice:** MyTunnel has **not yet been runtime-validated as a working VPN**. Source implementation and non-privileged mocked tests exist across Milestones 1–5, and `mytunnel_launcher.exe` has been compiled locally and passed an ACL harness, but the native launcher has **not** been runtime-executed and no protected `Program Files` install, real WireGuard handshake, or routed-traffic validation has been completed. Do not treat the current repository as production-ready.

- **Milestone 1 (Source complete):** Project structure, domain models, dark cybersecurity UI theme, freshly authored SVG icons, multi-view dashboard (`Overview`, `Profiles`, `Diagnostics`, `Settings`), architecture & security docs, and baseline unit tests.
- **Milestone 2 (Source complete):** WireGuard for Windows detection (Registry, environment paths, PE file version, permission check), safe `.conf` validation (blocking `PreUp`/`PostUp`/`PreDown`/`PostDown`/`Table`), user-scoped Windows DPAPI profile vault (`.conf.dpapi`), and dashboard/profile integration.
- **Milestone 3 (Source implemented; non-privileged tests only):** Protected elevated helper (`core/elevated_helper.py`), Administrator helper installer (`scripts/install_protected_helper.ps1`), named-pipe `ElevationBridge`, `WireGuardManager`, and dashboard background worker integration.
- **Milestone 4 (Source implemented; non-privileged tests only):** Pure WireGuard telemetry parser and transfer-rate engine (`core/connection_monitor.py`), persistent read-only telemetry IPC session, and dashboard live-monitoring integration.
- **Milestone 5 (In progress):** Native Windows x64 bootstrap launcher (`native/mytunnel_launcher.c`) compiled locally with MSVC and ACL-harness tested (42/42), with source-level installer and elevation-bridge integration (non-privileged tests). **Pending:** native launcher runtime execution tests, independently trusted launcher pin or Authenticode signing, live diagnostics (`core/diagnostics.py`), and on-demand HTTPS public IP lookup (`core/network_info.py`).
- **Real VPN & release validation (Pending):** Full `Program Files` installation, end-to-end WireGuard handshake/routing tests, Windows release packaging, and final security review have not been performed.

## Setup (Windows PowerShell)

Run the following commands from the cloned repository root:

```powershell
# 1. Create a Python 3.13 virtual environment
py -3.13 -m venv .venv

# 2. Install PySide6 and pytest inside the virtual environment
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Running the Desktop Application

- **Honest Baseline Mode (default):**
  ```powershell
  .\.venv\Scripts\python.exe app.py
  ```
- **Development Preview Mode (clearly labelled sample UI placeholders only):**
  ```powershell
  .\.venv\Scripts\python.exe app.py --dev-preview
  ```

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

## Documentation
- [Architecture Overview](docs/architecture.md)
- [Security Architecture](docs/security.md)
- [Ubuntu WireGuard Server Guide](docs/server_setup.md)

## License
MyTunnel is licensed under the [MIT License](LICENSE). Third-party components, dependencies, and external binaries retain their own respective license terms.
