# MyTunnel — Architecture Overview

## Purpose
**MyTunnel** is a Windows 11 desktop VPN management interface written in Python 3.13 and PySide6 that wraps the official **WireGuard for Windows** client (`wireguard.exe` and `wg.exe`). MyTunnel never implements custom encryption or custom network protocols; WireGuard performs all Noise_IK key exchange, ChaCha20-Poly1305 packet encryption, and kernel/Wintun packet routing.

## Layered Module Design

```text
app.py (CLI flags & Qt startup)
 └── ui/ (PySide6 Desktop Presentation Layer)
      ├── main_window.py   (Sidebar navigation, window frame, status bar)
      ├── dashboard.py     (Overview, Profiles, Diagnostics, Settings views)
      ├── components.py    (StatusBadge, MetricCard, SectionCard, KeyValueRow)
      └── styles.py        (Cybersecurity dark-mode QSS palette)
 └── models/ (Pure Typed Domain Models)
      └── connection.py    (ConnectionState, TunnelProfile, TransferStats, AppSettings, DashboardSnapshot)
 └── core/ (Windows & WireGuard Integration Layer — Milestones 2–5)
      ├── wireguard_manager.py   (Binary detection & UAC-elevated service control)
      ├── config_manager.py      (.conf validation & DPAPI storage)
      ├── connection_monitor.py  (Live service status & `wg.exe` counter polling)
      ├── network_info.py        (On-demand HTTPS Public IP lookup)
      └── diagnostics.py         (Sanitized health checks & troubleshooting)
```

## Why This Separation Matters
1. **Testability**: `models/` and `core/` contain zero PySide6 UI dependencies, allowing `pytest` to mock Windows subprocesses cleanly.
2. **Security Boundary**: `TunnelProfile` intentionally omits the client's private key, ensuring UI widgets and log views can never accidentally leak private key material.
3. **Honest Status Reporting**: The UI renders `DashboardSnapshot` objects directly from verified OS state—never assuming a VPN is connected merely because a start command returned exit code 0.
