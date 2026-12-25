# MyTunnel — Security Architecture & Threat Model

## Core Security Principles
1. **Official WireGuard Cryptography Only**: All encryption, authentication, and key exchange are handled exclusively by the official WireGuard for Windows binaries (`wireguard.exe`, `wg.exe`, and the Wintun driver).
2. **No `shell=True` Subprocess Execution**: Every external call to `wireguard.exe`, `wg.exe`, or `sc.exe` must pass explicit argument lists (`subprocess.run([...], shell=False, timeout=...)`) with validated binary paths and sanitized tunnel names.
3. **No Arbitrary Script Execution from Imported `.conf` Files**:
   - WireGuard supports `PreUp`, `PostUp`, `PreDown`, and `PostDown` directives, which run under `LocalSystem` privileges when `HKLM\Software\WireGuard\DangerousScriptExecution` is enabled.
   - `ConfigManager` strictly rejects any `.conf` containing `PreUp`, `PostUp`, `PreDown`, `PostDown`, or `Table`.
4. **Private Key Protection**:
   - Private keys are never logged, printed to stdout/stderr, embedded in exceptions, or stored in `TunnelProfile` UI models.
   - Profile storage uses Windows DPAPI (`.conf.dpapi`) rather than unencrypted `.conf` files whenever possible, and `.gitignore` blocks all `*.conf`, `*.conf.dpapi`, and `*.key` files from version control.
5. **Explicit Administrator Elevation**:
   - Installing or controlling `WireGuardTunnel$<name>` services requires Windows Administrator privileges. MyTunnel requests elevation explicitly via Windows UAC rather than attempting privilege bypasses.
6. **Least System Modification & Zero Telemetry**:
   - No built-in analytics or background tracking.
   - No custom kill switch, firewall mutations, or manual DNS/routing edits without explicit future approval.
