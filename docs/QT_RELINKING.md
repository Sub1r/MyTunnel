# Replacing and Relinking Qt / PySide6 Libraries (LGPL-3.0 Compliance)

MyTunnel's desktop GUI dynamically links against **PySide6-Essentials 6.12.1**, **shiboken6 6.12.1**, and **Qt 6.12.1** under the **LGPL-3.0-only** open-source license option (see [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) and [`../licenses/LGPL-3.0.txt`](../licenses/LGPL-3.0.txt)).

## Corresponding Source Code

Official upstream source archives for the exact pinned versions used by MyTunnel:

- **PySide6 / shiboken6 6.12.1:** `https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.12.1-src/`
  (`pyside-setup-everywhere-src-6.12.1.tar.xz` / `.zip`)
- **Qt 6.12.1 (complete source bundle):** `https://download.qt.io/official_releases/qt/6.12/6.12.1/single/`
  (`qt-everywhere-src-6.12.1.tar.xz` / `.zip`)
- **Qt 6.12.1 (individual submodules):** `https://download.qt.io/official_releases/qt/6.12/6.12.1/submodules/`
- **PySide6 Git repository:** `https://code.qt.io/cgit/pyside/pyside-setup.git/`

If the upstream `download.qt.io` archive URLs above become unavailable, MyTunnel will provide corresponding source availability instructions or mirrors on request for distributed releases.

## Design Requirement for Packaged Builds

Packaged Windows builds of the MyTunnel desktop GUI **must** use a directory-based (`--onedir`) layout rather than a single-file bundle, with Qt/PySide6/shiboken6 shared libraries stored as separate files alongside the GUI executable (for example under `C:\Program Files\MyTunnel Desktop\_internal\PySide6\` and `shiboken6\`).

- The GUI **must not** hash-lock or integrity-pin Qt, PySide6, or shiboken6 DLLs.
- Only the separate protected elevated components (`mytunnel_launcher.exe`, `mytunnel_helper.py`, and the CPython embeddable runtime under `C:\Program Files\MyTunnel\`) are integrity-pinned by MyTunnel's elevation boundary.
- MyTunnel itself does not ship modified Qt or PySide6 source code.

## How to Replace Qt / PySide6 / shiboken6

1. Build compatible **Windows x64** shared libraries of Qt 6.12.x, `shiboken6`, and `PySide6-Essentials` (using the same ABI — MSVC x64, Python 3.13.x `abi3`) from the upstream source archives above (or obtain compatible rebuilt wheels).
2. Close all running MyTunnel windows.
3. With Administrator privileges (if installed under `Program Files`), back up the existing `PySide6\` and `shiboken6\` subdirectories inside the MyTunnel desktop installation directory.
4. Replace the matching `.dll`, `.pyd`, and Qt plugin files (such as `Qt6Core.dll`, `Qt6Gui.dll`, `Qt6Widgets.dll`, `Qt6Svg.dll`, `pyside6.abi3.dll`, `shiboken6.abi3.dll`, and `plugins\platforms\qwindows.dll`) with your rebuilt ABI-compatible files.
5. Relaunch MyTunnel. No recompilation or re-signing of MyTunnel's source code is required when the library ABI remains compatible.

## Running MyTunnel From Source Against a Custom Build

You can also run MyTunnel directly from source against any Python 3.13 virtual environment containing your own build of `PySide6-Essentials` and `shiboken6`:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install /path/to/shiboken6.whl /path/to/PySide6_Essentials.whl
.\.venv\Scripts\python.exe app.py
```

Note that **Connect** still requires independently trusted `--expected-launcher-sha256` and `--expected-helper-sha256` pins in source runs (see [`../README.md`](../README.md)).
