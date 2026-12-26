# Third-Party Notices

MyTunnel's own source code is licensed under the **MIT License** (see [`LICENSE`](LICENSE)). Third-party libraries, runtimes, and external tools retain their own respective license terms.

> **Pre-release notice:** This inventory reflects the planned Windows packaging inputs defined in `requirements-gui.txt` and `native/`. Unresolved notice files listed below must be collected and reviewed before publishing a binary Windows installer.

## 1. Packaged Desktop GUI Dependencies (`requirements-gui.txt`)

| Component | Version | License Selected / Metadata | Notes |
| --- | --- | --- | --- |
| `PySide6-Essentials` (and bundled Qt 6 libraries) | `6.12.1` | `LGPL-3.0-only` (upstream metadata: `LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only`) | `Copyright (C) The Qt Company Ltd. and other contributors.` Dynamically loaded in `--onedir` layout so users may replace the libraries. Full texts: [`licenses/LGPL-3.0.txt`](licenses/LGPL-3.0.txt), [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt). Replacement guide: [`docs/QT_RELINKING.md`](docs/QT_RELINKING.md). |
| `shiboken6` | `6.12.1` | `LGPL-3.0-only` (upstream metadata: `LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only`) | `Copyright (C) The Qt Company Ltd. and other contributors.` Same replacement guide and license texts as `PySide6-Essentials`. |

Upstream package metadata notes:
- **Trimmed packaging output (`dist\MyTunnel\`):** `PySide6.QtNetwork`, `plugins\tls\*` (`qcertonlybackend.dll`, `qopensslbackend.dll`, `qschannelbackend.dll`), `plugins\networkinformation\*`, and all GPL-3.0-only Qt/PySide6 developer tools (`PySideToolsQtEssentialsTools`) are excluded from `dist\MyTunnel\`. `PySide6\Qt6Network.dll` remains solely as a dynamic import of `PySide6\plugins\generic\qtuiotouchplugin.dll`.
- **Bundled upstream graphics & image-format components:** `PySide6\opengl32sw.dll` (Mesa 3D `llvmpipe` software OpenGL rasterizer bundled by upstream `PySide6-Essentials`, MIT License — exact upstream Mesa notice to be included before binary distribution) and bundled Qt image-format plugins (`qgif`, `qicns`, `qico`, `qjpeg`, `qsvg`, `qtga`, `qtiff`, `qwbmp`, `qwebp`).
- Packaged Windows builds must ship `THIRD_PARTY_NOTICES.md` and `licenses/` alongside the GUI (`C:\Program Files\MyTunnel Desktop\`) and include Qt license/copyright references if an About or copyright dialog is displayed (LGPL-3.0 §4(c)).
- Official wheel `dist-info/licenses/` contains `LicenseRef-Qt-Commercial.txt` rather than standalone LGPL-3.0/GPL-3.0 text files, so MyTunnel includes verbatim GNU license texts under `licenses/`.
- Official wheel `dist-info/sboms/` ships SPDX and CycloneDX SBOMs (`pyside6-essentials-6.12.1.spdx.json`, `shiboken6-6.12.1.spdx.json`). Package config helper files (`PySide6PackageConfigFiles`, `Shiboken6PackageConfigFiles`) are marked `BSD-3-Clause` in those SPDX files; `pyside6-essentials`, `shiboken6`, `CPython`, `NumPy`, `CMake`, `Ninja`, and `MSVC` build-tool entries appear as `NOASSERTION` in the SPDX metadata and should be audited against the actual frozen `--onedir` artifact before installer distribution.
- Qt 6.12.1 / PySide6 6.12.1 source downloads:
  - `https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.12.1-src/`
  - `https://download.qt.io/official_releases/qt/6.12/6.12.1/single/`

## 2. Protected Helper Runtime (Planned Packaging Input)

| Component | Version | Source & License Status |
| --- | --- | --- |
| CPython embeddable runtime (`python-3.13.17-embed-amd64.zip`) | `3.13.17` | Official `python.org` archive. Bundled `LICENSE.txt` includes PSF License Version 2, BeOpen, CNRI, CWI, `libffi` notice, and an unlabeled Apache License 2.0 block. |
| Bundled native libraries inside CPython `3.13.17` (`libcrypto-3.dll`, `libssl-3.dll`, `sqlite3.dll`, `pyexpat.pyd`, `_bz2.pyd`, `_lzma.pyd`, `_decimal.pyd`, `unicodedata.pyd`, `zlib`, `libffi-8.dll`, `vcruntime140.dll`, `vcruntime140_1.dll`) | OpenSSL `3.5.9`, SQLite `3.50.4`, zlib `1.3.1`, Expat `2.8.5`, Unicode `15.1.0`, plus `bzip2`, `liblzma`, `libmpdec`, `libffi` | **Review required before binary distribution:** These native libraries ship in both `dist\MyTunnel\_internal\` and `runtime_py\`. CPython's embeddable `LICENSE.txt` does **not** include separate named license/notice sections for OpenSSL, SQLite, Expat, bzip2 (`_bz2.pyd`), liblzma (`_lzma.pyd`), libmpdec (`_decimal.pyd`), Unicode (`15.1.0`), or zlib (`1.3.1`). Those exact upstream notices matching the bundled versions must be gathered and included before publishing an installer. |

`core/elevated_helper.py` uses only the Python standard library and does not bundle third-party PyPI packages.

## 3. Microsoft Visual C++ Runtime (External / Prerequisite Check)

- **Required by GUI:** PE import inspection confirmed `PySide6-Essentials` binaries (`Qt6Core.dll`, `Qt6Gui.dll`, `Qt6Widgets.dll`, `Qt6Svg.dll`, `pyside6.abi3.dll`, `shiboken6.abi3.dll`, `plugins/platforms/qwindows.dll`) import `MSVCP140.dll`, `MSVCP140_1.dll`, `MSVCP140_2.dll`, `VCRUNTIME140.dll`, and `VCRUNTIME140_1.dll`.
- **Not required by native launcher:** `mytunnel_launcher.exe` is compiled with `/MT` and does not import VC++ runtime DLLs.
- **Redistribution note:** Upstream `PySide6-Essentials`, `shiboken6`, and CPython packages include local `MSVCP140*.dll` / `VCRUNTIME140*.dll` files inside `dist\MyTunnel\_internal\`. The Windows installer will still detect Microsoft's centrally serviced **Visual C++ Redistributable (x64)** (`HKLM\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64`) and prompt users to download it from `https://aka.ms/vs/17/release/vc_redist.x64.exe` rather than bundling `vc_redist.x64.exe`.

## 4. Separately Installed User Prerequisites (Not Bundled)

| Component | Notes |
| --- | --- |
| WireGuard for Windows (`wireguard.exe`, `wg.exe`, Wintun driver) | Not bundled or redistributed by MyTunnel. Users install it separately from WireGuard's official distribution; it retains its own upstream license terms. |

## 5. Development / Test-Only Dependencies (`requirements.txt`, Not Packaged)

`pytest`, `PySide6-Addons`, `PySide6-Pdf`, `PySide6-WebEngine`, and their transitive dependencies (`colorama`, `iniconfig`, `packaging`, `pluggy`, `Pygments`) are development/test dependencies only and are excluded from `requirements-gui.txt`.

## 6. Project Assets

The six SVG icons in `resources/icons/` (`activity.svg`, `globe.svg`, `power.svg`, `server.svg`, `settings.svg`, `shield.svg`) were authored fresh for MyTunnel without external icon paths or downloaded assets.
