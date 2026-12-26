# Third-Party Notices

MyTunnel's own source code is licensed under the **MIT License** (see [`LICENSE`](LICENSE)). Third-party libraries, runtimes, and external tools retain their own respective license terms.

> **Maintenance note:** This inventory reflects the Windows packaging inputs defined in `requirements-gui.txt`, `native/`, and the pinned CPython `3.13.17` embeddable runtime. Re-audit and refresh the files under `licenses/third_party/` whenever any bundled dependency version is upgraded.

## 1. Packaged Desktop GUI Dependencies (`requirements-gui.txt`)

| Component | Version | License Selected / Metadata | Notes |
| --- | --- | --- | --- |
| `PySide6-Essentials` (and bundled Qt 6 libraries) | `6.12.1` | `LGPL-3.0-only` (upstream metadata: `LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only`) | `Copyright (C) The Qt Company Ltd. and other contributors.` Dynamically loaded in `--onedir` layout so users may replace the libraries. Full texts: [`licenses/LGPL-3.0.txt`](licenses/LGPL-3.0.txt), [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt). Replacement guide: [`docs/QT_RELINKING.md`](docs/QT_RELINKING.md). |
| `shiboken6` | `6.12.1` | `LGPL-3.0-only` (upstream metadata: `LGPL-3.0-only OR GPL-2.0-only OR GPL-3.0-only`) | `Copyright (C) The Qt Company Ltd. and other contributors.` Same replacement guide and license texts as `PySide6-Essentials`. |

Upstream package metadata notes:
- **Trimmed packaging output (`dist\MyTunnel\`):** `PySide6.QtNetwork`, `plugins\tls\*` (`qcertonlybackend.dll`, `qopensslbackend.dll`, `qschannelbackend.dll`), `plugins\networkinformation\*`, and all GPL-3.0-only Qt/PySide6 developer tools (`PySideToolsQtEssentialsTools`) are excluded from `dist\MyTunnel\`. `PySide6\Qt6Network.dll` remains solely as a dynamic import of `PySide6\plugins\generic\qtuiotouchplugin.dll`.
- **Bundled upstream graphics & image-format components:** `PySide6\opengl32sw.dll` (Mesa 3D `llvmpipe` software OpenGL rasterizer bundled by upstream `PySide6-Essentials`; `20,639,544` bytes, SHA-256 `f1bc949f81f758f4c22357cf157e30409caf104d3c6b7293c15bd27c79434b9b`; verbatim upstream notices: [`licenses/third_party/Mesa3D-LICENSE.txt`](licenses/third_party/Mesa3D-LICENSE.txt) and [`licenses/third_party/Mesa3D-MIT.txt`](licenses/third_party/Mesa3D-MIT.txt)) and bundled Qt image-format plugins (`qgif`, `qicns`, `qico`, `qjpeg`, `qsvg`, `qtga`, `qtiff`, `qwbmp`, `qwebp`).
- Packaged Windows builds must ship `THIRD_PARTY_NOTICES.md` and `licenses/` alongside the GUI (`C:\Program Files\MyTunnel Desktop\`) and include Qt license/copyright references if an About or copyright dialog is displayed (LGPL-3.0 §4(c)).
- Official wheel `dist-info/licenses/` contains `LicenseRef-Qt-Commercial.txt` rather than standalone LGPL-3.0/GPL-3.0 text files, so MyTunnel includes verbatim GNU license texts under `licenses/`.
- Official wheel `dist-info/sboms/` ships SPDX and CycloneDX SBOMs (`pyside6-essentials-6.12.1.spdx.json`, `shiboken6-6.12.1.spdx.json`). Package config helper files (`PySide6PackageConfigFiles`, `Shiboken6PackageConfigFiles`) are marked `BSD-3-Clause` in those SPDX files; `pyside6-essentials`, `shiboken6`, `CPython`, `NumPy`, `CMake`, `Ninja`, and `MSVC` build-tool entries appear as `NOASSERTION` in the SPDX metadata and should be audited against the actual frozen `--onedir` artifact before installer distribution.
- Qt 6.12.1 / PySide6 6.12.1 source downloads:
  - `https://download.qt.io/official_releases/QtForPython/pyside6/PySide6-6.12.1-src/`
  - `https://download.qt.io/official_releases/qt/6.12/6.12.1/single/`

## 2. CPython `3.13.17` Runtime & Bundled Native Libraries

| Component | Version | Source & License Notice |
| --- | --- | --- |
| CPython embeddable runtime (`python-3.13.17-embed-amd64.zip`) | `3.13.17` | Official `python.org` archive. Extracted as `licenses/CPython-LICENSE.txt` inside the desktop GUI installation (`C:\Program Files\MyTunnel Desktop\licenses\`), already containing PSF License Version 2, BeOpen Python Open Source License v1, CNRI License Agreement for Python 1.6.1, CWI License Agreement for Python 0.9.0 through 1.2, Zero-Clause BSD (0BSD) for code in the Python documentation, Microsoft Distributable Code conditions, `bzip2/libbzip2 1.0.8`, `libffi` (`3.4.4`), an unlabeled Apache License 2.0 block, and two Tcl/Tk-style notices. |

Exact verbatim upstream notices for the 7 additional CPython `3.13.17` bundled libraries (versions verified against CPython `v3.13.17` `PCbuild/get_externals.bat` and bundled runtime binaries) are shipped under `licenses/third_party/` inside `dist\MyTunnel\licenses\third_party\` (installed to `C:\Program Files\MyTunnel Desktop\licenses\third_party\`; never placed into `C:\Program Files\MyTunnel\`):

| Library / Runtime Files | Exact Version | License Notice File | Upstream Source |
| --- | --- | --- | --- |
| OpenSSL (`libcrypto-3.dll`, `libssl-3.dll`) | `3.5.9` | [`licenses/third_party/OpenSSL-3.5.9-LICENSE.txt`](licenses/third_party/OpenSSL-3.5.9-LICENSE.txt) | `openssl/openssl` tag `openssl-3.5.9` (`LICENSE.txt`, Apache-2.0) |
| SQLite (`sqlite3.dll`) | `3.50.4` (`sqlite-3.50.4.0`) | [`licenses/third_party/SQLite-3.50.4-NOTICE.txt`](licenses/third_party/SQLite-3.50.4-NOTICE.txt) | `sqlite/sqlite` tag `version-3.50.4` (`LICENSE.md`, Public Domain) |
| zlib | `1.3.1` | [`licenses/third_party/zlib-1.3.1-LICENSE.txt`](licenses/third_party/zlib-1.3.1-LICENSE.txt) | `madler/zlib` tag `v1.3.1` (`LICENSE`, zlib License) |
| Expat (`pyexpat.pyd`) | `2.8.5` | [`licenses/third_party/Expat-2.8.5-COPYING.txt`](licenses/third_party/Expat-2.8.5-COPYING.txt) | `libexpat/libexpat` tag `R_2_8_5` (`expat/COPYING`, MIT) |
| liblzma / XZ Utils (`_lzma.pyd`) | `5.2.5` (`xz-5.2.5`) | [`licenses/third_party/liblzma-COPYING.txt`](licenses/third_party/liblzma-COPYING.txt) | `tukaani-project/xz` tag `v5.2.5` (`COPYING`, Public Domain / summary) |
| libmpdec / mpdecimal (`_decimal.pyd`) | `4.0.0` (`mpdecimal-4.0.0`) | [`licenses/third_party/libmpdec-LICENSE.txt`](licenses/third_party/libmpdec-LICENSE.txt) | `python/cpython-source-deps` tag `mpdecimal-4.0.0` (`COPYRIGHT.txt`, BSD-2-Clause) |
| Unicode Character Database (`unicodedata.pyd`) | `15.1.0` | [`licenses/third_party/Unicode-15.1.0-LICENSE.txt`](licenses/third_party/Unicode-15.1.0-LICENSE.txt) | `https://www.unicode.org/license.txt` (Unicode License v3) |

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
