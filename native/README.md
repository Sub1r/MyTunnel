# MyTunnel Native Windows x64 Launcher (M-5 Issue 1 — Build & ACL Verification)

> **Status: COMPILED & ACL HARNESS VERIFIED (42/42 PASSED) — LAUNCHER RUNTIME TESTS, INTEGRATION & PRODUCTION DEPLOYMENT STILL PENDING.**
>
> - Native launcher compilation (`cl.exe` / `link.exe`, MSVC `19.44.35230` x64, Windows SDK `10.0.26100.0`): **succeeded manually with zero errors/warnings** using the exact script flags.
> - Native ACL harness compilation (`test_mytunnel_acl.c`) and execution: **succeeded, 42/42 passed**.
> - Manual `dumpbin.exe` PE inspection: **succeeded** (`x64`, `PE32+`, `DYNAMICBASE`, `HIGHENTROPYVA`, `NXCOMPAT`, `GUARD:CF`, `CET compatible`, `0800 Dependent Load Flag`, strictly 4 `System32` DLLs).
> - Automated `build_mytunnel_launcher.cmd`: **succeeded end-to-end (exit 0)** after fixing unescaped parentheses on lines 62, 178, and 183, and now enforces mandatory `PE32+` and `CET compatible` checks. Binary SHA-256 (`b2284925da8874169f92c231921e55cc2cf0f0d0297a2231e7638bf4907eb7dc`) matched the earlier manual build bit-for-bit.
> - **Still pending (NOT production-ready):** launcher runtime execution tests (13 scenarios below), Authenticode signing / independently trusted launcher pin distribution, real `Program Files` installation, and end-to-end WireGuard tunnel validation. Source-level integration with `scripts/install_protected_helper.ps1` and `core/elevation_bridge.py` is implemented with non-privileged tests, and the official CPython 3.13.17 x64 embeddable ZIP was verified and normalized in local staging (excluded from Git via `.gitignore`). Do **not** treat M-5 Issue 1 as runtime-validated or production-ready yet.

---

## 1. Files in This Directory

- `mytunnel_launcher.c` — Minimal native Windows x64 (`wmain`) host that hardens DLL search paths before CPython loads, validates the protected layout, directory and individual file ACLs, and CLI allowlist, preloads runtime DLLs by verified full path, and invokes `mytunnel_helper.py` in-process.
- `test_mytunnel_acl.c` — Focused Windows-native ACL validation test harness (42 in-memory cases exercising file/directory DACL policy, all 10 prohibited permission bits, and raw ACE/SID/ACL bounds validation directly against the production functions in `mytunnel_launcher.c`; **compiled and executed: 42/42 passed**).
- `build_mytunnel_launcher.cmd` — Reproducible MSVC x64 build and post-build `dumpbin` PE verification script (runs cleanly end-to-end with mandatory `PE32+`, `x64`, `0x800`, `CF instrumented`, and `CET compatible` checks).
- `README.md` — Architecture, embedding API evaluation, DLL search-path analysis, build prerequisites, verification test plan, and remaining risks.

Expected protected installation layout (`C:\Program Files\MyTunnel\`):

```text
C:\Program Files\MyTunnel\
    mytunnel_launcher.exe
    mytunnel_helper.py
    install_manifest.json
    runtime_py\
        python.exe
        python313.dll
        python313.zip
        python313._pth
        vcruntime140.dll
        vcruntime140_1.dll
        DLLs\
            _ctypes.pyd
            libffi-8.dll
            ... (any additional stdlib .pyd/.dll binaries)
```

---

## 2. Python 3.13 Embedding API Evaluation and Choice

Both options were checked against the installed CPython 3.13.17 x64 headers (`include\pylifecycle.h`, `include\cpython\initconfig.h`, `include\cpython\pylifecycle.h`) and verified against the actual `python313.dll` export table:

| Symbol | Header | Exported in `python313.dll` |
| --- | --- | --- |
| `Py_Main` | `pylifecycle.h:33` | Yes |
| `PyPreConfig_InitIsolatedConfig` | `cpython/initconfig.h:129` | Yes |
| `Py_PreInitialize` | `cpython/pylifecycle.h:11-12` | Yes |
| `PyConfig_InitIsolatedConfig` | `cpython/initconfig.h:240` | Yes |
| `PyConfig_SetString` | `cpython/initconfig.h:242-245` | Yes |
| `PyConfig_SetArgv` | `cpython/initconfig.h:255-257` (`Py_ssize_t argc`) | Yes |
| `PyConfig_Clear` | `cpython/initconfig.h:241` | Yes |
| `PyWideStringList_Append` | `cpython/initconfig.h:38-39` | Yes |
| `PyStatus_Exception` | `cpython/initconfig.h:27` | Yes |
| `PyStatus_IsExit` | `cpython/initconfig.h:26` | Yes |
| `Py_InitializeFromConfig` | `cpython/pylifecycle.h:25-26` | Yes |
| `Py_RunMain` | `cpython/pylifecycle.h:31` | Yes |
| `Py_ExitStatusException` | `cpython/pylifecycle.h:34` | Yes |

> **Header vs. online documentation discrepancy (`PyConfig_SetArgv`):**
> Online Python 3.13 documentation displays `int argc`, whereas the actual installed CPython 3.13.17 header (`Include/cpython/initconfig.h:255-257`) declares `PyStatus PyConfig_SetArgv(PyConfig *config, Py_ssize_t argc, wchar_t * const *argv);` (`typedef __int64 Py_ssize_t;` on Win64 in `pyconfig.h:202`). `mytunnel_launcher.c` retains `Py_ssize_t` to match the real header and compiled `python313.dll` ABI; passing 32-bit `int` could leave undefined upper bits in `rdx`.

### Option A: `Py_Main(int argc, wchar_t **argv)`
- **Pros:** Zero `PyConfig` struct-layout ABI coupling; does not require `<Python.h>` at compile time.
- **Cons:** Relies on CPython's internal `getpath.py` heuristics to discover `python313._pth` when `mytunnel_launcher.exe` resides in `C:\Program Files\MyTunnel\` (one directory above `runtime_py\python313.dll`). Still passes through interpreter option parsing unless `-I -s -E` are guaranteed first, and `site_import` / `write_bytecode` depend on `_pth` discovery succeeding exactly.

### Option B: `Py_PreInitialize()` + `PyConfig_InitIsolatedConfig()` + `Py_InitializeFromConfig()` + `Py_RunMain()` *(Selected)*
- **Why selected:**
  - Explicitly runs `PyPreConfig_InitIsolatedConfig()` + `Py_PreInitialize()` before any `PyConfig_*` call so isolated preinitialization is locked in prior to configuration.
  - Sets every isolation flag explicitly in code (`isolated=1`, `use_environment=0`, `user_site_directory=0`, `site_import=0`, `safe_path=1`, `write_bytecode=0`, `parse_argv=0`, `use_frozen_modules=1`).
  - Calls `PyConfig_SetArgv()` **before** `PyConfig_SetString()` and `PyWideStringList_Append()` per CPython 3.13 ordering guidance.
  - Sets `home = runtime_py`, `program_name = mytunnel_launcher.exe`, and `module_search_paths_set = 1` with exact entries `[runtime_py\python313.zip, runtime_py, runtime_py\DLLs]`, removing reliance on `getpath.py` heuristics while still validating `runtime_py\python313._pth` on disk.
  - Because `PyConfig_InitIsolatedConfig()` sets `parse_argv = 0`, `PyConfig.argv` does **not** run a script or parse interpreter flags (`-c`, `-m`, `-X`); `run_filename` is explicitly set to `C:\Program Files\MyTunnel\mytunnel_helper.py`, and `sys.argv` is set to `[helper_py, "--action", ..., "--pipe", ..., "--gui-pid", ...]` to match `core/elevated_helper.py`'s `parse_args()`.
  - Prevents accidental `python313.lib` linking via a **single** source-level `#define Py_NO_ENABLE_SHARED` immediately before `#include <Python.h>` (suppressing `#pragma comment(lib, "python313.lib")` in `pyconfig.h:331` and removing `__declspec(dllimport)` without triggering MSVC `C4005` under `/W4 /WX`), plus `/NODEFAULTLIB:python313.lib` and `dumpbin /IMPORTS` verification.
- **Trade-off accepted:** `PyConfig` couples the compiled binary to standard non-debug, non-GIL-disabled, non-`Py_STATS` CPython **3.13.x** headers. Compile-time preprocessor guards in `mytunnel_launcher.c` reject mismatched versions or build variants; upgrading Python beyond 3.13.x (or changing `PyConfig` fields) requires rebuilding and re-verifying the launcher.

Note: `Py_RunMain()` executes `run_filename` and finalizes Python via `Py_FinalizeEx()`. The launcher intentionally does not call `FreeLibrary()` on `python313.dll` or its preloaded dependencies afterward so process teardown runs safely. When `elevated_helper.py` encounters unresolved pending overlapped I/O, its existing `os._exit(EXIT_UNRESOLVED_IPC_IO)` call continues to terminate the process immediately with that exit code.

---

## 3. DLL Search-Path and Dependency Resolution Design

### Startup hardening
1. **Static imports (`/MT` + `/DEPENDENTLOADFLAG:0x800`):**
   - `/MT` statically links the MSVC CRT so `mytunnel_launcher.exe` does **not** depend on `vcruntime140.dll` or UCRT DLLs before `wmain()` runs.
   - `/DEPENDENTLOADFLAG:0x800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`) forces the Windows loader to resolve `KERNEL32.dll`, `SHELL32.dll`, `OLE32.dll`, and `ADVAPI32.dll` exclusively from `System32` during process startup.
2. **Dynamic load hardening (first calls in `wmain()`):**
   - `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)`
   - `SetDllDirectoryW(L"")` to clear the current working directory from legacy fallback searches.
   - Fails closed (`exit 60`) if either call returns `0`.

### Protected file- and directory-handle lifecycle
- **Closed right after `LoadLibraryExW()` maps image sections:** `h_vc140`, `h_vc140_1`, `h_py_dll`, `h_libffi` (the kernel image section pins each mapped DLL; each handle is owner/DACL-validated and PE64-validated *before* mapping; the `HMODULE`s themselves are intentionally kept loaded until process exit).
- **Retained with `FILE_SHARE_READ` through `load_python_api()`, `Py_PreInitialize()`, `Py_InitializeFromConfig()`, and `Py_RunMain()` (closed in `cleanup_handles:` on every return/error path):**
  - `h_launcher_self` (`mytunnel_launcher.exe`), `h_manifest` (`install_manifest.json`), `h_helper` (`mytunnel_helper.py`), `h_stdlib` (`runtime_py\python313.zip`), `h_ctypes` (`runtime_py\DLLs\_ctypes.pyd`, loaded lazily on `import ctypes`), `h_pth` (`runtime_py\python313._pth`), `h_python_exe` (`runtime_py\python.exe`), and every additional `.dll`/`.pyd` handle discovered under `runtime_py\DLLs\`.
  - `h_install_dir`, `h_runtime_dir`, and `h_dlls_dir` (on NTFS, `FILE_SHARE_READ` on a directory handle prevents deleting or renaming the directory itself; protection of individual files inside relies on holding each file's own `FILE_SHARE_READ` handle plus independently validating each file's owner and DACL on that same open handle).

### File-level & directory-level ACL validation policy
- **Directories (`MyTunnel`, `runtime_py`, `runtime_py\DLLs`):** Must be owned by `SYSTEM` or `Administrators`, have `SE_DACL_PRESENT` and `SE_DACL_PROTECTED`, non-empty DACL, `ACCESS_ALLOWED_ACE_TYPE` only, **exact** `AceFlags == OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE` (`0x03`; rejects `INHERITED_ACE`, `INHERIT_ONLY_ACE`, `NO_PROPAGATE_INHERIT_ACE`, missing inheritance bits, audit flags, and any undocumented bit), `SYSTEM:F`, `Administrators:F`, optional single `Users:RX`, and no other SIDs.
- **Individual files (all required files plus every extra `.dll`/`.pyd` in `runtime_py\DLLs\`):** Inspected via `GetSecurityInfo()` on the **already-open handle** (never reopened by path). Must be owned by `SYSTEM` or `Administrators`, have `SE_DACL_PRESENT` and non-empty DACL, `ACCESS_ALLOWED_ACE_TYPE` only, `AceFlags == 0` (explicit) or `AceFlags == INHERITED_ACE` (`0x10`, inherited from protected parent directory — all other flag bits rejected), `SYSTEM:F`, `Administrators:F`, optional single `Users:RX` (rejecting all bits outside `0x001200A9`, including write/append/write-EA/write-attr/delete/delete-child/`WRITE_DAC`/`WRITE_OWNER`/`GENERIC_WRITE`/`GENERIC_ALL`), and no other SIDs.
- **Memory-safe ACE/SID/ACL bounds validation (`validate_acl_header_bounds()` + `validate_and_extract_ace_sid()`):** Validates `dacl->AclSize >= sizeof(ACL)`, `AceCount > 0`, `sizeof(ACL) <= AclBytesInUse <= dacl->AclSize`, `AclBytesFree <= dacl->AclSize - AclBytesInUse`, sequential non-overlapping DWORD-aligned ACE pointers inside `[dacl + sizeof(ACL), dacl + AclBytesInUse)`, `remaining >= sizeof(ACE_HEADER)`, `AceSize >= sizeof(ACE_HEADER)`, DWORD-aligned `AceSize <= remaining`, complete `ACCESS_ALLOWED_ACE` fixed header, full 8-byte minimum SID header (`Revision == SID_REVISION`, `SubAuthorityCount <= SID_MAX_SUB_AUTHORITIES`), overflow-safe SID length calculation fitting inside the ACE, and only then invokes `IsValidSid()` and confirms `GetLengthSid()` equals the calculated length.
- **ACL test harness status (`test_mytunnel_acl.c`):** Contains 42 cases (20 file ACL cases covering all 10 prohibited permission bits including `FILE_WRITE_EA`, `FILE_DELETE_CHILD`, and `GENERIC_ALL`; 8 directory exact-flag cases; 11 direct raw ACE/SID/ACL bounds cases; and 3 end-to-end `validate_security_descriptor_bytes()` malformed-ACL cases). Note: Windows `GetAclInformation()`/`GetAce()` may reject certain malformed ACLs before the parser runs, so the direct helper tests exercise the exact production bounds logic directly. **Compiled with MSVC 19.44.35230 x64 (`/W4 /WX`) and executed: 42/42 passed.**

### `runtime_py\DLLs\` allowlist rationale
- `kAllowedDllsFiles` lists the two mandatory binaries (`_ctypes.pyd`, `libffi-8.dll`) with no duplicates.
- Additional `.dll`/`.pyd` files are permitted in `runtime_py\DLLs\` so the layout also accommodates official Python 3.13 embeddable ZIP stdlib extensions (e.g., `_hashlib.pyd`, `libcrypto-3.dll`, `_socket.pyd`). Every extra `.dll`/`.pyd` is independently opened without following reparse points, verified for `nNumberOfLinks == 1`, normalized final path, file owner/DACL, and AMD64 PE32+ header, and retained with `FILE_SHARE_READ` through `Py_RunMain()`. Pre-launch `install_manifest.json` verification in `core/elevation_bridge.py` and `scripts/install_protected_helper.ps1` constrains the exact file set and SHA-256 digests at source level (runtime execution still pending).

### `LOAD_LIBRARY_SEARCH_USER_DIRS` and `AddDllDirectory()` analysis
Microsoft documents that directories registered via `AddDllDirectory()` are searched by default **only** when `LOAD_LIBRARY_SEARCH_USER_DIRS` is included in `SetDefaultDllDirectories()` (or in a `LoadLibraryExW` call's flags).

**Security consequences if enabled:**
- Process-wide `LOAD_LIBRARY_SEARCH_USER_DIRS` exposes every bare-name dynamic load in the process to the complete list of directories added via `AddDllDirectory()` — including any directory mistakenly added later by any loaded code or extension module.
- Because the goal is to avoid expanding the global DLL search surface, `mytunnel_launcher.c` does **not** enable `LOAD_LIBRARY_SEARCH_USER_DIRS` and does **not** call `AddDllDirectory()`.

### Verified static imports for the 5 runtime binaries (read-only PE inspection of Python 3.13.17 x64)

| Binary | Static Non-UCRT Imports | Resolution Strategy in `mytunnel_launcher.c` |
| --- | --- | --- |
| `vcruntime140.dll` | `KERNEL32.dll` (plus UCRT `api-ms-win-crt-*.dll`) | Preloaded first via full path + `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR \| LOAD_LIBRARY_SEARCH_SYSTEM32` |
| `vcruntime140_1.dll` | `VCRUNTIME140.dll` (plus UCRT) | Preloaded second via full path + `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR \| LOAD_LIBRARY_SEARCH_SYSTEM32` |
| `python313.dll` | `VERSION.dll`, `WS2_32.dll`, `api-ms-win-core-path-l1-1-0.dll`, `bcrypt.dll`, `ADVAPI32.dll`, `KERNEL32.dll`, `VCRUNTIME140.dll` (plus UCRT) | Preloaded third via full path + `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR \| LOAD_LIBRARY_SEARCH_SYSTEM32` |
| `DLLs\libffi-8.dll` | `KERNEL32.dll`, `VCRUNTIME140.dll`, `api-ms-win-crt-runtime-l1-1-0.dll` | Preloaded fourth via full path + `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR \| LOAD_LIBRARY_SEARCH_SYSTEM32` |
| `DLLs\_ctypes.pyd` | `libffi-8.dll`, `python313.dll`, `VCRUNTIME140.dll`, `ole32.dll`, `OLEAUT32.dll`, `KERNEL32.dll` (plus UCRT) | All non-system dependencies (`libffi-8.dll`, `python313.dll`, `VCRUNTIME140.dll`) are already mapped from verified full paths before `Py_RunMain()` starts; system DLLs resolve from `System32`. |

**Important interaction with `core/elevated_helper.py`:**
- `elevated_helper.py` calls `_bootstrap_dll_search_if_main()` after `import ctypes`, which invokes `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR)`. Because `mytunnel_launcher.c` already omits `LOAD_LIBRARY_SEARCH_USER_DIRS`, the two settings match identically.
- If a future extension module placed in `runtime_py\DLLs\` depends on an additional sibling DLL (e.g., `libcrypto-3.dll`, `libssl-3.dll`, `sqlite3.dll`, `zlib1.dll`) that is **not** preloaded, verify on the build host whether Python's `LoadLibraryExW(..., LOAD_WITH_ALTERED_SEARCH_PATH)` satisfies it cleanly under Process Monitor; only add explicitly verified preloads (preferred) or documented scoped `AddDllDirectory()` + `LOAD_LIBRARY_SEARCH_USER_DIRS` if proven necessary.

---

## 4. Build Requirements & Reproducible Command

### Required toolchain (verified on this build host)
- **Visual Studio Build Tools 2022:** `17.14.47` (`vswhere`: `17.14.38010.16`), MSVC `19.44.35230` x64 (`link.exe` / `dumpbin.exe` `14.44.35230.0`, matching Python 3.13.17's `MSC v.1944`).
- **Windows 11 SDK:** `10.0.26100.0` (minimum `10.0.19041.0` for `/CETCOMPAT`, recommended `>= 10.0.20348.0` for `/std:c17` header cleanliness).
- **CPython 3.13 x64 `include\` directory** (headers only; no `libs\python313.lib` is used).

### Hardening flags documented
- `/MT` — Static MSVC CRT (eliminates startup `vcruntime140.dll` / UCRT search from application directory).
- `/DEPENDENTLOADFLAG:0x800` — Forces OS loader static-import resolution to `System32` only (`LOAD_LIBRARY_SEARCH_SYSTEM32`).
- `/DYNAMICBASE` — Enables ASLR.
- `/HIGHENTROPYVA` — Enables 64-bit high-entropy ASLR.
- `/NXCOMPAT` — Enables DEP / NX.
- `/GUARD:CF` — Enables Control Flow Guard in both compiler (`/guard:cf`) and linker (`/GUARD:CF`).
- `/CETCOMPAT` — Marks PE compatible with Hardware-enforced Stack Protection (CET Shadow Stack); requires MSVC v19.28+ and Windows SDK `>= 10.0.19041.0`.
- `/Brepro` — Reproducible PE timestamps.
- `/NODEFAULTLIB:python313.lib` (plus `python3.lib`, `python313_d.lib`, `python313t.lib`) — Prevents accidental Python import-library linkage.

### Build command (run from x64 Native Tools Command Prompt for VS 2022)
```cmd
native\build_mytunnel_launcher.cmd "C:\path\to\Python313\include"
```
The script runs `dumpbin.exe /IMPORTS`, `/HEADERS`, and `/LOADCONFIG` to verify:
1. No static import of `python313.dll`, `python3.dll`, `python313_d.dll`, `python313t.dll`, `vcruntime140.dll`, `vcruntime140_1.dll`, or `msvcp140.dll`.
2. Machine `8664` (x64), `magic # (PE32+)`, `High Entropy Virtual Addresses`, `Dynamic base`, `NX compatible`, `Control Flow Guard`, and `CET compatible` (all mandatory; fail closed if missing).
3. `Dependent Load Flag` containing `0x800` and `CF Instrumented` in the Load Configuration.
4. Prints SHA-256 via `certutil.exe` for out-of-band operator review.

---

### ACL test harness build command (verified: 0 warnings, 42/42 passed)
```cmd
cl.exe /nologo /std:c17 /W4 /WX /O2 /MT /GS /sdl /utf-8 ^
    /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN ^
    /I"C:\path\to\Python313\include" ^
    native\test_mytunnel_acl.c ^
    /link /SUBSYSTEM:CONSOLE /MACHINE:X64 /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT ^
    /NODEFAULTLIB:python313.lib /NODEFAULTLIB:python3.lib ^
    kernel32.lib shell32.lib ole32.lib advapi32.lib uuid.lib ^
    /OUT:native\build\x64\test_mytunnel_acl.exe
```

## 5. Verification Status: Completed Checks vs Pending Launcher Runtime Tests

### Completed checks (source, build, PE, and ACL harness)
- Normal build script (`native\build_mytunnel_launcher.cmd`) completed cleanly end-to-end (exit `0`), compiling and linking `mytunnel_launcher.exe` with MSVC `19.44.35230` x64 + Windows SDK `10.0.26100.0` with zero errors/warnings (`/std:c17 /W4 /WX /MT /GS /sdl /guard:cf /Brepro`, `/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /CETCOMPAT /DEPENDENTLOADFLAG:0x800`), reproducing the exact earlier manual-build SHA-256 (`b2284925da8874169f92c231921e55cc2cf0f0d0297a2231e7638bf4907eb7dc`).
- `dumpbin.exe` inspection confirmed `x64`, `PE32+`, `C160` (`HIGHENTROPYVA`, `DYNAMICBASE`, `NXCOMPAT`, `GUARD:CF`), `CET compatible`, `0800 Dependent Load Flag`, `CF instrumented` (`Guard Flags: 10017500`), `repro` Debug Directory, and strictly 4 static imports (`KERNEL32.dll`, `SHELL32.dll`, `ole32.dll`, `ADVAPI32.dll`).
- `test_mytunnel_acl.c` compiled cleanly and passed **42/42** cases (20 file ACL cases covering all 10 prohibited bits, 8 directory exact-flag cases, and 14 raw ACE/SID/ACL bounds cases).
- Confirmed `mytunnel_launcher.c` contains no `CreateProcess`, `ShellExecute`, `WinExec`, `system`, `_wsystem`, `getenv`, `_wgetenv`, `AddDllDirectory`, or `LOAD_LIBRARY_SEARCH_USER_DIRS`, includes `<string.h>`, defines `Py_NO_ENABLE_SHARED` once before `<Python.h>`, never links `python313.lib`, and has zero `#pragma warning` suppressions.
- Verified all 11 dynamically resolved Python 3.13 symbols exist in `python313.dll` exports, `PyConfig_SetArgv` retains `Py_ssize_t argc` matching `cpython/initconfig.h:255-257`, and pipe prefixes match `core/elevated_helper.py`.
- Two-step `findstr.exe` `Dependent Load Flag` check verified against both 11 synthetic formats and the real `loadconfig.txt`.

### Launcher runtime execution tests **NOT executed yet**
1. **DLL hardening timing:** Capture with Process Monitor (`procmon`) verifying `SetDefaultDllDirectories` / `/DEPENDENTLOADFLAG:0x800` prevents any probe for `python313.dll`, `vcruntime140.dll`, `libffi-8.dll`, or fake system DLLs in CWD, `PATH`, or user-writable dirs before `python313.dll` loads.
2. **Protected `python313.dll` load:** Confirm via `procmon` / WinDbg `lm` that `python313.dll`, `vcruntime140.dll`, `vcruntime140_1.dll`, and `DLLs\libffi-8.dll` all load strictly from `C:\Program Files\MyTunnel\runtime_py\`.
3. **Missing Python DLL fails closed:** Rename `runtime_py\python313.dll` in an isolated test install and confirm exit code `62` (`MYTUNNEL_EXIT_PATH_VALIDATION`) with no child processes spawned.
4. **Wrong architecture rejected:** Substitute an x86 PE DLL in an isolated test install and confirm exit code `65` (`MYTUNNEL_EXIT_PE_VALIDATION`).
5. **Missing Python entry point fails closed:** Test against a stub AMD64 DLL exporting none/subset of the 11 Python symbols and confirm exit code `67` (`MYTUNNEL_EXIT_PROC_LOOKUP_FAILED`).
6. **Invalid `--action` rejected:** Test `--action connect`, `--action validate-environment`, `--action IPC` → exit code `61`.
7. **Invalid `--pipe` prefix/token rejected:** Test telemetry pipe passed with `--action ipc`, control pipe passed with `--action telemetry-ipc`, uppercase hex, 31/33 hex chars, extra suffix → exit code `61`.
8. **Invalid `--gui-pid` rejected:** Test `0`, `-1`, `0123`, `4294967296`, `123abc`, `+123` → exit code `61`.
9. **Arbitrary helper path / Python flags rejected:** Test `-c "print(1)"`, `-m os`, extra positional path `<untrusted-dir>\evil.py`, duplicate `--pipe`, `--action=ipc` → exit code `61`.
10. **Runtime DLL dependencies resolve only from trusted locations:** Audit full `procmon` DLL load log (including `import ctypes`, `import hashlib`, `import ssl`/`socket` if used) confirming zero `NAME NOT FOUND` or `SUCCESS` hits outside `C:\Program Files\MyTunnel\runtime_py\` and `C:\Windows\System32\`.
11. **Python isolation preserved:** Confirm `sys.flags.isolated == 1`, `sys.flags.ignore_environment == 1`, `sys.flags.no_user_site == 1`, `sys.flags.safe_path == 1`, `'site' not in sys.modules`, and `sys.path` equals strictly `[runtime_py\python313.zip, runtime_py, runtime_py\DLLs]` even when `PYTHONPATH`, `PYTHONHOME`, and hostile CWD files are set.
12. **Control & telemetry IPC end-to-end:** Run both `--action ipc` and `--action telemetry-ipc` against a test harness / bridge confirming named-pipe PID check (`GetNamedPipeClientProcessId` matches launcher PID directly since there is no child `python.exe`), `CONNECT`/`DISCONNECT`/`STATUS`, `OPEN_SESSION`/`POLL_TELEMETRY`/`CLOSE_SESSION`, and unresolved-I/O `os._exit()` behavior.
13. **Hold-handle interaction with `LoadLibraryExW` and `Py_RunMain`:** Verify holding `GENERIC_READ | FILE_SHARE_READ` handles on DLLs across `LoadLibraryExW()` and on `mytunnel_helper.py`, `python313.zip`, `python313._pth`, `python.exe`, `_ctypes.pyd`, and the three protected directories across `Py_RunMain()` (including `zipimport` and `import ctypes`) succeeds cleanly on Windows 11 26100, and verify `GetSecurityInfo` ACL checks accept installer-applied DACLs.

---

## 6. Remaining Risks and Limitations

1. **Launcher runtime execution still pending:** `mytunnel_launcher.exe` compiles cleanly with MSVC `19.44.35230` x64 / Windows SDK `10.0.26100.0`, passes `dumpbin` PE checks, and `test_mytunnel_acl.c` passes 42/42 cases — **however, `mytunnel_launcher.exe` itself has not been executed yet.** `FILE_SHARE_READ` handle retention across `LoadLibraryExW()` / `Py_RunMain()` / `zipimport` / `import ctypes`, Procmon DLL-load auditing, and all 13 runtime scenarios above remain pending.
2. **Pre-execution integrity & installer/bridge integration pending:**
   - The launcher does **not** yet compute SHA-256 hashes of `mytunnel_helper.py` or `runtime_py\*` itself (that check currently lives pre-launch in `core/elevation_bridge.py` + `install_manifest.json` + pinned helper hash).
   - `scripts/install_protected_helper.ps1` and `core/elevation_bridge.py` now integrate `mytunnel_launcher.exe` and `install_manifest.json` at source level (with non-privileged mocked tests), but launcher runtime execution and end-to-end elevated IPC remain pending.
   - Authenticode signing of `mytunnel_launcher.exe` (or independent pinned hash distribution) is not yet established.
3. **`sys.executable` value:** `cfg.program_name` is set to `mytunnel_launcher.exe` rather than `runtime_py\python.exe`. Verify during integration testing that nothing in `elevated_helper.py` or imported stdlib modules expects `os.path.dirname(sys.executable) == runtime_py`.
4. **Additional `runtime_py\DLLs\` dependencies:** `mytunnel_launcher.c` preloads `vcruntime140.dll`, `vcruntime140_1.dll`, `python313.dll`, and `DLLs\libffi-8.dll` (whose static PE imports are all verified as `KERNEL32.dll`, `VCRUNTIME140.dll`, and `api-ms-win-crt-runtime-l1-1-0.dll`). Audit any extra stdlib `.pyd` dependencies (e.g., `libcrypto-3.dll` for `_hashlib.pyd`) on the build host if additional extensions are packaged.
5. **CPython 3.13 ABI coupling:** Using `PyConfig` binds the compiled executable to non-debug, non-GIL-disabled, non-`Py_STATS` CPython 3.13.x headers. Rebuild and re-verify on any Python minor/feature upgrade.
6. **Individual file ACL verification vs. manifest hashing:** `mytunnel_launcher.c` now verifies owner and DACL on every already-open required file handle (plus every extra `.dll`/`.pyd` under `runtime_py\DLLs\`) and enforces exact directory `AceFlags`; however, it does not yet verify SHA-256 digests against an independently anchored manifest at runtime (that remains pre-launch in `core/elevation_bridge.py`).
7. **Official Python 3.13 embeddable ZIP not shipped in repo:** The official CPython 3.13.17 x64 embeddable ZIP was acquired, SHA-256 verified, and normalized in local staging (excluded from Git via `.gitignore`). Release/CI packaging must independently obtain and verify it.
