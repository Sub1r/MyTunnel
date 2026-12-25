@echo off
setlocal EnableExtensions EnableDelayedExpansion

rem ============================================================================
rem  MyTunnel Native Launcher - Reproducible MSVC x64 Build Script
rem  M-5 Issue 1 - Verified with VS 2022 17.14.47 / MSVC 19.44.35230 / Win11 SDK 10.0.26100.0
rem ============================================================================
rem
rem  Prerequisites (run inside "x64 Native Tools Command Prompt for VS 2022"):
rem    - Visual Studio 2022 / Build Tools 17.x (MSVC v143; Python 3.13.17 was
rem      built with MSC v.1944, recommended to match toolset family).
rem    - Windows 10/11 SDK >= 10.0.19041.0 (recommended 10.0.26100.0 for Win11)
rem      for /CETCOMPAT, /DEPENDENTLOADFLAG:0x800, SHGetKnownFolderPath, etc.
rem    - CPython 3.13 x64 headers directory (standard non-debug, non-GIL-disabled)
rem      supplied via first argument or PYTHON_INCLUDE env var.
rem
rem  Usage:
rem    build_mytunnel_launcher.cmd "C:\path\to\Python313\include" [out_dir]
rem
rem  IMPORTANT:
rem    - Never links python313.lib or python3.lib.
rem    - Prints SHA-256 of the built binary for out-of-band operator review.
rem      Do NOT treat a hash placed beside the binary as a trust anchor.
rem ============================================================================

if "%~1"=="" (
    if "%PYTHON_INCLUDE%"=="" (
        echo [ERROR] Specify the CPython 3.13 include directory as arg 1 or PYTHON_INCLUDE.
        exit /b 1
    )
) else (
    set "PYTHON_INCLUDE=%~1"
)

set "SCRIPT_DIR=%~dp0"
set "SRC=%SCRIPT_DIR%mytunnel_launcher.c"
if "%~2"=="" (
    set "OUT_DIR=%SCRIPT_DIR%build\x64"
) else (
    set "OUT_DIR=%~2"
)
set "OBJ=%OUT_DIR%\mytunnel_launcher.obj"
set "OUT_EXE=%OUT_DIR%\mytunnel_launcher.exe"

rem Verify required compiler/toolchain binaries exist (do NOT download anything).
where cl.exe >nul 2>nul
if errorlevel 1 (
    echo [ERROR] cl.exe not found. Open an x64 Native Tools Command Prompt for VS 2022.
    exit /b 2
)
where link.exe >nul 2>nul
if errorlevel 1 (
    echo [ERROR] link.exe not found. Open an x64 Native Tools Command Prompt for VS 2022.
    exit /b 2
)
where dumpbin.exe >nul 2>nul
if errorlevel 1 (
    echo [ERROR] dumpbin.exe not found. Open an x64 Native Tools Command Prompt for VS 2022.
    exit /b 2
)
if /I not "%VSCMD_ARG_TGT_ARCH%"=="x64" (
    echo [ERROR] Target architecture must be x64 [got "%VSCMD_ARG_TGT_ARCH%"].
    exit /b 2
)

rem Verify required Python 3.13 header files exist (no libs directory needed).
if not exist "%PYTHON_INCLUDE%\Python.h" (
    echo [ERROR] Missing "%PYTHON_INCLUDE%\Python.h".
    exit /b 3
)
if not exist "%PYTHON_INCLUDE%\patchlevel.h" (
    echo [ERROR] Missing "%PYTHON_INCLUDE%\patchlevel.h".
    exit /b 3
)
if not exist "%PYTHON_INCLUDE%\cpython\initconfig.h" (
    echo [ERROR] Missing "%PYTHON_INCLUDE%\cpython\initconfig.h".
    exit /b 3
)
if not exist "%SRC%" (
    echo [ERROR] Missing source file "%SRC%".
    exit /b 3
)

if not exist "%OUT_DIR%" (
    mkdir "%OUT_DIR%"
    if errorlevel 1 (
        echo [ERROR] Failed creating output directory "%OUT_DIR%".
        exit /b 4
    )
)

echo [INFO] Compiling mytunnel_launcher.c (x64, C17, /MT, /guard:cf)...
rem   /MT        : Static MSVC CRT so no vcruntime140/UCRT DLL resolves at startup from app dir.
rem   /guard:cf  : Emit Control Flow Guard instrumentation.
rem   /GS /sdl   : Stack buffer cookie and additional SDL security checks.
rem   /Brepro    : Deterministic PE timestamp/reproducible output (supported in VS 2017+).
rem   Py_NO_ENABLE_SHARED is intentionally defined ONLY in mytunnel_launcher.c
rem   immediately before #include <Python.h> (do not also pass /DPy_NO_ENABLE_SHARED
rem   here, which defines it as 1 and triggers C4005 macro redefinition under /W4 /WX).
cl.exe /nologo /c /std:c17 /W4 /WX /O2 /MT /GS /sdl /guard:cf /Brepro /utf-8 ^
    /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN ^
    /I"%PYTHON_INCLUDE%" ^
    /Fo"%OBJ%" ^
    "%SRC%"
if errorlevel 1 (
    echo [ERROR] Compilation failed.
    exit /b 5
)

echo [INFO] Linking mytunnel_launcher.exe (/DEPENDENTLOADFLAG:0x800, /GUARD:CF, /CETCOMPAT)...
rem   /DEPENDENTLOADFLAG:0x800 : Restrict static import resolution to System32 (LOAD_LIBRARY_SEARCH_SYSTEM32).
rem   /DYNAMICBASE             : Enable ASLR.
rem   /HIGHENTROPYVA           : Enable 64-bit high-entropy ASLR.
rem   /NXCOMPAT                : Enable DEP / NX.
rem   /GUARD:CF                : Enable Control Flow Guard in PE Load Configuration.
rem   /CETCOMPAT               : Mark image compatible with Hardware-enforced Stack Protection (CET).
rem   /NODEFAULTLIB:python*.lib: Belt-and-suspenders guard against accidental Python import library link.
link.exe /nologo /SUBSYSTEM:CONSOLE /MACHINE:X64 /Brepro ^
    /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /CETCOMPAT ^
    /DEPENDENTLOADFLAG:0x800 ^
    /OPT:REF /OPT:ICF /INCREMENTAL:NO /MANIFEST:EMBED ^
    /NODEFAULTLIB:python313.lib /NODEFAULTLIB:python3.lib ^
    /NODEFAULTLIB:python313_d.lib /NODEFAULTLIB:python313t.lib ^
    /OUT:"%OUT_EXE%" ^
    "%OBJ%" ^
    kernel32.lib shell32.lib ole32.lib advapi32.lib uuid.lib
if errorlevel 1 (
    echo [ERROR] Linking failed.
    exit /b 6
)

echo [INFO] Verifying PE import table (must NOT statically import Python or VCRUNTIME DLLs)...
set "IMPORTS_TXT=%OUT_DIR%\imports.txt"
dumpbin.exe /NOLOGO /IMPORTS "%OUT_EXE%" > "%IMPORTS_TXT%"
if errorlevel 1 (
    echo [ERROR] dumpbin /IMPORTS failed.
    exit /b 7
)
for %%D in (python313.dll python3.dll python313_d.dll python313t.dll vcruntime140.dll vcruntime140_1.dll msvcp140.dll) do (
    findstr /I /C:"%%D" "%IMPORTS_TXT%" >nul
    if not errorlevel 1 (
        echo [ERROR] Forbidden static import detected in PE import table: %%D
        exit /b 8
    )
)

echo [INFO] Verifying PE headers and security mitigations...
set "HEADERS_TXT=%OUT_DIR%\headers.txt"
dumpbin.exe /NOLOGO /HEADERS "%OUT_EXE%" > "%HEADERS_TXT%"
if errorlevel 1 (
    echo [ERROR] dumpbin /HEADERS failed.
    exit /b 9
)
findstr /I /C:"8664 machine (x64)" "%HEADERS_TXT%" >nul || (echo [ERROR] Output is not x64 AMD64.& exit /b 10)
findstr /I /C:"magic # (PE32+)" "%HEADERS_TXT%" >nul || (echo [ERROR] Output is not PE32+.& exit /b 10)
findstr /I /C:"High Entropy Virtual Addresses" "%HEADERS_TXT%" >nul || (echo [ERROR] Missing HIGHENTROPYVA.& exit /b 10)
findstr /I /C:"Dynamic base" "%HEADERS_TXT%" >nul || (echo [ERROR] Missing DYNAMICBASE.& exit /b 10)
findstr /I /C:"NX compatible" "%HEADERS_TXT%" >nul || (echo [ERROR] Missing NXCOMPAT.& exit /b 10)
findstr /I /C:"Control Flow Guard" "%HEADERS_TXT%" >nul || (echo [ERROR] Missing GUARD:CF header flag.& exit /b 10)

echo [INFO] Verifying PE Load Configuration (/DEPENDENTLOADFLAG:0x800, Guard CF, CET)...
set "LOADCFG_TXT=%OUT_DIR%\loadconfig.txt"
dumpbin.exe /NOLOGO /LOADCONFIG "%OUT_EXE%" > "%LOADCFG_TXT%"
if errorlevel 1 (
    echo [ERROR] dumpbin /LOADCONFIG failed.
    exit /b 11
)
set "DEPLOAD_LINE=%OUT_DIR%\depload_line.txt"
findstr /I /C:"Dependent Load Flag" "%LOADCFG_TXT%" > "%DEPLOAD_LINE%"
if errorlevel 1 (
    echo [ERROR] Dependent Load Flag missing from Load Configuration.
    exit /b 12
)
rem Two-step match avoids Windows findstr quirk where \< \> fail beside .* in one regex.
set "DEPLOAD_OK=0"
findstr /I /R /C:"\<0*800\>" "%DEPLOAD_LINE%" >nul && set "DEPLOAD_OK=1"
findstr /I /R /C:"\<0x0*800\>" "%DEPLOAD_LINE%" >nul && set "DEPLOAD_OK=1"
if "%DEPLOAD_OK%"=="0" (
    echo [ERROR] Dependent Load Flag does not equal 0x800 [LOAD_LIBRARY_SEARCH_SYSTEM32].
    exit /b 12
)
findstr /I /C:"CF Instrumented" "%LOADCFG_TXT%" >nul
if errorlevel 1 (
    echo [ERROR] Control Flow Guard [CF Instrumented] flag missing from Load Configuration.
    exit /b 12
)
findstr /I /C:"CET compatible" "%HEADERS_TXT%" >nul
if errorlevel 1 (
    echo [ERROR] CET compatible flag missing from Extended DLL Characteristics.
    exit /b 12
)

echo [INFO] Build and static PE checks passed: "%OUT_EXE%"
echo [INFO] SHA-256 for out-of-band review (NOT an independent trust anchor if stored beside binary):
certutil.exe -hashfile "%OUT_EXE%" SHA256
if errorlevel 1 (
    echo [ERROR] certutil SHA-256 calculation failed.
    exit /b 13
)

exit /b 0
