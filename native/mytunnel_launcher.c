/*
 * mytunnel_launcher.c - Minimal native Windows x64 bootstrap host for MyTunnel
 *
 * M-5 Issue 1: Compiled and ACL-harness tested (42/42); NOT YET RUNTIME-EXECUTED OR VALIDATED.
 *
 * Purpose:
 *   Establish process-wide DLL search-path hardening BEFORE CPython,
 *   vcruntime140*.dll, python313.dll, or _ctypes.pyd are mapped into the
 *   process, then validate the protected installation layout and invoke
 *   mytunnel_helper.py in-process using Python 3.13's isolated C embedding API
 *   resolved dynamically via LoadLibraryExW() + GetProcAddress().
 *
 * Security invariants:
 *   - Built with /MT and /DEPENDENTLOADFLAG:0x800 so all static imports
 *     (KERNEL32, SHELL32, OLE32, ADVAPI32) resolve exclusively from System32.
 *   - Never statically links python313.lib or python3.lib.
 *   - First runtime call in wmain() is SetDefaultDllDirectories(
 *     LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32),
 *     followed immediately by SetDllDirectoryW(L"").
 *   - Never spawns python.exe as a child process.
 *   - Never trusts CWD, PATH, or environment variables (ProgramFiles, etc.).
 *   - Validates own location against SHGetKnownFolderPath(FOLDERID_ProgramFiles).
 *   - Rejects reparse points along the entire path chain (fail-closed).
 *   - Verifies directory ACLs, exact allowed directory entries, python313._pth,
 *     hardlink count == 1, normalized final path, and AMD64 PE32+ headers.
 *   - Holds read-only (FILE_SHARE_READ) handles across LoadLibraryExW() to
 *     prevent replacement of runtime binaries between check and load.
 *   - Preloads vcruntime140.dll, vcruntime140_1.dll, python313.dll, and
 *     DLLs\libffi-8.dll with LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
 *     LOAD_LIBRARY_SEARCH_SYSTEM32 without enabling LOAD_LIBRARY_SEARCH_USER_DIRS
 *     or calling AddDllDirectory().
 *   - Accepts strictly --action <ipc|telemetry-ipc>, --pipe <exact format>,
 *     and --gui-pid <positive uint32>; never accepts helper paths or Python
 *     interpreter flags from the caller.
 */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00 /* Windows 10 / 11 */
#endif

#include <windows.h>
#include <aclapi.h>
#include <knownfolders.h>
#include <objbase.h>
#include <shlobj.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

/*
 * Prevent <Python.h> from emitting #pragma comment(lib, "python313.lib") or
 * marking Python C API functions as __declspec(dllimport). We include Python.h
 * solely for exact CPython 3.13 struct layouts (PyConfig, PyStatus,
 * PyWideStringList) and version macros; every function is resolved dynamically
 * with GetProcAddress().
 */
#define Py_NO_ENABLE_SHARED
#include <Python.h>

/* Enforce exact CPython 3.13 standard (non-debug, non-GIL-disabled) ABI. */
#if PY_MAJOR_VERSION != 3 || PY_MINOR_VERSION != 13
#error "mytunnel_launcher.c requires CPython 3.13 headers."
#endif
#if defined(Py_LIMITED_API)
#error "Py_LIMITED_API must not be defined when using PyConfig."
#endif
#if defined(Py_GIL_DISABLED)
#error "Free-threaded (Py_GIL_DISABLED) Python headers are not supported."
#endif
#if defined(Py_DEBUG)
#error "Debug Python headers (Py_DEBUG) change PyConfig layout and are not supported."
#endif
#if defined(Py_STATS)
#error "Py_STATS changes PyConfig layout and is not supported."
#endif
#if !defined(_WIN64) || !defined(_M_AMD64)
#error "mytunnel_launcher.c must be compiled as Windows x64 (AMD64)."
#endif

/* Fallback definitions if compiled with an older SDK header variant. */
#ifndef LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
#define LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR 0x00000100
#endif
#ifndef LOAD_LIBRARY_SEARCH_APPLICATION_DIR
#define LOAD_LIBRARY_SEARCH_APPLICATION_DIR 0x00000200
#endif
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

/* Launcher-specific non-zero exit codes (disjoint from elevated_helper.py 0-34). */
#define MYTUNNEL_EXIT_OK                    0
#define MYTUNNEL_EXIT_DLL_HARDENING_FAILED  60
#define MYTUNNEL_EXIT_INVALID_CLI           61
#define MYTUNNEL_EXIT_PATH_VALIDATION       62
#define MYTUNNEL_EXIT_ACL_VALIDATION        63
#define MYTUNNEL_EXIT_LAYOUT_VALIDATION     64
#define MYTUNNEL_EXIT_PE_VALIDATION         65
#define MYTUNNEL_EXIT_DLL_LOAD_FAILED       66
#define MYTUNNEL_EXIT_PROC_LOOKUP_FAILED    67
#define MYTUNNEL_EXIT_PYTHON_CONFIG_FAILED  68
#define MYTUNNEL_EXIT_PYTHON_INIT_FAILED    69

/* Strict length and format bounds. */
#define MAX_LAUNCHER_PATH_CHARS             512
#define MAX_PTH_FILE_BYTES                  1024
#define MAX_DIR_ENTRIES                     256
#define PIPE_TOKEN_HEX_LEN                  32

#define CONTROL_PIPE_PREFIX                 L"\\\\.\\pipe\\MyTunnelElev_"
#define CONTROL_PIPE_PREFIX_LEN             22u /* wcslen(L"\\\\.\\pipe\\MyTunnelElev_") */
#define CONTROL_PIPE_TOTAL_LEN              (CONTROL_PIPE_PREFIX_LEN + PIPE_TOKEN_HEX_LEN)

#define TELEMETRY_PIPE_PREFIX               L"\\\\.\\pipe\\MyTunnelTel_"
#define TELEMETRY_PIPE_PREFIX_LEN           21u /* wcslen(L"\\\\.\\pipe\\MyTunnelTel_") */
#define TELEMETRY_PIPE_TOTAL_LEN            (TELEMETRY_PIPE_PREFIX_LEN + PIPE_TOKEN_HEX_LEN)

/* Exact Windows ACL masks matching scripts/install_protected_helper.ps1. */
#define REQUIRED_DIR_INHERIT_FLAGS          (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)
#define EXPECTED_USERS_RX_MASK              (STANDARD_RIGHTS_READ | FILE_READ_DATA | FILE_READ_EA | FILE_EXECUTE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
#define EXPECTED_USERS_REQUIRED_RX_BITS     (STANDARD_RIGHTS_READ | FILE_READ_DATA | FILE_READ_EA | FILE_EXECUTE | FILE_READ_ATTRIBUTES)

/* Explicit write/append/attr/delete/ACL/owner/generic mask rejected for untrusted SIDs.
 * Note: EXPECTED_USERS_RX_MASK already blocks ALL bits outside 0x001200A9, which is a
 * strict superset of FILE_DISALLOWED_UNTRUSTED_MASK (0x500D0156). */
#define FILE_DISALLOWED_UNTRUSTED_MASK      (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | \
                                             FILE_WRITE_ATTRIBUTES | DELETE | FILE_DELETE_CHILD | \
                                             WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL)

typedef enum AclProfile {
    ACL_PROFILE_PROTECTED_DIR  = 1,
    ACL_PROFILE_PROTECTED_FILE = 2
} AclProfile;

typedef DWORD (WINAPI *FnGetSecurityInfo)(
    HANDLE handle,
    SE_OBJECT_TYPE ObjectType,
    SECURITY_INFORMATION SecurityInfo,
    PSID *ppsidOwner,
    PSID *ppsidGroup,
    PACL *ppDacl,
    PACL *ppSacl,
    PSECURITY_DESCRIPTOR *ppSecurityDescriptor);

/* Function pointer types for dynamically resolved Python 3.13 exports.
 * Every signature is matched verbatim to the installed CPython 3.13.17 x64
 * headers (Include/cpython/initconfig.h and Include/cpython/pylifecycle.h).
 * Note: docs.python.org/3.13 prints `int argc` for PyConfig_SetArgv, but the
 * actual CPython 3.13.17 header (cpython/initconfig.h:255-257) and compiled
 * python313.dll binary use `Py_ssize_t argc` (`__int64` on Win64). Keep
 * `Py_ssize_t` to match the real header and ABI (do not pass 32-bit `int`).
 */
typedef void     (*FnPyPreConfig_InitIsolatedConfig)(PyPreConfig *config);
typedef PyStatus (*FnPy_PreInitialize)(const PyPreConfig *src_config);
typedef void     (*FnPyConfig_InitIsolatedConfig)(PyConfig *config);
typedef PyStatus (*FnPyConfig_SetString)(PyConfig *config, wchar_t **config_str, const wchar_t *str);
typedef PyStatus (*FnPyConfig_SetArgv)(PyConfig *config, Py_ssize_t argc, wchar_t * const *argv);
typedef void     (*FnPyConfig_Clear)(PyConfig *config);
typedef PyStatus (*FnPyWideStringList_Append)(PyWideStringList *list, const wchar_t *item);
typedef int      (*FnPyStatus_Exception)(PyStatus err);
typedef int      (*FnPyStatus_IsExit)(PyStatus err);
typedef PyStatus (*FnPy_InitializeFromConfig)(const PyConfig *config);
typedef int      (*FnPy_RunMain)(void);

typedef struct PythonApi {
    FnPyPreConfig_InitIsolatedConfig preconfig_init_isolated;
    FnPy_PreInitialize               pre_initialize;
    FnPyConfig_InitIsolatedConfig    init_isolated;
    FnPyConfig_SetString             set_string;
    FnPyConfig_SetArgv               set_argv;
    FnPyConfig_Clear                 clear;
    FnPyWideStringList_Append        list_append;
    FnPyStatus_Exception             status_exception;
    FnPyStatus_IsExit                status_is_exit;
    FnPy_InitializeFromConfig        initialize_from_config;
    FnPy_RunMain                     run_main;
} PythonApi;

typedef struct LaunchArgs {
    bool    is_telemetry;
    wchar_t action[16];
    wchar_t pipe[64];
    wchar_t gui_pid_str[16];
} LaunchArgs;

typedef struct ProtectedPaths {
    wchar_t install_root[MAX_LAUNCHER_PATH_CHARS];
    wchar_t launcher_exe[MAX_LAUNCHER_PATH_CHARS];
    wchar_t helper_py[MAX_LAUNCHER_PATH_CHARS];
    wchar_t manifest_json[MAX_LAUNCHER_PATH_CHARS];
    wchar_t runtime_dir[MAX_LAUNCHER_PATH_CHARS];
    wchar_t python_exe[MAX_LAUNCHER_PATH_CHARS];
    wchar_t python_dll[MAX_LAUNCHER_PATH_CHARS];
    wchar_t stdlib_zip[MAX_LAUNCHER_PATH_CHARS];
    wchar_t pth_file[MAX_LAUNCHER_PATH_CHARS];
    wchar_t vcruntime140[MAX_LAUNCHER_PATH_CHARS];
    wchar_t vcruntime140_1[MAX_LAUNCHER_PATH_CHARS];
    wchar_t dlls_dir[MAX_LAUNCHER_PATH_CHARS];
    wchar_t ctypes_pyd[MAX_LAUNCHER_PATH_CHARS];
    wchar_t libffi_dll[MAX_LAUNCHER_PATH_CHARS];
} ProtectedPaths;

static void write_error(const char *msg)
{
    if (msg != NULL) {
        (void)fputs(msg, stderr);
        (void)fputc('\n', stderr);
        (void)fflush(stderr);
    }
}

static void close_handle_if_valid(HANDLE *ph)
{
    if (ph != NULL && *ph != NULL && *ph != INVALID_HANDLE_VALUE) {
        (void)CloseHandle(*ph);
        *ph = INVALID_HANDLE_VALUE;
    }
}

static bool equals_ci(const wchar_t *a, const wchar_t *b)
{
    return CompareStringOrdinal(a, -1, b, -1, TRUE) == CSTR_EQUAL;
}

static bool equals_cs(const wchar_t *a, const wchar_t *b)
{
    return CompareStringOrdinal(a, -1, b, -1, FALSE) == CSTR_EQUAL;
}

static bool is_lower_hex_ascii(wchar_t ch)
{
    return (ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'f');
}

static bool is_digit_ascii(wchar_t ch)
{
    return ch >= L'0' && ch <= L'9';
}

static bool join_path_checked(
    wchar_t *dst,
    size_t dst_cap,
    const wchar_t *parent,
    const wchar_t *child)
{
    size_t parent_len = 0;
    size_t child_len = 0;
    int written = 0;

    if (dst == NULL || parent == NULL || child == NULL || dst_cap < 4) {
        return false;
    }
    parent_len = wcsnlen(parent, dst_cap);
    child_len = wcsnlen(child, dst_cap);
    if (parent_len == 0 || parent_len >= dst_cap || child_len == 0 || child_len >= dst_cap) {
        return false;
    }
    while (parent_len > 0 && parent[parent_len - 1] == L'\\') {
        parent_len--;
    }
    if (parent_len == 0 || parent_len + 1 + child_len >= dst_cap) {
        return false;
    }
    written = swprintf_s(dst, dst_cap, L"%.*ls\\%ls", (int)parent_len, parent, child);
    return written > 0 && (size_t)written < dst_cap;
}

static bool has_unsafe_path_syntax(const wchar_t *path)
{
    size_t len = 0;
    size_t i = 0;

    if (path == NULL) {
        return true;
    }
    len = wcsnlen(path, MAX_LAUNCHER_PATH_CHARS);
    if (len < 3 || len >= MAX_LAUNCHER_PATH_CHARS) {
        return true;
    }
    /* Require drive-letter rooted local path (e.g. C:\...), reject UNC/device. */
    if (!((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z'))) {
        return true;
    }
    if (path[1] != L':' || path[2] != L'\\') {
        return true;
    }
    /* Reject alternate data streams (any ':' after drive prefix) and forward slashes. */
    for (i = 2; i < len; i++) {
        if (path[i] == L':' || path[i] == L'/') {
            return true;
        }
    }
    /* Reject traversal segments ("." or "..") and empty double-backslash segments. */
    i = 3;
    while (i < len) {
        size_t seg_start = i;
        size_t seg_len = 0;
        while (i < len && path[i] != L'\\') {
            i++;
        }
        seg_len = i - seg_start;
        if (seg_len == 0) {
            /* Trailing backslash on last character is allowed for root stripping only. */
            if (i != len) {
                return true;
            }
            break;
        }
        if ((seg_len == 1 && path[seg_start] == L'.') ||
            (seg_len == 2 && path[seg_start] == L'.' && path[seg_start + 1] == L'.')) {
            return true;
        }
        if (i < len && path[i] == L'\\') {
            i++;
        }
    }
    return false;
}

static bool strip_trailing_backslashes(wchar_t *path)
{
    size_t len = wcsnlen(path, MAX_LAUNCHER_PATH_CHARS);
    if (len >= MAX_LAUNCHER_PATH_CHARS || len < 3) {
        return false;
    }
    while (len > 3 && path[len - 1] == L'\\') {
        path[--len] = L'\0';
    }
    return true;
}

static bool validate_pipe_value(const wchar_t *pipe, bool is_telemetry)
{
    const wchar_t *prefix = is_telemetry ? TELEMETRY_PIPE_PREFIX : CONTROL_PIPE_PREFIX;
    const size_t prefix_len = is_telemetry ? TELEMETRY_PIPE_PREFIX_LEN : CONTROL_PIPE_PREFIX_LEN;
    const size_t expected_len = is_telemetry ? TELEMETRY_PIPE_TOTAL_LEN : CONTROL_PIPE_TOTAL_LEN;
    size_t len = 0;
    size_t i = 0;

    if (pipe == NULL) {
        return false;
    }
    len = wcsnlen(pipe, 64);
    if (len != expected_len) {
        return false;
    }
    if (CompareStringOrdinal(pipe, (int)prefix_len, prefix, (int)prefix_len, FALSE) != CSTR_EQUAL) {
        return false;
    }
    for (i = prefix_len; i < expected_len; i++) {
        if (!is_lower_hex_ascii(pipe[i])) {
            return false;
        }
    }
    return true;
}

static bool validate_gui_pid_value(const wchar_t *pid_str)
{
    size_t len = 0;
    size_t i = 0;
    uint64_t val = 0;

    if (pid_str == NULL) {
        return false;
    }
    len = wcsnlen(pid_str, 16);
    if (len == 0 || len > 10) {
        return false;
    }
    /* Reject leading zeros ("0", "0123") so PID is strictly canonical decimal. */
    if (pid_str[0] == L'0') {
        return false;
    }
    for (i = 0; i < len; i++) {
        if (!is_digit_ascii(pid_str[i])) {
            return false;
        }
        val = val * 10u + (uint64_t)(pid_str[i] - L'0');
        if (val > (uint64_t)UINT32_MAX) {
            return false;
        }
    }
    return val >= 1u;
}

static bool parse_strict_args(int argc, wchar_t **argv, LaunchArgs *out)
{
    bool seen_action = false;
    bool seen_pipe = false;
    bool seen_pid = false;
    int i = 0;

    if (out == NULL || argv == NULL) {
        return false;
    }
    ZeroMemory(out, sizeof(*out));

    /*
     * Require exactly 3 option/value pairs:
     *   --action <ipc|telemetry-ipc>
     *   --pipe   <namespace+32-lower-hex>
     *   --gui-pid <positive-uint32>
     * Any unknown flag, duplicate flag, extra positional argument, script path,
     * or Python interpreter option (-c, -m, -I, -X, ...) is rejected.
     */
    if (argc != 7) {
        return false;
    }

    for (i = 1; i < argc; i += 2) {
        const wchar_t *flag = argv[i];
        const wchar_t *val = argv[i + 1];
        if (flag == NULL || val == NULL) {
            return false;
        }

        if (equals_cs(flag, L"--action")) {
            size_t len = wcsnlen(val, sizeof(out->action) / sizeof(out->action[0]));
            if (seen_action || len == 0 || len >= sizeof(out->action) / sizeof(out->action[0])) {
                return false;
            }
            if (equals_cs(val, L"ipc")) {
                out->is_telemetry = false;
            } else if (equals_cs(val, L"telemetry-ipc")) {
                out->is_telemetry = true;
            } else {
                return false;
            }
            if (wcscpy_s(out->action, sizeof(out->action) / sizeof(out->action[0]), val) != 0) {
                return false;
            }
            seen_action = true;
        } else if (equals_cs(flag, L"--pipe")) {
            size_t len = wcsnlen(val, sizeof(out->pipe) / sizeof(out->pipe[0]));
            if (seen_pipe || len == 0 || len >= sizeof(out->pipe) / sizeof(out->pipe[0])) {
                return false;
            }
            if (wcscpy_s(out->pipe, sizeof(out->pipe) / sizeof(out->pipe[0]), val) != 0) {
                return false;
            }
            seen_pipe = true;
        } else if (equals_cs(flag, L"--gui-pid")) {
            size_t len = wcsnlen(val, sizeof(out->gui_pid_str) / sizeof(out->gui_pid_str[0]));
            if (seen_pid || len == 0 || len >= sizeof(out->gui_pid_str) / sizeof(out->gui_pid_str[0])) {
                return false;
            }
            if (wcscpy_s(out->gui_pid_str, sizeof(out->gui_pid_str) / sizeof(out->gui_pid_str[0]), val) != 0) {
                return false;
            }
            seen_pid = true;
        } else {
            return false;
        }
    }

    if (!seen_action || !seen_pipe || !seen_pid) {
        return false;
    }
    if (!validate_pipe_value(out->pipe, out->is_telemetry)) {
        return false;
    }
    if (!validate_gui_pid_value(out->gui_pid_str)) {
        return false;
    }
    return true;
}

static bool assert_no_reparse_chain(const wchar_t *full_path)
{
    wchar_t probe[MAX_LAUNCHER_PATH_CHARS];
    size_t len = 0;
    size_t i = 0;
    DWORD attrs = 0;

    if (has_unsafe_path_syntax(full_path)) {
        return false;
    }
    if (wcscpy_s(probe, MAX_LAUNCHER_PATH_CHARS, full_path) != 0) {
        return false;
    }
    if (!strip_trailing_backslashes(probe)) {
        return false;
    }

    /* Check drive root (e.g. C:\). */
    {
        wchar_t root[4] = { probe[0], L':', L'\\', L'\0' };
        attrs = GetFileAttributesW(root);
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            return false;
        }
    }

    len = wcsnlen(probe, MAX_LAUNCHER_PATH_CHARS);
    for (i = 3; i <= len; i++) {
        if (probe[i] == L'\\' || probe[i] == L'\0') {
            wchar_t saved = probe[i];
            probe[i] = L'\0';
            attrs = GetFileAttributesW(probe);
            probe[i] = saved;
            if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                return false;
            }
        }
    }
    return true;
}

static bool verify_final_path_matches(HANDLE handle, const wchar_t *expected_path)
{
    wchar_t final_buf[MAX_LAUNCHER_PATH_CHARS + 16];
    const wchar_t *cmp = final_buf;
    DWORD written = GetFinalPathNameByHandleW(
        handle,
        final_buf,
        (DWORD)(sizeof(final_buf) / sizeof(final_buf[0])),
        FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);

    if (written == 0 || written >= (DWORD)(sizeof(final_buf) / sizeof(final_buf[0]))) {
        return false;
    }
    /* Strip extended-length "\\?\" prefix for comparison with local drive path. */
    if (wcsncmp(cmp, L"\\\\?\\", 4) == 0) {
        cmp += 4;
    }
    return equals_ci(cmp, expected_path);
}

static bool open_validated_object(
    const wchar_t *path,
    bool expect_dir,
    DWORD desired_access,
    DWORD share_mode,
    HANDLE *out_handle)
{
    DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT | (expect_dir ? FILE_FLAG_BACKUP_SEMANTICS : 0);
    BY_HANDLE_FILE_INFORMATION info;
    HANDLE h = INVALID_HANDLE_VALUE;
    DWORD ftype = 0;

    if (out_handle == NULL || !assert_no_reparse_chain(path)) {
        return false;
    }
    *out_handle = INVALID_HANDLE_VALUE;

    h = CreateFileW(path, desired_access, share_mode, NULL, OPEN_EXISTING, flags, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }

    ftype = GetFileType(h);
    if (ftype != FILE_TYPE_DISK) {
        close_handle_if_valid(&h);
        return false;
    }

    ZeroMemory(&info, sizeof(info));
    if (!GetFileInformationByHandle(h, &info)) {
        close_handle_if_valid(&h);
        return false;
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        close_handle_if_valid(&h);
        return false;
    }
    if (expect_dir) {
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            close_handle_if_valid(&h);
            return false;
        }
    } else {
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            close_handle_if_valid(&h);
            return false;
        }
        /* Reject hardlinked aliases for regular files inside the protected install. */
        if (info.nNumberOfLinks != 1) {
            close_handle_if_valid(&h);
            return false;
        }
    }

    if (!verify_final_path_matches(h, path)) {
        close_handle_if_valid(&h);
        return false;
    }

    *out_handle = h;
    return true;
}

static bool init_well_known_sid_buf(WELL_KNOWN_SID_TYPE sid_type, uint8_t *buf, DWORD buf_cap)
{
    DWORD sid_size = buf_cap;
    return CreateWellKnownSid(sid_type, NULL, (PSID)buf, &sid_size) != FALSE;
}

static bool validate_acl_header_bounds(
    const ACL *dacl,
    const ACL_SIZE_INFORMATION *acl_info)
{
    if (dacl == NULL || acl_info == NULL) {
        return false;
    }
    if ((size_t)dacl->AclSize < sizeof(ACL)) {
        return false;
    }
    if (acl_info->AceCount == 0) {
        return false;
    }
    if (acl_info->AclBytesInUse < (DWORD)sizeof(ACL)) {
        return false;
    }
    if (acl_info->AclBytesInUse > (DWORD)dacl->AclSize) {
        return false;
    }
    if (acl_info->AclBytesFree > (DWORD)dacl->AclSize - acl_info->AclBytesInUse) {
        return false;
    }
    return true;
}

static bool validate_and_extract_ace_sid(
    const ACL *dacl,
    const ACL_SIZE_INFORMATION *acl_info,
    const void *raw_ace,
    uintptr_t min_ace_addr,
    AclProfile profile,
    const ACCESS_ALLOWED_ACE **out_ace,
    PSID *out_sid,
    size_t *out_sid_len,
    uintptr_t *out_next_ace_addr)
{
    static const size_t kSidOffset = offsetof(ACCESS_ALLOWED_ACE, SidStart);
    static const size_t kMinSidHeaderSize = 1u + 1u + sizeof(SID_IDENTIFIER_AUTHORITY);

    uintptr_t acl_base = 0;
    uintptr_t acl_body_start = 0;
    uintptr_t acl_valid_end = 0;
    uintptr_t ace_addr = 0;
    size_t remaining = 0;
    size_t ace_size = 0;
    size_t sid_avail = 0;
    size_t expected_sid_len = 0;
    size_t actual_sid_len = 0;
    const ACE_HEADER *hdr = NULL;
    const ACCESS_ALLOWED_ACE *ace = NULL;
    const uint8_t *sid_bytes = NULL;
    uint8_t sid_rev = 0;
    uint8_t sub_auth_count = 0;
    PSID trustee = NULL;

    _Static_assert(
        offsetof(SID, SubAuthority) == (1u + 1u + sizeof(SID_IDENTIFIER_AUTHORITY)),
        "Unexpected Windows SID header layout.");
    _Static_assert(
        offsetof(ACCESS_ALLOWED_ACE, SidStart) == (sizeof(ACE_HEADER) + sizeof(ACCESS_MASK)),
        "Unexpected ACCESS_ALLOWED_ACE fixed header layout.");

    if (out_ace == NULL || out_sid == NULL || out_sid_len == NULL || raw_ace == NULL) {
        return false;
    }
    *out_ace = NULL;
    *out_sid = NULL;
    *out_sid_len = 0;

    if (!validate_acl_header_bounds(dacl, acl_info)) {
        return false;
    }

    acl_base = (uintptr_t)(const uint8_t *)dacl;
    acl_body_start = acl_base + (uintptr_t)sizeof(ACL);
    acl_valid_end = acl_base + (uintptr_t)acl_info->AclBytesInUse;
    if (acl_body_start < acl_base || acl_valid_end < acl_body_start) {
        return false;
    }

    ace_addr = (uintptr_t)(const uint8_t *)raw_ace;
    if (min_ace_addr < acl_body_start) {
        min_ace_addr = acl_body_start;
    }
    if (ace_addr < min_ace_addr || ace_addr >= acl_valid_end) {
        return false;
    }
    if (((ace_addr - acl_base) % sizeof(DWORD)) != 0) {
        return false;
    }

    remaining = (size_t)(acl_valid_end - ace_addr);
    if (remaining < sizeof(ACE_HEADER)) {
        return false;
    }

    hdr = (const ACE_HEADER *)raw_ace;
    ace_size = (size_t)hdr->AceSize;
    if (ace_size < sizeof(ACE_HEADER)) {
        return false;
    }
    if ((ace_size % sizeof(DWORD)) != 0) {
        return false;
    }
    if (ace_size > remaining) {
        return false;
    }

    if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) {
        return false;
    }
    if (profile == ACL_PROFILE_PROTECTED_DIR) {
        /*
         * Require EXACT directory ACE flags (OI|CI = 0x03) with NO extra bits:
         * rejects INHERITED_ACE, INHERIT_ONLY_ACE, NO_PROPAGATE_INHERIT_ACE,
         * missing inheritance flags, audit flags, and undocumented bits.
         */
        if (hdr->AceFlags != REQUIRED_DIR_INHERIT_FLAGS) {
            return false;
        }
    } else if (profile == ACL_PROFILE_PROTECTED_FILE) {
        /*
         * Files may carry either explicit non-inheriting ACEs (0) or ACEs
         * legitimately inherited from their protected parent directory (INHERITED_ACE).
         * Reject all other flag bits (OI, CI, NP, IO, audit, undocumented).
         */
        if (hdr->AceFlags != 0 && hdr->AceFlags != INHERITED_ACE) {
            return false;
        }
    } else {
        return false;
    }

    /* Require complete fixed ACCESS_ALLOWED_ACE fields AND full minimum SID header. */
    if (ace_size < sizeof(ACCESS_ALLOWED_ACE) || ace_size < kSidOffset) {
        return false;
    }
    sid_avail = ace_size - kSidOffset;
    if (sid_avail < kMinSidHeaderSize) {
        return false;
    }

    ace = (const ACCESS_ALLOWED_ACE *)raw_ace;
    sid_bytes = (const uint8_t *)raw_ace + kSidOffset;
    sid_rev = sid_bytes[0];
    sub_auth_count = sid_bytes[1];
    if (sid_rev != SID_REVISION) {
        return false;
    }
    if (sub_auth_count > SID_MAX_SUB_AUTHORITIES) {
        return false;
    }
    if ((size_t)sub_auth_count > (SIZE_MAX - kMinSidHeaderSize) / sizeof(DWORD)) {
        return false;
    }
    expected_sid_len = kMinSidHeaderSize + ((size_t)sub_auth_count * sizeof(DWORD));
    if (expected_sid_len > sid_avail) {
        return false;
    }

    /* Only call Win32 SID helpers after full bounds and length checks pass. */
    trustee = (PSID)sid_bytes;
    if (!IsValidSid(trustee)) {
        return false;
    }
    actual_sid_len = (size_t)GetLengthSid(trustee);
    if (actual_sid_len != expected_sid_len) {
        return false;
    }

    *out_ace = ace;
    *out_sid = trustee;
    *out_sid_len = actual_sid_len;
    if (out_next_ace_addr != NULL) {
        *out_next_ace_addr = ace_addr + (uintptr_t)ace_size;
    }
    return true;
}

static bool validate_security_descriptor_bytes(
    PSECURITY_DESCRIPTOR sd,
    PSID owner_sid,
    PACL dacl,
    AclProfile profile)
{
    SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
    DWORD revision = 0;
    ACL_SIZE_INFORMATION acl_info;
    uint8_t sys_sid[SECURITY_MAX_SID_SIZE];
    uint8_t adm_sid[SECURITY_MAX_SID_SIZE];
    uint8_t usr_sid[SECURITY_MAX_SID_SIZE];
    bool has_system_full = false;
    bool has_admin_full = false;
    bool has_users_rx = false;
    uintptr_t next_min_ace_addr = 0;
    DWORD idx = 0;

    if (sd == NULL || owner_sid == NULL || dacl == NULL) {
        return false;
    }
    if (!IsValidSid(owner_sid)) {
        return false;
    }
    if (!init_well_known_sid_buf(WinLocalSystemSid, sys_sid, sizeof(sys_sid)) ||
        !init_well_known_sid_buf(WinBuiltinAdministratorsSid, adm_sid, sizeof(adm_sid)) ||
        !init_well_known_sid_buf(WinBuiltinUsersSid, usr_sid, sizeof(usr_sid))) {
        return false;
    }
    if (!EqualSid(owner_sid, (PSID)sys_sid) && !EqualSid(owner_sid, (PSID)adm_sid)) {
        return false;
    }
    if (!GetSecurityDescriptorControl(sd, &ctrl, &revision)) {
        return false;
    }
    /* Reject descriptors without an explicit DACL (prevents NULL-DACL bypass). */
    if ((ctrl & SE_DACL_PRESENT) == 0) {
        return false;
    }
    /* Protected directories must block inheritance; files may legitimately inherit from them. */
    if (profile == ACL_PROFILE_PROTECTED_DIR && (ctrl & SE_DACL_PROTECTED) == 0) {
        return false;
    }

    ZeroMemory(&acl_info, sizeof(acl_info));
    if (!GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation)) {
        return false;
    }
    if (!validate_acl_header_bounds(dacl, &acl_info)) {
        return false;
    }

    next_min_ace_addr = (uintptr_t)(const uint8_t *)dacl + (uintptr_t)sizeof(ACL);

    for (idx = 0; idx < acl_info.AceCount; idx++) {
        LPVOID raw_ace = NULL;
        const ACCESS_ALLOWED_ACE *ace = NULL;
        PSID trustee = NULL;
        size_t sid_len = 0;
        uintptr_t next_addr = 0;

        if (!GetAce(dacl, idx, &raw_ace) || raw_ace == NULL) {
            return false;
        }
        if (!validate_and_extract_ace_sid(
                dacl,
                &acl_info,
                raw_ace,
                next_min_ace_addr,
                profile,
                &ace,
                &trustee,
                &sid_len,
                &next_addr)) {
            return false;
        }
        (void)sid_len;
        next_min_ace_addr = next_addr;

        if (EqualSid(trustee, (PSID)sys_sid)) {
            if (has_system_full || ace->Mask != FILE_ALL_ACCESS) {
                return false;
            }
            has_system_full = true;
        } else if (EqualSid(trustee, (PSID)adm_sid)) {
            if (has_admin_full || ace->Mask != FILE_ALL_ACCESS) {
                return false;
            }
            has_admin_full = true;
        } else if (EqualSid(trustee, (PSID)usr_sid)) {
            /* Optional Users ACE must be strictly ReadAndExecute (+ optional Synchronize). */
            if (has_users_rx) {
                return false;
            }
            if ((ace->Mask & (DWORD)FILE_DISALLOWED_UNTRUSTED_MASK) != 0) {
                return false;
            }
            if ((ace->Mask & ~(DWORD)EXPECTED_USERS_RX_MASK) != 0) {
                return false;
            }
            if ((ace->Mask & (DWORD)EXPECTED_USERS_REQUIRED_RX_BITS) != (DWORD)EXPECTED_USERS_REQUIRED_RX_BITS) {
                return false;
            }
            has_users_rx = true;
        } else {
            return false;
        }
    }

    return has_system_full && has_admin_full;
}

static bool verify_acl_handle_with_getter(
    HANDLE obj_handle,
    AclProfile profile,
    FnGetSecurityInfo getter)
{
    PSID owner_sid = NULL;
    PACL dacl = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    bool ok = false;

    if (obj_handle == NULL || obj_handle == INVALID_HANDLE_VALUE || getter == NULL) {
        return false;
    }

    if (getter(
            obj_handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &owner_sid,
            NULL,
            &dacl,
            NULL,
            &sd) != ERROR_SUCCESS) {
        return false;
    }

    ok = validate_security_descriptor_bytes(sd, owner_sid, dacl, profile);
    if (sd != NULL) {
        (void)LocalFree(sd);
    }
    return ok;
}

static bool verify_protected_directory_acl_handle(HANDLE dir_handle)
{
    return verify_acl_handle_with_getter(dir_handle, ACL_PROFILE_PROTECTED_DIR, GetSecurityInfo);
}

static bool verify_protected_file_acl_handle(HANDLE file_handle)
{
    return verify_acl_handle_with_getter(file_handle, ACL_PROFILE_PROTECTED_FILE, GetSecurityInfo);
}

static bool verify_exact_directory_entries(
    const wchar_t *dir_path,
    const wchar_t * const *allowed_files,
    size_t allowed_file_count,
    const wchar_t * const *allowed_dirs,
    size_t allowed_dir_count,
    bool allow_dll_pyd_files)
{
    wchar_t pattern[MAX_LAUNCHER_PATH_CHARS];
    WIN32_FIND_DATAW ffd;
    HANDLE hfind = INVALID_HANDLE_VALUE;
    size_t count = 0;
    bool ok = false;

    if (!join_path_checked(pattern, MAX_LAUNCHER_PATH_CHARS, dir_path, L"*")) {
        return false;
    }

    ZeroMemory(&ffd, sizeof(ffd));
    hfind = FindFirstFileExW(
        pattern,
        FindExInfoBasic,
        &ffd,
        FindExSearchNameMatch,
        NULL,
        0);
    if (hfind == INVALID_HANDLE_VALUE) {
        return false;
    }

    for (;;) {
        const wchar_t *name = ffd.cFileName;
        if (wcscmp(name, L".") != 0 && wcscmp(name, L"..") != 0) {
            bool is_dir = (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            bool is_reparse = (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            bool matched = false;
            size_t j = 0;

            count++;
            if (count > MAX_DIR_ENTRIES || is_reparse) {
                goto cleanup;
            }
            if (is_dir) {
                for (j = 0; j < allowed_dir_count; j++) {
                    if (equals_ci(name, allowed_dirs[j])) {
                        matched = true;
                        break;
                    }
                }
            } else {
                for (j = 0; j < allowed_file_count; j++) {
                    if (equals_ci(name, allowed_files[j])) {
                        matched = true;
                        break;
                    }
                }
                if (!matched && allow_dll_pyd_files) {
                    const wchar_t *dot = wcsrchr(name, L'.');
                    if (dot != NULL && dot != name && (equals_ci(dot, L".dll") || equals_ci(dot, L".pyd"))) {
                        matched = true;
                    }
                }
            }
            if (!matched) {
                goto cleanup;
            }
        }

        if (!FindNextFileW(hfind, &ffd)) {
            if (GetLastError() == ERROR_NO_MORE_FILES) {
                ok = true;
            }
            break;
        }
    }

cleanup:
    (void)FindClose(hfind);
    return ok;
}

static bool verify_pth_file_handle(HANDLE h)
{
    static const char expected_crlf[] = "python313.zip\r\n.\r\nDLLs\r\n";
    static const char expected_lf[]   = "python313.zip\n.\nDLLs\n";
    LARGE_INTEGER fsize;
    LARGE_INTEGER zero;
    char buf[MAX_PTH_FILE_BYTES];
    DWORD read_bytes = 0;

    if (!GetFileSizeEx(h, &fsize)) {
        return false;
    }
    if (fsize.QuadPart <= 0 || fsize.QuadPart >= (LONGLONG)sizeof(buf)) {
        return false;
    }
    ZeroMemory(&zero, sizeof(zero));
    if (!SetFilePointerEx(h, zero, NULL, FILE_BEGIN)) {
        return false;
    }
    if (!ReadFile(h, buf, (DWORD)fsize.QuadPart, &read_bytes, NULL) ||
        read_bytes != (DWORD)fsize.QuadPart) {
        return false;
    }
    buf[read_bytes] = '\0';

    if (read_bytes == (DWORD)(sizeof(expected_crlf) - 1) &&
        memcmp(buf, expected_crlf, read_bytes) == 0) {
        return true;
    }
    if (read_bytes == (DWORD)(sizeof(expected_lf) - 1) &&
        memcmp(buf, expected_lf, read_bytes) == 0) {
        return true;
    }
    return false;
}

static bool read_exact_at(HANDLE h, uint64_t offset, void *buf, DWORD len)
{
    LARGE_INTEGER pos;
    DWORD read_bytes = 0;

    pos.QuadPart = (LONGLONG)offset;
    if (!SetFilePointerEx(h, pos, NULL, FILE_BEGIN)) {
        return false;
    }
    return ReadFile(h, buf, len, &read_bytes, NULL) != FALSE && read_bytes == len;
}

static bool verify_pe64_dll_handle(HANDLE h)
{
    LARGE_INTEGER fsize;
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS64 nt;
    uint64_t nt_offset = 0;

    if (!GetFileSizeEx(h, &fsize) || fsize.QuadPart < (LONGLONG)(sizeof(dos) + sizeof(nt))) {
        return false;
    }
    if (!read_exact_at(h, 0, &dos, sizeof(dos))) {
        return false;
    }
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
        return false;
    }
    nt_offset = (uint64_t)dos.e_lfanew;
    if (nt_offset + sizeof(nt) > (uint64_t)fsize.QuadPart) {
        return false;
    }
    if (!read_exact_at(h, nt_offset, &nt, sizeof(nt))) {
        return false;
    }
    if (nt.Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    if (nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        return false;
    }
    if ((nt.FileHeader.Characteristics & IMAGE_FILE_DLL) == 0) {
        return false;
    }
    if (nt.FileHeader.SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64)) {
        return false;
    }
    if (nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    return true;
}

static bool derive_and_validate_paths(ProtectedPaths *p)
{
    wchar_t self_path[MAX_LAUNCHER_PATH_CHARS];
    PWSTR pf_raw = NULL;
    wchar_t pf_path[MAX_LAUNCHER_PATH_CHARS];
    wchar_t expected_launcher[MAX_LAUNCHER_PATH_CHARS];
    DWORD self_len = 0;
    HRESULT hr = E_FAIL;

    ZeroMemory(p, sizeof(*p));

    /* Resolve authoritative Program Files path (never read env vars). */
    hr = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, NULL, &pf_raw);
    if (FAILED(hr) || pf_raw == NULL) {
        return false;
    }
    if (wcsnlen(pf_raw, MAX_LAUNCHER_PATH_CHARS) >= MAX_LAUNCHER_PATH_CHARS ||
        wcscpy_s(pf_path, MAX_LAUNCHER_PATH_CHARS, pf_raw) != 0) {
        CoTaskMemFree(pf_raw);
        return false;
    }
    CoTaskMemFree(pf_raw);
    pf_raw = NULL;

    if (has_unsafe_path_syntax(pf_path) || !strip_trailing_backslashes(pf_path)) {
        return false;
    }
    if (!assert_no_reparse_chain(pf_path)) {
        return false;
    }

    /* Locate this executable via Win32 image loader (never argv[0] or CWD). */
    self_len = GetModuleFileNameW(NULL, self_path, MAX_LAUNCHER_PATH_CHARS);
    if (self_len == 0 || self_len >= MAX_LAUNCHER_PATH_CHARS) {
        return false;
    }
    if (has_unsafe_path_syntax(self_path) || !assert_no_reparse_chain(self_path)) {
        return false;
    }

    /* Derive exact expected <ProgramFiles>\MyTunnel\mytunnel_launcher.exe. */
    if (!join_path_checked(p->install_root, MAX_LAUNCHER_PATH_CHARS, pf_path, L"MyTunnel") ||
        !join_path_checked(expected_launcher, MAX_LAUNCHER_PATH_CHARS, p->install_root, L"mytunnel_launcher.exe")) {
        return false;
    }
    if (!equals_ci(self_path, expected_launcher)) {
        return false;
    }

    if (wcscpy_s(p->launcher_exe, MAX_LAUNCHER_PATH_CHARS, expected_launcher) != 0 ||
        !join_path_checked(p->helper_py, MAX_LAUNCHER_PATH_CHARS, p->install_root, L"mytunnel_helper.py") ||
        !join_path_checked(p->manifest_json, MAX_LAUNCHER_PATH_CHARS, p->install_root, L"install_manifest.json") ||
        !join_path_checked(p->runtime_dir, MAX_LAUNCHER_PATH_CHARS, p->install_root, L"runtime_py") ||
        !join_path_checked(p->python_exe, MAX_LAUNCHER_PATH_CHARS, p->runtime_dir, L"python.exe") ||
        !join_path_checked(p->python_dll, MAX_LAUNCHER_PATH_CHARS, p->runtime_dir, L"python313.dll") ||
        !join_path_checked(p->stdlib_zip, MAX_LAUNCHER_PATH_CHARS, p->runtime_dir, L"python313.zip") ||
        !join_path_checked(p->pth_file, MAX_LAUNCHER_PATH_CHARS, p->runtime_dir, L"python313._pth") ||
        !join_path_checked(p->vcruntime140, MAX_LAUNCHER_PATH_CHARS, p->runtime_dir, L"vcruntime140.dll") ||
        !join_path_checked(p->vcruntime140_1, MAX_LAUNCHER_PATH_CHARS, p->runtime_dir, L"vcruntime140_1.dll") ||
        !join_path_checked(p->dlls_dir, MAX_LAUNCHER_PATH_CHARS, p->runtime_dir, L"DLLs") ||
        !join_path_checked(p->ctypes_pyd, MAX_LAUNCHER_PATH_CHARS, p->dlls_dir, L"_ctypes.pyd") ||
        !join_path_checked(p->libffi_dll, MAX_LAUNCHER_PATH_CHARS, p->dlls_dir, L"libffi-8.dll")) {
        return false;
    }
    return true;
}

static bool load_python_api(HMODULE h_python, PythonApi *api)
{
    ZeroMemory(api, sizeof(*api));

    api->preconfig_init_isolated = (FnPyPreConfig_InitIsolatedConfig)GetProcAddress(h_python, "PyPreConfig_InitIsolatedConfig");
    api->pre_initialize = (FnPy_PreInitialize)GetProcAddress(h_python, "Py_PreInitialize");
    api->init_isolated = (FnPyConfig_InitIsolatedConfig)GetProcAddress(h_python, "PyConfig_InitIsolatedConfig");
    api->set_string = (FnPyConfig_SetString)GetProcAddress(h_python, "PyConfig_SetString");
    api->set_argv = (FnPyConfig_SetArgv)GetProcAddress(h_python, "PyConfig_SetArgv");
    api->clear = (FnPyConfig_Clear)GetProcAddress(h_python, "PyConfig_Clear");
    api->list_append = (FnPyWideStringList_Append)GetProcAddress(h_python, "PyWideStringList_Append");
    api->status_exception = (FnPyStatus_Exception)GetProcAddress(h_python, "PyStatus_Exception");
    api->status_is_exit = (FnPyStatus_IsExit)GetProcAddress(h_python, "PyStatus_IsExit");
    api->initialize_from_config = (FnPy_InitializeFromConfig)GetProcAddress(h_python, "Py_InitializeFromConfig");
    api->run_main = (FnPy_RunMain)GetProcAddress(h_python, "Py_RunMain");

    return api->preconfig_init_isolated != NULL &&
           api->pre_initialize != NULL &&
           api->init_isolated != NULL &&
           api->set_string != NULL &&
           api->set_argv != NULL &&
           api->clear != NULL &&
           api->list_append != NULL &&
           api->status_exception != NULL &&
           api->status_is_exit != NULL &&
           api->initialize_from_config != NULL &&
           api->run_main != NULL;
}

static int run_embedded_python(
    const ProtectedPaths *paths,
    const LaunchArgs *args,
    const PythonApi *api)
{
    PyPreConfig precfg;
    PyConfig cfg;
    PyStatus status;
    wchar_t *py_argv[7];
    int rc = MYTUNNEL_EXIT_PYTHON_INIT_FAILED;

    /*
     * Establish isolated preinitialization explicitly BEFORE any PyConfig_*
     * call can trigger implicit preinitialization.
     */
    api->preconfig_init_isolated(&precfg);
    precfg.isolated = 1;
    precfg.use_environment = 0;
    precfg.dev_mode = 0;
    status = api->pre_initialize(&precfg);
    if (api->status_exception(status)) {
        if (api->status_is_exit(status)) {
            return status.exitcode;
        }
        write_error("Py_PreInitialize failed.");
        return MYTUNNEL_EXIT_PYTHON_INIT_FAILED;
    }

    api->init_isolated(&cfg);

    /* Explicitly enforce complete runtime isolation (no env, site, user site, or bytecode writes). */
    cfg.isolated = 1;
    cfg.use_environment = 0;
    cfg.user_site_directory = 0;
    cfg.site_import = 0;
    cfg.safe_path = 1;
    cfg.parse_argv = 0; /* Caller args never parsed as Python options (-c, -m, -X, etc.). */
    cfg.write_bytecode = 0;
    cfg.configure_c_stdio = 1;
    cfg.use_frozen_modules = 1;
    cfg.pathconfig_warnings = 1;
    cfg.module_search_paths_set = 1;

    /*
     * Construct sys.argv strictly from validated values for elevated_helper.py
     * argparse, and call PyConfig_SetArgv() BEFORE PyConfig_SetString() /
     * PyWideStringList_Append() per CPython 3.13 configuration ordering guidance.
     */
    py_argv[0] = (wchar_t *)paths->helper_py;
    py_argv[1] = (wchar_t *)L"--action";
    py_argv[2] = (wchar_t *)args->action;
    py_argv[3] = (wchar_t *)L"--pipe";
    py_argv[4] = (wchar_t *)args->pipe;
    py_argv[5] = (wchar_t *)L"--gui-pid";
    py_argv[6] = (wchar_t *)args->gui_pid_str;

    status = api->set_argv(&cfg, (Py_ssize_t)7, py_argv);
    if (api->status_exception(status)) {
        write_error("Failed setting sanitized Python sys.argv.");
        rc = MYTUNNEL_EXIT_PYTHON_CONFIG_FAILED;
        goto cleanup;
    }

    status = api->set_string(&cfg, &cfg.program_name, paths->launcher_exe);
    if (api->status_exception(status)) {
        write_error("Failed setting Python program_name.");
        rc = MYTUNNEL_EXIT_PYTHON_CONFIG_FAILED;
        goto cleanup;
    }

    status = api->set_string(&cfg, &cfg.home, paths->runtime_dir);
    if (api->status_exception(status)) {
        write_error("Failed setting Python home directory.");
        rc = MYTUNNEL_EXIT_PYTHON_CONFIG_FAILED;
        goto cleanup;
    }

    /* Pin sys.path identically to runtime_py\python313._pth (zip, runtime_py, DLLs). */
    status = api->list_append(&cfg.module_search_paths, paths->stdlib_zip);
    if (api->status_exception(status)) {
        write_error("Failed appending stdlib zip to module_search_paths.");
        rc = MYTUNNEL_EXIT_PYTHON_CONFIG_FAILED;
        goto cleanup;
    }
    status = api->list_append(&cfg.module_search_paths, paths->runtime_dir);
    if (api->status_exception(status)) {
        write_error("Failed appending runtime_py to module_search_paths.");
        rc = MYTUNNEL_EXIT_PYTHON_CONFIG_FAILED;
        goto cleanup;
    }
    status = api->list_append(&cfg.module_search_paths, paths->dlls_dir);
    if (api->status_exception(status)) {
        write_error("Failed appending runtime_py\\DLLs to module_search_paths.");
        rc = MYTUNNEL_EXIT_PYTHON_CONFIG_FAILED;
        goto cleanup;
    }

    /* Isolated config sets parse_argv=0, so run_filename MUST be set explicitly. */
    status = api->set_string(&cfg, &cfg.run_filename, paths->helper_py);
    if (api->status_exception(status)) {
        write_error("Failed setting protected helper run_filename.");
        rc = MYTUNNEL_EXIT_PYTHON_CONFIG_FAILED;
        goto cleanup;
    }

    status = api->initialize_from_config(&cfg);
    if (api->status_exception(status)) {
        if (api->status_is_exit(status)) {
            rc = status.exitcode;
        } else {
            write_error("Py_InitializeFromConfig failed.");
            rc = MYTUNNEL_EXIT_PYTHON_INIT_FAILED;
        }
        goto cleanup;
    }

    api->clear(&cfg);
    /*
     * Py_RunMain() executes cfg.run_filename (mytunnel_helper.py), finalizes
     * the interpreter via Py_FinalizeEx(), and returns the process exit code.
     * Note: elevated_helper.py may terminate via os._exit(EXIT_UNRESOLVED_IPC_IO)
     * when pending overlapped I/O cannot be confirmed cancelled.
     */
    return api->run_main();

cleanup:
    api->clear(&cfg);
    return rc;
}

static bool open_validate_and_retain_extra_dlls(
    const wchar_t *dlls_dir,
    HANDLE *extra_handles,
    size_t extra_cap,
    size_t *out_count)
{
    wchar_t pattern[MAX_LAUNCHER_PATH_CHARS];
    WIN32_FIND_DATAW ffd;
    HANDLE hfind = INVALID_HANDLE_VALUE;
    size_t seen = 0;
    size_t count = 0;
    bool ok = false;

    if (dlls_dir == NULL || extra_handles == NULL || out_count == NULL) {
        return false;
    }
    *out_count = 0;

    if (!join_path_checked(pattern, MAX_LAUNCHER_PATH_CHARS, dlls_dir, L"*")) {
        return false;
    }

    ZeroMemory(&ffd, sizeof(ffd));
    hfind = FindFirstFileExW(
        pattern,
        FindExInfoBasic,
        &ffd,
        FindExSearchNameMatch,
        NULL,
        0);
    if (hfind == INVALID_HANDLE_VALUE) {
        return false;
    }

    for (;;) {
        const wchar_t *name = ffd.cFileName;
        if (wcscmp(name, L".") != 0 && wcscmp(name, L"..") != 0) {
            bool is_dir = (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            bool is_reparse = (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            const wchar_t *dot = NULL;

            seen++;
            if (seen > MAX_DIR_ENTRIES || is_dir || is_reparse) {
                goto cleanup;
            }
            dot = wcsrchr(name, L'.');
            if (dot == NULL || dot == name || (!equals_ci(dot, L".dll") && !equals_ci(dot, L".pyd"))) {
                goto cleanup;
            }
            /* _ctypes.pyd and libffi-8.dll are already opened and validated directly. */
            if (!equals_ci(name, L"_ctypes.pyd") && !equals_ci(name, L"libffi-8.dll")) {
                wchar_t full_path[MAX_LAUNCHER_PATH_CHARS];
                HANDLE h_extra = INVALID_HANDLE_VALUE;

                if (count >= extra_cap) {
                    goto cleanup;
                }
                if (!join_path_checked(full_path, MAX_LAUNCHER_PATH_CHARS, dlls_dir, name)) {
                    goto cleanup;
                }
                if (!open_validated_object(full_path, false, GENERIC_READ, FILE_SHARE_READ, &h_extra)) {
                    goto cleanup;
                }
                if (!verify_protected_file_acl_handle(h_extra) || !verify_pe64_dll_handle(h_extra)) {
                    close_handle_if_valid(&h_extra);
                    goto cleanup;
                }
                extra_handles[count++] = h_extra;
            }
        }

        if (!FindNextFileW(hfind, &ffd)) {
            if (GetLastError() == ERROR_NO_MORE_FILES) {
                ok = true;
            }
            break;
        }
    }

cleanup:
    (void)FindClose(hfind);
    *out_count = count;
    return ok;
}

#ifndef MYTUNNEL_TEST_NO_WMAIN
int wmain(int argc, wchar_t **argv)
{
    static const wchar_t * const kAllowedRootFiles[] = {
        L"mytunnel_launcher.exe",
        L"mytunnel_helper.py",
        L"install_manifest.json",
    };
    static const wchar_t * const kAllowedRootDirs[] = {
        L"runtime_py",
    };
    static const wchar_t * const kAllowedRuntimeFiles[] = {
        L"python.exe",
        L"python313.dll",
        L"python313.zip",
        L"python313._pth",
        L"vcruntime140.dll",
        L"vcruntime140_1.dll",
    };
    static const wchar_t * const kAllowedRuntimeDirs[] = {
        L"DLLs",
    };
    /*
     * Mandatory binaries inside runtime_py\DLLs\. Additional .dll/.pyd files
     * are accepted here because the official Python 3.13 embeddable ZIP may
     * ship extra stdlib extensions (e.g., _hashlib.pyd, libcrypto-3.dll,
     * _socket.pyd); every extra .dll/.pyd is independently opened, handle-
     * validated, ACL-validated, PE64-validated, and retained with FILE_SHARE_READ.
     * Pre-launch install_manifest.json verification in elevation_bridge.py and
     * install_protected_helper.ps1 constrains the exact file set and SHA-256 hashes.
     */
    static const wchar_t * const kAllowedDllsFiles[] = {
        L"_ctypes.pyd",
        L"libffi-8.dll",
    };

    LaunchArgs args;
    ProtectedPaths paths;
    PythonApi py_api;
    HANDLE h_install_dir = INVALID_HANDLE_VALUE;
    HANDLE h_runtime_dir = INVALID_HANDLE_VALUE;
    HANDLE h_dlls_dir = INVALID_HANDLE_VALUE;
    HANDLE h_launcher_self = INVALID_HANDLE_VALUE;
    HANDLE h_manifest = INVALID_HANDLE_VALUE;
    HANDLE h_helper = INVALID_HANDLE_VALUE;
    HANDLE h_pth = INVALID_HANDLE_VALUE;
    HANDLE h_stdlib = INVALID_HANDLE_VALUE;
    HANDLE h_python_exe = INVALID_HANDLE_VALUE;
    HANDLE h_vc140 = INVALID_HANDLE_VALUE;
    HANDLE h_vc140_1 = INVALID_HANDLE_VALUE;
    HANDLE h_py_dll = INVALID_HANDLE_VALUE;
    HANDLE h_libffi = INVALID_HANDLE_VALUE;
    HANDLE h_ctypes = INVALID_HANDLE_VALUE;
    HANDLE extra_dll_handles[MAX_DIR_ENTRIES];
    size_t extra_dll_count = 0;
    size_t k = 0;
    HMODULE h_mod_vc140 = NULL;
    HMODULE h_mod_vc140_1 = NULL;
    HMODULE h_mod_python = NULL;
    HMODULE h_mod_libffi = NULL;
    int exit_code = MYTUNNEL_EXIT_PATH_VALIDATION;
    const DWORD strict_load_flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32;

    for (k = 0; k < MAX_DIR_ENTRIES; k++) {
        extra_dll_handles[k] = INVALID_HANDLE_VALUE;
    }

    /*
     * 1. Harden DLL search paths IMMEDIATELY on entry, before any dynamic
     *    LoadLibraryExW() call or Python initialization.
     *    SetDllDirectoryW(L"") additionally clears the current working
     *    directory from any legacy fallback search path.
     */
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)) {
        write_error("SetDefaultDllDirectories failed; aborting.");
        return MYTUNNEL_EXIT_DLL_HARDENING_FAILED;
    }
    if (!SetDllDirectoryW(L"")) {
        write_error("SetDllDirectoryW(L\"\") failed; aborting.");
        return MYTUNNEL_EXIT_DLL_HARDENING_FAILED;
    }

    /* 2. Validate strict CLI allowlist (no paths, no interpreter flags, exact pipe tokens). */
    if (!parse_strict_args(argc, argv, &args)) {
        write_error("Rejected invalid launcher command-line arguments.");
        return MYTUNNEL_EXIT_INVALID_CLI;
    }

    /* 3. Resolve Program Files via SHGetKnownFolderPath and verify own path. */
    if (!derive_and_validate_paths(&paths)) {
        write_error("Launcher path validation against Program Files failed.");
        return MYTUNNEL_EXIT_PATH_VALIDATION;
    }

    /* 4. Open and verify protected installation directories (non-reparse, owner, protected DACL). */
    if (!open_validated_object(paths.install_root, true, READ_CONTROL | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, &h_install_dir) ||
        !open_validated_object(paths.runtime_dir, true, READ_CONTROL | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, &h_runtime_dir) ||
        !open_validated_object(paths.dlls_dir, true, READ_CONTROL | FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, &h_dlls_dir)) {
        write_error("Protected installation directory validation failed.");
        exit_code = MYTUNNEL_EXIT_PATH_VALIDATION;
        goto cleanup_handles;
    }

    if (!verify_protected_directory_acl_handle(h_install_dir) ||
        !verify_protected_directory_acl_handle(h_runtime_dir) ||
        !verify_protected_directory_acl_handle(h_dlls_dir)) {
        write_error("Protected installation directory ACL verification failed.");
        exit_code = MYTUNNEL_EXIT_ACL_VALIDATION;
        goto cleanup_handles;
    }

    /* 5. Reject unexpected extra files, subdirectories, or reparse entries. */
    if (!verify_exact_directory_entries(
            paths.install_root,
            kAllowedRootFiles,
            sizeof(kAllowedRootFiles) / sizeof(kAllowedRootFiles[0]),
            kAllowedRootDirs,
            sizeof(kAllowedRootDirs) / sizeof(kAllowedRootDirs[0]),
            false) ||
        !verify_exact_directory_entries(
            paths.runtime_dir,
            kAllowedRuntimeFiles,
            sizeof(kAllowedRuntimeFiles) / sizeof(kAllowedRuntimeFiles[0]),
            kAllowedRuntimeDirs,
            sizeof(kAllowedRuntimeDirs) / sizeof(kAllowedRuntimeDirs[0]),
            false) ||
        !verify_exact_directory_entries(
            paths.dlls_dir,
            kAllowedDllsFiles,
            sizeof(kAllowedDllsFiles) / sizeof(kAllowedDllsFiles[0]),
            NULL,
            0,
            true)) {
        write_error("Unexpected or unsafe entry detected in protected installation layout.");
        exit_code = MYTUNNEL_EXIT_LAYOUT_VALIDATION;
        goto cleanup_handles;
    }

    /* 6. Validate launcher, manifest, helper script, isolated _pth file, stdlib zip, and runtime DLL handles (FILE_SHARE_READ locks against replacement). */
    if (!open_validated_object(paths.launcher_exe, false, READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, &h_launcher_self) ||
        !open_validated_object(paths.manifest_json, false, READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ, &h_manifest) ||
        !open_validated_object(paths.helper_py, false, GENERIC_READ, FILE_SHARE_READ, &h_helper) ||
        !open_validated_object(paths.pth_file, false, GENERIC_READ, FILE_SHARE_READ, &h_pth) ||
        !open_validated_object(paths.stdlib_zip, false, GENERIC_READ, FILE_SHARE_READ, &h_stdlib) ||
        !open_validated_object(paths.python_exe, false, GENERIC_READ, FILE_SHARE_READ, &h_python_exe) ||
        !open_validated_object(paths.vcruntime140, false, GENERIC_READ, FILE_SHARE_READ, &h_vc140) ||
        !open_validated_object(paths.vcruntime140_1, false, GENERIC_READ, FILE_SHARE_READ, &h_vc140_1) ||
        !open_validated_object(paths.python_dll, false, GENERIC_READ, FILE_SHARE_READ, &h_py_dll) ||
        !open_validated_object(paths.libffi_dll, false, GENERIC_READ, FILE_SHARE_READ, &h_libffi) ||
        !open_validated_object(paths.ctypes_pyd, false, GENERIC_READ, FILE_SHARE_READ, &h_ctypes)) {
        write_error("Required protected helper or runtime file failed handle validation.");
        exit_code = MYTUNNEL_EXIT_PATH_VALIDATION;
        goto cleanup_handles;
    }

    /* 6b. Independently inspect owner and DACL on every already-open file handle (do not assume parent inheritance). */
    if (!verify_protected_file_acl_handle(h_launcher_self) ||
        !verify_protected_file_acl_handle(h_manifest) ||
        !verify_protected_file_acl_handle(h_helper) ||
        !verify_protected_file_acl_handle(h_pth) ||
        !verify_protected_file_acl_handle(h_stdlib) ||
        !verify_protected_file_acl_handle(h_python_exe) ||
        !verify_protected_file_acl_handle(h_vc140) ||
        !verify_protected_file_acl_handle(h_vc140_1) ||
        !verify_protected_file_acl_handle(h_py_dll) ||
        !verify_protected_file_acl_handle(h_libffi) ||
        !verify_protected_file_acl_handle(h_ctypes)) {
        write_error("Protected file owner/DACL verification failed.");
        exit_code = MYTUNNEL_EXIT_ACL_VALIDATION;
        goto cleanup_handles;
    }

    /* 6c. Open, ACL-validate, PE64-validate, and retain all additional .dll/.pyd files under runtime_py\DLLs\. */
    if (!open_validate_and_retain_extra_dlls(
            paths.dlls_dir,
            extra_dll_handles,
            MAX_DIR_ENTRIES,
            &extra_dll_count)) {
        write_error("Additional runtime_py\\DLLs binary failed handle, ACL, or PE64 validation.");
        exit_code = MYTUNNEL_EXIT_ACL_VALIDATION;
        goto cleanup_handles;
    }

    {
        LARGE_INTEGER zip_size;
        if (!GetFileSizeEx(h_stdlib, &zip_size) || zip_size.QuadPart <= 0) {
            write_error("runtime_py\\python313.zip is empty or unreadable.");
            exit_code = MYTUNNEL_EXIT_LAYOUT_VALIDATION;
            goto cleanup_handles;
        }
    }

    if (!verify_pth_file_handle(h_pth)) {
        write_error("runtime_py\\python313._pth failed exact isolation check.");
        exit_code = MYTUNNEL_EXIT_LAYOUT_VALIDATION;
        goto cleanup_handles;
    }

    /* 7. Verify AMD64 PE32+ DLL headers before mapping any runtime library. */
    if (!verify_pe64_dll_handle(h_vc140) ||
        !verify_pe64_dll_handle(h_vc140_1) ||
        !verify_pe64_dll_handle(h_py_dll) ||
        !verify_pe64_dll_handle(h_libffi) ||
        !verify_pe64_dll_handle(h_ctypes)) {
        write_error("Protected runtime binary failed AMD64 PE32+ verification.");
        exit_code = MYTUNNEL_EXIT_PE_VALIDATION;
        goto cleanup_handles;
    }

    /*
     * 8. Preload runtime DLL dependencies explicitly in dependency order with
     *    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32.
     *    Because vcruntime140.dll, vcruntime140_1.dll, python313.dll, and
     *    libffi-8.dll are preloaded by verified full path before Python runs,
     *    LOAD_LIBRARY_SEARCH_USER_DIRS and AddDllDirectory() are NOT enabled.
     *    The FILE_SHARE_READ-only handles stay open across LoadLibraryExW() to
     *    prevent file replacement between validation and image mapping.
     */
    h_mod_vc140 = LoadLibraryExW(paths.vcruntime140, NULL, strict_load_flags);
    if (h_mod_vc140 == NULL) {
        write_error("Failed loading protected vcruntime140.dll.");
        exit_code = MYTUNNEL_EXIT_DLL_LOAD_FAILED;
        goto cleanup_handles;
    }
    h_mod_vc140_1 = LoadLibraryExW(paths.vcruntime140_1, NULL, strict_load_flags);
    if (h_mod_vc140_1 == NULL) {
        write_error("Failed loading protected vcruntime140_1.dll.");
        exit_code = MYTUNNEL_EXIT_DLL_LOAD_FAILED;
        goto cleanup_handles;
    }
    h_mod_python = LoadLibraryExW(paths.python_dll, NULL, strict_load_flags);
    if (h_mod_python == NULL) {
        write_error("Failed loading protected python313.dll.");
        exit_code = MYTUNNEL_EXIT_DLL_LOAD_FAILED;
        goto cleanup_handles;
    }
    h_mod_libffi = LoadLibraryExW(paths.libffi_dll, NULL, strict_load_flags);
    if (h_mod_libffi == NULL) {
        write_error("Failed loading protected DLLs\\libffi-8.dll.");
        exit_code = MYTUNNEL_EXIT_DLL_LOAD_FAILED;
        goto cleanup_handles;
    }

    /*
     * Release pre-load handles ONLY for DLLs already mapped into memory by
     * LoadLibraryExW() (the OS image section keeps them pinned). Retain
     * FILE_SHARE_READ handles for mytunnel_helper.py, python313.zip,
     * python313._pth, python.exe, _ctypes.pyd (loaded lazily on `import ctypes`),
     * and the three protected directories through Py_RunMain() so none can be
     * replaced, renamed, or deleted while Python reads or imports them.
     */
    close_handle_if_valid(&h_libffi);
    close_handle_if_valid(&h_py_dll);
    close_handle_if_valid(&h_vc140_1);
    close_handle_if_valid(&h_vc140);

    /* 9. Resolve Python 3.13 embedding API dynamically (fail closed if any export is missing). */
    if (!load_python_api(h_mod_python, &py_api)) {
        write_error("Required Python 3.13 embedding export missing from python313.dll.");
        exit_code = MYTUNNEL_EXIT_PROC_LOOKUP_FAILED;
        goto cleanup_handles;
    }

    /*
     * 10. Invoke mytunnel_helper.py in-process. Loaded runtime DLL modules are
     *     intentionally not FreeLibrary()'d after Py_RunMain() so interpreter
     *     extension teardown and process exit run safely. All retained file
     *     and directory handles are closed below only after Py_RunMain() returns
     *     (on os._exit(), the kernel reclaims all handles on process termination).
     */
    (void)h_mod_vc140;
    (void)h_mod_vc140_1;
    (void)h_mod_libffi;
    exit_code = run_embedded_python(&paths, &args, &py_api);

cleanup_handles:
    for (k = 0; k < extra_dll_count; k++) {
        close_handle_if_valid(&extra_dll_handles[k]);
    }
    close_handle_if_valid(&h_ctypes);
    close_handle_if_valid(&h_libffi);
    close_handle_if_valid(&h_py_dll);
    close_handle_if_valid(&h_vc140_1);
    close_handle_if_valid(&h_vc140);
    close_handle_if_valid(&h_python_exe);
    close_handle_if_valid(&h_stdlib);
    close_handle_if_valid(&h_pth);
    close_handle_if_valid(&h_helper);
    close_handle_if_valid(&h_manifest);
    close_handle_if_valid(&h_launcher_self);
    close_handle_if_valid(&h_dlls_dir);
    close_handle_if_valid(&h_runtime_dir);
    close_handle_if_valid(&h_install_dir);
    return exit_code;
}
#endif /* !MYTUNNEL_TEST_NO_WMAIN */
