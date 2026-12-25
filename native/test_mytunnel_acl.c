/*
 * test_mytunnel_acl.c - Focused Windows-native ACL validation test harness
 *
 * STATUS: SOURCE PREPARED ONLY - NOT COMPILED OR EXECUTED ON THIS HOST
 * (no C/C++ compiler or Windows SDK is installed here).
 *
 * Build on a future VS 2022 x64 Native Tools Command Prompt:
 *   cl.exe /nologo /std:c17 /W4 /WX /O2 /MT /GS /sdl /utf-8 ^
 *       /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN ^
 *       /I"C:\path\to\Python313\include" ^
 *       native\test_mytunnel_acl.c ^
 *       /link /SUBSYSTEM:CONSOLE /MACHINE:X64 /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT ^
 *       /NODEFAULTLIB:python313.lib /NODEFAULTLIB:python3.lib ^
 *       kernel32.lib shell32.lib ole32.lib advapi32.lib uuid.lib ^
 *       /OUT:native\build\x64\test_mytunnel_acl.exe
 *
 * Executes purely in-memory against synthetic Win32 SECURITY_DESCRIPTORs and a
 * stubbed GetSecurityInfo callback; does NOT touch Program Files, ProgramData,
 * WireGuard, or any Windows service/network configuration.
 */

/* Single authoritative definition (do not also pass /DMYTUNNEL_TEST_NO_WMAIN). */
#define MYTUNNEL_TEST_NO_WMAIN

/* Suppress C4505 solely for non-ACL static helpers inside mytunnel_launcher.c
 * that are intentionally unreferenced when compiling this ACL-only harness. */
#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable: 4505)
#endif
#include "mytunnel_launcher.c"
#ifdef _MSC_VER
#pragma warning(pop)
#endif

typedef struct AceSpec {
    WELL_KNOWN_SID_TYPE sid_type;
    BYTE                flags;
    DWORD               mask;
    BYTE                ace_type; /* ACCESS_ALLOWED_ACE_TYPE or ACCESS_DENIED_ACE_TYPE */
} AceSpec;

typedef struct StubSdState {
    DWORD                ret_code;
    PSECURITY_DESCRIPTOR sd;
    PSID                 owner_sid;
    PACL                 dacl;
} StubSdState;

static StubSdState g_stub = { 0 };

static DWORD WINAPI stub_get_security_info(
    HANDLE handle,
    SE_OBJECT_TYPE ObjectType,
    SECURITY_INFORMATION SecurityInfo,
    PSID *ppsidOwner,
    PSID *ppsidGroup,
    PACL *ppDacl,
    PACL *ppSacl,
    PSECURITY_DESCRIPTOR *ppSecurityDescriptor)
{
    (void)handle;
    (void)ObjectType;
    (void)SecurityInfo;
    if (ppSecurityDescriptor != NULL) {
        *ppSecurityDescriptor = NULL;
    }
    if (ppsidGroup != NULL) {
        *ppsidGroup = NULL;
    }
    if (ppSacl != NULL) {
        *ppSacl = NULL;
    }
    if (g_stub.ret_code != ERROR_SUCCESS) {
        return g_stub.ret_code;
    }
    if (ppsidOwner != NULL) {
        *ppsidOwner = g_stub.owner_sid;
    }
    if (ppDacl != NULL) {
        *ppDacl = g_stub.dacl;
    }
    if (ppSecurityDescriptor != NULL) {
        *ppSecurityDescriptor = g_stub.sd;
    }
    return ERROR_SUCCESS;
}

static bool build_test_sd(
    WELL_KNOWN_SID_TYPE owner_type,
    bool dacl_present,
    bool null_dacl,
    bool dacl_protected,
    const AceSpec *specs,
    size_t spec_count,
    PSECURITY_DESCRIPTOR *out_sd,
    PSID *out_owner,
    PACL *out_dacl)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    uint8_t *owner_buf = NULL;
    DWORD owner_sz = SECURITY_MAX_SID_SIZE;
    PACL acl = NULL;
    DWORD acl_sz = (DWORD)sizeof(ACL) + 2048u;
    size_t i = 0;

    *out_sd = NULL;
    *out_owner = NULL;
    *out_dacl = NULL;

    sd = (PSECURITY_DESCRIPTOR)LocalAlloc(LPTR, SECURITY_DESCRIPTOR_MIN_LENGTH);
    owner_buf = (uint8_t *)LocalAlloc(LPTR, SECURITY_MAX_SID_SIZE);
    if (sd == NULL || owner_buf == NULL) {
        goto fail;
    }
    if (!InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION)) {
        goto fail;
    }
    if (!CreateWellKnownSid(owner_type, NULL, (PSID)owner_buf, &owner_sz)) {
        goto fail;
    }
    if (!SetSecurityDescriptorOwner(sd, (PSID)owner_buf, FALSE)) {
        goto fail;
    }
    if (dacl_protected) {
        if (!SetSecurityDescriptorControl(sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
            goto fail;
        }
    }
    if (dacl_present && !null_dacl) {
        acl = (PACL)LocalAlloc(LPTR, acl_sz);
        if (acl == NULL || !InitializeAcl(acl, acl_sz, ACL_REVISION)) {
            goto fail;
        }
        for (i = 0; i < spec_count; i++) {
            uint8_t sid_buf[SECURITY_MAX_SID_SIZE];
            DWORD sid_sz = sizeof(sid_buf);
            DWORD ace_sz = 0;
            uint8_t ace_raw[sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE];
            ACCESS_ALLOWED_ACE *ace = (ACCESS_ALLOWED_ACE *)ace_raw;

            if (!CreateWellKnownSid(specs[i].sid_type, NULL, (PSID)sid_buf, &sid_sz)) {
                goto fail;
            }
            ace_sz = (DWORD)(offsetof(ACCESS_ALLOWED_ACE, SidStart) + sid_sz);
            if (ace_sz > sizeof(ace_raw)) {
                goto fail;
            }
            ZeroMemory(ace_raw, ace_sz);
            ace->Header.AceType = specs[i].ace_type;
            ace->Header.AceFlags = specs[i].flags;
            ace->Header.AceSize = (WORD)ace_sz;
            ace->Mask = specs[i].mask;
            if (!CopySid(sid_sz, (PSID)&ace->SidStart, (PSID)sid_buf)) {
                goto fail;
            }
            if (!AddAce(acl, ACL_REVISION, MAXDWORD, ace_raw, ace_sz)) {
                goto fail;
            }
        }
        if (!SetSecurityDescriptorDacl(sd, TRUE, acl, FALSE)) {
            goto fail;
        }
    } else if (dacl_present && null_dacl) {
        if (!SetSecurityDescriptorDacl(sd, TRUE, NULL, FALSE)) {
            goto fail;
        }
    }

    *out_sd = sd;
    *out_owner = (PSID)owner_buf;
    *out_dacl = acl;
    return true;

fail:
    if (acl != NULL) {
        (void)LocalFree(acl);
    }
    if (owner_buf != NULL) {
        (void)LocalFree(owner_buf);
    }
    if (sd != NULL) {
        (void)LocalFree(sd);
    }
    return false;
}

static bool run_case(
    const char *name,
    AclProfile profile,
    bool expected,
    WELL_KNOWN_SID_TYPE owner_type,
    bool dacl_present,
    bool null_dacl,
    bool dacl_protected,
    const AceSpec *specs,
    size_t spec_count,
    DWORD api_ret_code)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID owner = NULL;
    PACL dacl = NULL;
    bool actual = false;
    HANDLE fake_handle = (HANDLE)(uintptr_t)0x1234;

    ZeroMemory(&g_stub, sizeof(g_stub));
    g_stub.ret_code = api_ret_code;

    if (api_ret_code == ERROR_SUCCESS) {
        if (!build_test_sd(owner_type, dacl_present, null_dacl, dacl_protected, specs, spec_count, &sd, &owner, &dacl)) {
            (void)fprintf(stderr, "[SETUP FAIL] %s\n", name);
            return false;
        }
        g_stub.sd = sd;
        g_stub.owner_sid = owner;
        g_stub.dacl = dacl;
    }

    /* verify_acl_handle_with_getter frees g_stub.sd on ERROR_SUCCESS. */
    actual = verify_acl_handle_with_getter(fake_handle, profile, stub_get_security_info);

    if (dacl != NULL) {
        (void)LocalFree(dacl);
    }
    if (owner != NULL) {
        (void)LocalFree(owner);
    }

    if (actual != expected) {
        (void)fprintf(stderr, "[FAIL] %s: expected=%d actual=%d\n", name, expected ? 1 : 0, actual ? 1 : 0);
        return false;
    }
    (void)printf("[PASS] %s\n", name);
    return true;
}

int wmain(void)
{
    int failed = 0;

    /* --- File ACL regression cases --- */
    {
        const AceSpec safe_inherited[] = {
            { WinLocalSystemSid,           INHERITED_ACE, FILE_ALL_ACCESS,        ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE, FILE_ALL_ACCESS,        ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinUsersSid,          INHERITED_ACE, EXPECTED_USERS_RX_MASK, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec safe_explicit[] = {
            { WinLocalSystemSid,           0, FILE_ALL_ACCESS,        ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, 0, FILE_ALL_ACCESS,        ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec user_write[] = {
            { WinLocalSystemSid,           INHERITED_ACE, FILE_ALL_ACCESS,                          ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE, FILE_ALL_ACCESS,                          ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinUsersSid,          0,             EXPECTED_USERS_RX_MASK | FILE_WRITE_DATA, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec user_append[] = {
            { WinLocalSystemSid,           INHERITED_ACE, FILE_ALL_ACCESS,                           ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE, FILE_ALL_ACCESS,                           ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinUsersSid,          0,             EXPECTED_USERS_RX_MASK | FILE_APPEND_DATA, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec user_write_ea[] = {
            { WinLocalSystemSid,           INHERITED_ACE, FILE_ALL_ACCESS,                        ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE, FILE_ALL_ACCESS,                        ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinUsersSid,          0,             EXPECTED_USERS_RX_MASK | FILE_WRITE_EA, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec user_delete[] = {
            { WinLocalSystemSid,           INHERITED_ACE, FILE_ALL_ACCESS,                 ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE, FILE_ALL_ACCESS,                 ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinUsersSid,          0,             EXPECTED_USERS_RX_MASK | DELETE, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec user_delete_child[] = {
            { WinLocalSystemSid,           INHERITED_ACE, FILE_ALL_ACCESS,                            ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE, FILE_ALL_ACCESS,                            ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinUsersSid,          0,             EXPECTED_USERS_RX_MASK | FILE_DELETE_CHILD, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec user_write_dac[] = {
            { WinLocalSystemSid,           INHERITED_ACE, FILE_ALL_ACCESS,                    ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE, FILE_ALL_ACCESS,                    ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinUsersSid,          0,             EXPECTED_USERS_RX_MASK | WRITE_DAC, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec user_write_owner[] = {
            { WinLocalSystemSid,           INHERITED_ACE, FILE_ALL_ACCESS,                      ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE, FILE_ALL_ACCESS,                      ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinUsersSid,          0,             EXPECTED_USERS_RX_MASK | WRITE_OWNER, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec user_generic_write[] = {
            { WinLocalSystemSid,           INHERITED_ACE, FILE_ALL_ACCESS,                        ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE, FILE_ALL_ACCESS,                        ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinUsersSid,          0,             EXPECTED_USERS_RX_MASK | GENERIC_WRITE, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec user_generic_all[] = {
            { WinLocalSystemSid,           INHERITED_ACE, FILE_ALL_ACCESS,                      ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE, FILE_ALL_ACCESS,                      ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinUsersSid,          0,             EXPECTED_USERS_RX_MASK | GENERIC_ALL, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec user_write_attr[] = {
            { WinLocalSystemSid,           INHERITED_ACE, FILE_ALL_ACCESS,                                ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE, FILE_ALL_ACCESS,                                ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinUsersSid,          0,             EXPECTED_USERS_RX_MASK | FILE_WRITE_ATTRIBUTES, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec unexpected_world[] = {
            { WinLocalSystemSid,           INHERITED_ACE, FILE_ALL_ACCESS,        ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE, FILE_ALL_ACCESS,        ACCESS_ALLOWED_ACE_TYPE },
            { WinWorldSid,                 0,             EXPECTED_USERS_RX_MASK, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec deny_ace[] = {
            { WinLocalSystemSid,           INHERITED_ACE, FILE_ALL_ACCESS,        ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE, FILE_ALL_ACCESS,        ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinUsersSid,          0,             FILE_WRITE_DATA,        ACCESS_DENIED_ACE_TYPE },
        };
        const AceSpec file_extra_flag[] = {
            { WinLocalSystemSid,           (BYTE)(INHERITED_ACE | OBJECT_INHERIT_ACE), FILE_ALL_ACCESS, ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, INHERITED_ACE,                              FILE_ALL_ACCESS, ACCESS_ALLOWED_ACE_TYPE },
        };

        if (!run_case("file_safe_inherited_with_users_rx", ACL_PROFILE_PROTECTED_FILE, true,  WinBuiltinAdministratorsSid, true, false, false, safe_inherited, 3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_safe_explicit_system_admin",   ACL_PROFILE_PROTECTED_FILE, true,  WinLocalSystemSid,           true, false, true,  safe_explicit,  2, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_user_write",            ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, user_write,     3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_user_append",           ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, user_append,       3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_user_write_ea",         ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, user_write_ea,     3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_user_delete",           ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, user_delete,       3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_user_delete_child",     ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, user_delete_child, 3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_user_write_dac",        ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, user_write_dac,    3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_user_write_owner",      ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, user_write_owner,  3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_user_generic_write",    ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, user_generic_write, 3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_user_generic_all",      ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, user_generic_all,  3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_user_write_attr",       ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, user_write_attr, 3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_unexpected_sid_world",  ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, unexpected_world, 3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_unexpected_owner",      ACL_PROFILE_PROTECTED_FILE, false, WinBuiltinUsersSid,          true, false, false, safe_inherited, 3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_null_dacl",             ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, true,  false, NULL,           0, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_missing_dacl_present",  ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           false, false, false, NULL,          0, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_empty_dacl",            ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, NULL,           0, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_deny_ace",              ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, deny_ace,       3, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_extra_ace_flag",        ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, file_extra_flag, 2, ERROR_SUCCESS)) failed++;
        if (!run_case("file_reject_api_failure",           ACL_PROFILE_PROTECTED_FILE, false, WinLocalSystemSid,           true, false, false, safe_inherited, 3, ERROR_ACCESS_DENIED)) failed++;
    }

    /* --- Directory exact ACE flag regression cases --- */
    {
        const AceSpec dir_exact[] = {
            { WinLocalSystemSid,           REQUIRED_DIR_INHERIT_FLAGS, FILE_ALL_ACCESS,        ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, REQUIRED_DIR_INHERIT_FLAGS, FILE_ALL_ACCESS,        ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinUsersSid,          REQUIRED_DIR_INHERIT_FLAGS, EXPECTED_USERS_RX_MASK, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec dir_extra_bit[] = {
            { WinLocalSystemSid,           (BYTE)(REQUIRED_DIR_INHERIT_FLAGS | 0x40), FILE_ALL_ACCESS, ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, REQUIRED_DIR_INHERIT_FLAGS,                FILE_ALL_ACCESS, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec dir_inherited[] = {
            { WinLocalSystemSid,           (BYTE)(REQUIRED_DIR_INHERIT_FLAGS | INHERITED_ACE), FILE_ALL_ACCESS, ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, REQUIRED_DIR_INHERIT_FLAGS,                         FILE_ALL_ACCESS, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec dir_inherit_only[] = {
            { WinLocalSystemSid,           (BYTE)(REQUIRED_DIR_INHERIT_FLAGS | INHERIT_ONLY_ACE), FILE_ALL_ACCESS, ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, REQUIRED_DIR_INHERIT_FLAGS,                            FILE_ALL_ACCESS, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec dir_no_prop[] = {
            { WinLocalSystemSid,           (BYTE)(REQUIRED_DIR_INHERIT_FLAGS | NO_PROPAGATE_INHERIT_ACE), FILE_ALL_ACCESS, ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, REQUIRED_DIR_INHERIT_FLAGS,                                    FILE_ALL_ACCESS, ACCESS_ALLOWED_ACE_TYPE },
        };
        const AceSpec dir_missing_flags[] = {
            { WinLocalSystemSid,           OBJECT_INHERIT_ACE,         FILE_ALL_ACCESS, ACCESS_ALLOWED_ACE_TYPE },
            { WinBuiltinAdministratorsSid, REQUIRED_DIR_INHERIT_FLAGS, FILE_ALL_ACCESS, ACCESS_ALLOWED_ACE_TYPE },
        };

        if (!run_case("dir_exact_flags_ok",                ACL_PROFILE_PROTECTED_DIR, true,  WinLocalSystemSid, true, false, true,  dir_exact,         3, ERROR_SUCCESS)) failed++;
        if (!run_case("dir_reject_unexpected_extra_flag",  ACL_PROFILE_PROTECTED_DIR, false, WinLocalSystemSid, true, false, true,  dir_extra_bit,     2, ERROR_SUCCESS)) failed++;
        if (!run_case("dir_reject_inherited_ace",          ACL_PROFILE_PROTECTED_DIR, false, WinLocalSystemSid, true, false, true,  dir_inherited,     2, ERROR_SUCCESS)) failed++;
        if (!run_case("dir_reject_inherit_only_ace",       ACL_PROFILE_PROTECTED_DIR, false, WinLocalSystemSid, true, false, true,  dir_inherit_only,  2, ERROR_SUCCESS)) failed++;
        if (!run_case("dir_reject_no_propagate_ace",       ACL_PROFILE_PROTECTED_DIR, false, WinLocalSystemSid, true, false, true,  dir_no_prop,       2, ERROR_SUCCESS)) failed++;
        if (!run_case("dir_reject_missing_inherit_flags",  ACL_PROFILE_PROTECTED_DIR, false, WinLocalSystemSid, true, false, true,  dir_missing_flags, 2, ERROR_SUCCESS)) failed++;
        if (!run_case("dir_reject_unprotected_dacl",       ACL_PROFILE_PROTECTED_DIR, false, WinLocalSystemSid, true, false, false, dir_exact,         3, ERROR_SUCCESS)) failed++;
        if (!run_case("dir_reject_api_failure",            ACL_PROFILE_PROTECTED_DIR, false, WinLocalSystemSid, true, false, true,  dir_exact,         3, ERROR_ACCESS_DENIED)) failed++;
    }

    /* --- Raw ACE/SID/ACL bounds regression cases ---
     * Direct calls exercise validate_acl_header_bounds() and
     * validate_and_extract_ace_sid() against safely over-allocated zeroed
     * buffers (no out-of-bounds reads or UB), because Windows GetAclInformation()
     * and GetAce() may reject some malformed ACLs before the parser runs.
     * The final three cases pass raw malformed ACLs through the full
     * validate_security_descriptor_bytes() path to confirm fail-closed behavior.
     */
    {
        DWORD raw_buf[64]; /* 256-byte DWORD-aligned scratch buffer */
        ACL *acl = (ACL *)raw_buf;
        ACL_SIZE_INFORMATION info;
        uint8_t *ace_ptr = (uint8_t *)raw_buf + sizeof(ACL);
        ACE_HEADER *hdr = (ACE_HEADER *)ace_ptr;
        ACCESS_ALLOWED_ACE *ace = (ACCESS_ALLOWED_ACE *)ace_ptr;
        uint8_t *sid_bytes = ace_ptr + offsetof(ACCESS_ALLOWED_ACE, SidStart);
        const ACCESS_ALLOWED_ACE *out_ace = NULL;
        PSID out_sid = NULL;
        size_t out_sid_len = 0;
        uintptr_t out_next = 0;
        bool ok = false;

        /* Helper macro keeps each case isolated inside the zeroed 256-byte buffer. */
        #define RESET_RAW_ACL(acl_sz, in_use, ace_cnt, ace_sz, sid_rev, sub_cnt) \
            do { \
                ZeroMemory(raw_buf, sizeof(raw_buf)); \
                acl->AclRevision = ACL_REVISION; \
                acl->AclSize = (WORD)(acl_sz); \
                acl->AceCount = (WORD)(ace_cnt); \
                ZeroMemory(&info, sizeof(info)); \
                info.AceCount = (DWORD)(ace_cnt); \
                info.AclBytesInUse = (DWORD)(in_use); \
                info.AclBytesFree = ((acl_sz) >= (in_use)) ? (DWORD)((acl_sz) - (in_use)) : 0u; \
                hdr->AceType = ACCESS_ALLOWED_ACE_TYPE; \
                hdr->AceFlags = INHERITED_ACE; \
                hdr->AceSize = (WORD)(ace_sz); \
                ace->Mask = FILE_ALL_ACCESS; \
                sid_bytes[0] = (uint8_t)(sid_rev); \
                sid_bytes[1] = (uint8_t)(sub_cnt); \
            } while (0)

        #define REPORT_BOUND_CASE(label, actual_val, expected_val) \
            do { \
                if ((actual_val) != (expected_val)) { \
                    (void)fprintf(stderr, "[FAIL] %s: expected=%d actual=%d\n", (label), (expected_val) ? 1 : 0, (actual_val) ? 1 : 0); \
                    failed++; \
                } else { \
                    (void)printf("[PASS] %s\n", (label)); \
                } \
            } while (0)

        /* 1. ACE too short to contain complete 8-byte SID header (sizeof(ACCESS_ALLOWED_ACE) == 12). */
        RESET_RAW_ACL(64u, sizeof(ACL) + 12u, 1u, 12u, SID_REVISION, 0u);
        ok = validate_and_extract_ace_sid(acl, &info, ace_ptr, 0u, ACL_PROFILE_PROTECTED_FILE, &out_ace, &out_sid, &out_sid_len, &out_next);
        REPORT_BOUND_CASE("bounds_ace_too_short_for_sid_header", ok, false);

        /* 2. ACE contains truncated SID (SubAuthorityCount=1 needs 12-byte SID / 20-byte ACE, only 16 provided). */
        RESET_RAW_ACL(64u, sizeof(ACL) + 16u, 1u, 16u, SID_REVISION, 1u);
        ok = validate_and_extract_ace_sid(acl, &info, ace_ptr, 0u, ACL_PROFILE_PROTECTED_FILE, &out_ace, &out_sid, &out_sid_len, &out_next);
        REPORT_BOUND_CASE("bounds_ace_truncated_sid", ok, false);

        /* 3. SID with excessive SubAuthorityCount (> SID_MAX_SUB_AUTHORITIES). */
        RESET_RAW_ACL(128u, sizeof(ACL) + 80u, 1u, 80u, SID_REVISION, (SID_MAX_SUB_AUTHORITIES + 1u));
        ok = validate_and_extract_ace_sid(acl, &info, ace_ptr, 0u, ACL_PROFILE_PROTECTED_FILE, &out_ace, &out_sid, &out_sid_len, &out_next);
        REPORT_BOUND_CASE("bounds_sid_excessive_sub_auth_count", ok, false);

        /* 4. Calculated SID length (16 bytes for SubAuthorityCount=2) exceeds AceSize-8 (12 bytes). */
        RESET_RAW_ACL(64u, sizeof(ACL) + 20u, 1u, 20u, SID_REVISION, 2u);
        ok = validate_and_extract_ace_sid(acl, &info, ace_ptr, 0u, ACL_PROFILE_PROTECTED_FILE, &out_ace, &out_sid, &out_sid_len, &out_next);
        REPORT_BOUND_CASE("bounds_sid_len_exceeds_ace_size", ok, false);

        /* 5. AceSize (20) exceeds remaining AclBytesInUse (16). */
        RESET_RAW_ACL(64u, sizeof(ACL) + 16u, 1u, 20u, SID_REVISION, 0u);
        ok = validate_and_extract_ace_sid(acl, &info, ace_ptr, 0u, ACL_PROFILE_PROTECTED_FILE, &out_ace, &out_sid, &out_sid_len, &out_next);
        REPORT_BOUND_CASE("bounds_ace_size_exceeds_remaining_acl", ok, false);

        /* 6. ACE pointer inside ACL header (before ACL body). */
        RESET_RAW_ACL(64u, sizeof(ACL) + 16u, 1u, 16u, SID_REVISION, 0u);
        ok = validate_and_extract_ace_sid(acl, &info, (const uint8_t *)raw_buf + 4u, 0u, ACL_PROFILE_PROTECTED_FILE, &out_ace, &out_sid, &out_sid_len, &out_next);
        REPORT_BOUND_CASE("bounds_ace_ptr_before_acl_body", ok, false);

        /* 7. ACE pointer at/past AclBytesInUse (still safely inside 256-byte scratch buffer). */
        RESET_RAW_ACL(64u, sizeof(ACL) + 16u, 1u, 16u, SID_REVISION, 0u);
        ok = validate_and_extract_ace_sid(acl, &info, (const uint8_t *)raw_buf + info.AclBytesInUse, 0u, ACL_PROFILE_PROTECTED_FILE, &out_ace, &out_sid, &out_sid_len, &out_next);
        REPORT_BOUND_CASE("bounds_ace_ptr_past_acl_bytes_in_use", ok, false);

        /* 8. AceSize not DWORD-aligned (18 bytes). */
        RESET_RAW_ACL(64u, sizeof(ACL) + 20u, 1u, 18u, SID_REVISION, 0u);
        ok = validate_and_extract_ace_sid(acl, &info, ace_ptr, 0u, ACL_PROFILE_PROTECTED_FILE, &out_ace, &out_sid, &out_sid_len, &out_next);
        REPORT_BOUND_CASE("bounds_ace_size_not_dword_aligned", ok, false);

        /* 9. AclBytesInUse smaller than sizeof(ACL). */
        RESET_RAW_ACL(64u, sizeof(ACL) - 1u, 1u, 16u, SID_REVISION, 0u);
        ok = validate_acl_header_bounds(acl, &info);
        REPORT_BOUND_CASE("bounds_acl_bytes_in_use_too_small", ok, false);

        /* 10. AclBytesInUse larger than dacl->AclSize. */
        RESET_RAW_ACL(64u, 68u, 1u, 16u, SID_REVISION, 0u);
        ok = validate_acl_header_bounds(acl, &info);
        REPORT_BOUND_CASE("bounds_acl_bytes_in_use_exceeds_acl_size", ok, false);

        /* 11. Valid minimal-size SID (SubAuthorityCount=0, 8 bytes) and ACE (16 bytes). */
        RESET_RAW_ACL(64u, sizeof(ACL) + 16u, 1u, 16u, SID_REVISION, 0u);
        ok = validate_and_extract_ace_sid(acl, &info, ace_ptr, 0u, ACL_PROFILE_PROTECTED_FILE, &out_ace, &out_sid, &out_sid_len, &out_next)
             && (out_sid_len == 8u)
             && (out_next == ((uintptr_t)ace_ptr + 16u));
        REPORT_BOUND_CASE("bounds_minimal_valid_sid_and_ace", ok, true);

        /* 12-14. Full validate_security_descriptor_bytes() fail-closed checks on raw malformed ACLs.
         * Note: Windows GetAclInformation()/GetAce() may reject these before reaching
         * validate_and_extract_ace_sid(); in either outcome, the production path fails closed. */
        {
            SECURITY_DESCRIPTOR sd;
            uint8_t owner_buf[SECURITY_MAX_SID_SIZE];
            DWORD owner_sz = sizeof(owner_buf);

            if (!InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
                !CreateWellKnownSid(WinLocalSystemSid, NULL, (PSID)owner_buf, &owner_sz) ||
                !SetSecurityDescriptorOwner(&sd, (PSID)owner_buf, FALSE)) {
                (void)fprintf(stderr, "[SETUP FAIL] raw SD bounds setup\n");
                failed += 3;
            } else {
                RESET_RAW_ACL(64u, sizeof(ACL) + 12u, 1u, 12u, SID_REVISION, 0u);
                (void)SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);
                ok = validate_security_descriptor_bytes(&sd, (PSID)owner_buf, acl, ACL_PROFILE_PROTECTED_FILE);
                REPORT_BOUND_CASE("bounds_end_to_end_sd_short_ace_fails_closed", ok, false);

                RESET_RAW_ACL(64u, sizeof(ACL) + 20u, 1u, 20u, SID_REVISION, 2u);
                (void)SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);
                ok = validate_security_descriptor_bytes(&sd, (PSID)owner_buf, acl, ACL_PROFILE_PROTECTED_FILE);
                REPORT_BOUND_CASE("bounds_end_to_end_sd_truncated_sid_fails_closed", ok, false);

                RESET_RAW_ACL(64u, sizeof(ACL) + 20u, 1u, 18u, SID_REVISION, 0u);
                (void)SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);
                ok = validate_security_descriptor_bytes(&sd, (PSID)owner_buf, acl, ACL_PROFILE_PROTECTED_FILE);
                REPORT_BOUND_CASE("bounds_end_to_end_sd_unaligned_ace_fails_closed", ok, false);
            }
        }

        #undef REPORT_BOUND_CASE
        #undef RESET_RAW_ACL
    }

    if (failed != 0) {
        (void)fprintf(stderr, "%d ACL test(s) failed.\n", failed);
        return 1;
    }
    (void)printf("All 42 ACL validation test cases passed.\n");
    return 0;
}
