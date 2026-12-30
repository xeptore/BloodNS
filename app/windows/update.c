#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "release.h"

#ifdef BLOODNS_RELEASE
#define MAX_EXE (64 * 1024 * 1024)
#define SIGNATURE_SIZE 128
#define DIGEST_SIZE 64
#define DOWNLOAD L"/" BLOODNS_REPO L"/releases/latest/download/"

enum UpdateStatus { IDLE, CHECKING, CHECK_FAILED, DOWNLOAD_FAILED, INSTALL_FAILED };
static volatile LONG update_status;

// Keep the signed metadata and executable together so a partial download is never installed.
typedef struct {
    DWORD length;
    BYTE manifest[160];
    BYTE signature[SIGNATURE_SIZE];
} Release;

static DWORD download(HINTERNET server, const wchar_t *path, BYTE *data, DWORD capacity) {
    HINTERNET request = WinHttpOpenRequest(server, L"GET", path, NULL, WINHTTP_NO_REFERER,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!request) return 0;
    DWORD status = 0, bytes = sizeof status, used = 0;
    if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, NULL, 0, 0, 0) ||
        !WinHttpReceiveResponse(request, NULL) ||
        !WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             NULL, &status, &bytes, NULL) || status != 200) goto done;
    for (;;) {
        BYTE extra;
        DWORD count;
        if (!WinHttpReadData(request, used == capacity ? &extra : data + used,
                             used == capacity ? 1 : capacity - used, &count)) {
            used = 0;
            break;
        }
        if (!count) break;
        if (used == capacity) {
            used = 0;
            break;
        }
        used += count;
    }
done:
    WinHttpCloseHandle(request);
    return used;
}

static BOOL digest(BYTE *bytes, DWORD size, BYTE result[DIGEST_SIZE]) {
    BCRYPT_ALG_HANDLE sha;
    if (BCryptOpenAlgorithmProvider(&sha, BCRYPT_SHA512_ALGORITHM, NULL, 0) < 0) return FALSE;
    NTSTATUS status = BCryptHash(sha, NULL, 0, bytes, size, result, DIGEST_SIZE);
    BCryptCloseAlgorithmProvider(sha, 0);
    return status >= 0;
}

static BOOL verified(BYTE *manifest, DWORD length, BYTE signature[SIGNATURE_SIZE]) {
    BYTE hash[DIGEST_SIZE];
    if (!digest(manifest, length, hash)) return FALSE;
    BCRYPT_ALG_HANDLE algorithm;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_ECDSA_ALGORITHM, NULL, 0) < 0)
        return FALSE;
    wchar_t curve[] = L"brainpoolP512r1";
    BCRYPT_KEY_HANDLE key;
    BOOL valid = FALSE;
    if (BCryptSetProperty(algorithm, BCRYPT_ECC_CURVE_NAME, (BYTE *)curve, sizeof curve, 0) >= 0 &&
        BCryptImportKeyPair(algorithm, NULL, BCRYPT_ECCPUBLIC_BLOB, &key, release_key,
                            sizeof release_key, 0) >= 0) {
        valid = BCryptVerifySignature(key, NULL, hash, sizeof hash, signature, SIGNATURE_SIZE, 0) >= 0;
        BCryptDestroyKey(key);
    }
    BCryptCloseAlgorithmProvider(algorithm, 0);
    return valid;
}

// The signed bytes are exactly "major.minor.patch\n<lowercase SHA-512>\n".
static int compare_version(const char *manifest, DWORD length, BYTE expected[DIGEST_SIZE]) {
    unsigned a, b, c;
    if (sscanf_s(manifest, "%5u.%5u.%5u", &a, &b, &c) != 3 ||
        a > 65535 || b > 65535 || c > 65535) return FALSE;
    char prefix[24];
    int n = snprintf(prefix, sizeof prefix, "%u.%u.%u\n", a, b, c);
    if (n < 0 || length != (DWORD)n + 2 * DIGEST_SIZE + 1 || memcmp(prefix, manifest, n) ||
        manifest[length - 1] != '\n') return FALSE;
    uint64_t version = ((uint64_t)a << 32) | ((uint64_t)b << 16) | c;
    for (int i = 0; i < 2 * DIGEST_SIZE; i++) {
        char ch = manifest[n + i];
        unsigned value;
        if (ch >= '0' && ch <= '9') value = ch - '0';
        else if (ch >= 'a' && ch <= 'f') value = ch - 'a' + 10;
        else return FALSE;
        if (i % 2) expected[i / 2] |= (BYTE)value;
        else expected[i / 2] = (BYTE)(value << 4);
    }
    return version > BLOODNS_VERSION ? 1 : -1;
}

static int verify_release(Release *release, BYTE expected[DIGEST_SIZE]) {
    if (!release->length || release->length >= sizeof release->manifest) return 0;
    release->manifest[release->length] = 0;
    if (!verified(release->manifest, release->length, release->signature)) return 0;
    return compare_version((char *)release->manifest, release->length, expected);
}

static BOOL matches_digest(BYTE *exe, DWORD size, BYTE expected[DIGEST_SIZE]) {
    BYTE actual[DIGEST_SIZE];
    return size && digest(exe, size, actual) && !memcmp(expected, actual, sizeof actual);
}

static BOOL update_paths(wchar_t *path, wchar_t *pending) {
    DWORD length = GetModuleFileNameW(NULL, path, MAX_PATH);
    if (!length || length >= MAX_PATH - 32) return FALSE;
    return swprintf_s(pending, MAX_PATH, L"%ls.pending", path) > 0;
}

static BOOL write_file(HANDLE file, const void *data, DWORD size) {
    DWORD written;
    return WriteFile(file, data, size, &written, NULL) && written == size;
}

static BOOL write_temporary(const wchar_t *path, wchar_t *temporary, const Release *release,
                            BYTE *exe, DWORD size) {
    unsigned long long token;
    if (BCryptGenRandom(NULL, (BYTE *)&token, sizeof token, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        return FALSE;
    if (swprintf_s(temporary, MAX_PATH, L"%ls.%016llx.tmp", path, token) < 0) return FALSE;
    HANDLE file = CreateFileW(temporary, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    BOOL ready = (!release || write_file(file, release, sizeof *release)) &&
                 write_file(file, exe, size) && FlushFileBuffers(file);
    CloseHandle(file);
    if (!ready) DeleteFileW(temporary);
    return ready;
}

static BOOL stage(Release *release, BYTE *exe, DWORD size) {
    wchar_t path[MAX_PATH], pending[MAX_PATH], temporary[MAX_PATH];
    if (!update_paths(path, pending) || !write_temporary(path, temporary, release, exe, size))
        return FALSE;
    if (MoveFileExW(temporary, pending, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        return TRUE;
    DeleteFileW(temporary);
    return FALSE;
}

static BOOL install(const wchar_t *path, BYTE *exe, DWORD size) {
    wchar_t staged[MAX_PATH], backup[MAX_PATH];
    if (!write_temporary(path, staged, NULL, exe, size)) return FALSE;
    swprintf_s(backup, MAX_PATH, L"%ls.previous", path);
    if (!MoveFileExW(path, backup, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(staged);
        return FALSE;
    }
    if (!MoveFileExW(staged, path, MOVEFILE_WRITE_THROUGH)) {
        MoveFileExW(backup, path, MOVEFILE_WRITE_THROUGH);
        DeleteFileW(staged);
        return FALSE;
    }
    // Hold the verified image open without write/delete sharing until CreateProcess returns.
    HANDLE image = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, NULL);
    if (image == INVALID_HANDLE_VALUE) goto rollback;
    BYTE buffer[65536];
    for (DWORD offset = 0; offset < size;) {
        DWORD count = size - offset;
        if (count > sizeof buffer) count = sizeof buffer;
        DWORD read;
        if (!ReadFile(image, buffer, count, &read, NULL) || read != count ||
            memcmp(buffer, exe + offset, count)) {
            CloseHandle(image);
            goto rollback;
        }
        offset += count;
    }
    LARGE_INTEGER file_size;
    if (!GetFileSizeEx(image, &file_size) || file_size.QuadPart != size) {
        CloseHandle(image);
        goto rollback;
    }
    STARTUPINFOW startup = { .cb = sizeof startup };
    PROCESS_INFORMATION child;
    wchar_t command[MAX_PATH + 32];
    swprintf_s(command, MAX_PATH + 32, L"\"%ls\" --updated", path);
    BOOL started = CreateProcessW(path, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child);
    CloseHandle(image);
    if (started) {
        CloseHandle(child.hThread);
        DWORD code = 0;
        BOOL running = WaitForSingleObject(child.hProcess, 1500) == WAIT_TIMEOUT ||
                       (GetExitCodeProcess(child.hProcess, &code) && code == 0);
        CloseHandle(child.hProcess);
        if (running) return TRUE;
    }
rollback:
    MoveFileExW(backup, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    return FALSE;
}

// Only local files are consulted on launch. Recheck the signature and digest after storage.
static BOOL install_pending(void) {
    wchar_t path[MAX_PATH], pending[MAX_PATH];
    if (!update_paths(path, pending)) {
        update_status = INSTALL_FAILED;
        return FALSE;
    }
    HANDLE file = CreateFileW(pending, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        if (GetLastError() != ERROR_FILE_NOT_FOUND) update_status = INSTALL_FAILED;
        return FALSE;
    }
    Release release;
    LARGE_INTEGER length;
    DWORD read;
    BYTE expected[DIGEST_SIZE];
    BYTE *exe = NULL;
    BOOL installed = FALSE;
    int version = 0;
    if (GetFileSizeEx(file, &length) && length.QuadPart > (LONGLONG)sizeof release &&
        length.QuadPart <= (LONGLONG)sizeof release + MAX_EXE &&
        ReadFile(file, &release, sizeof release, &read, NULL) && read == sizeof release) {
        version = verify_release(&release, expected);
        if (version > 0) {
            DWORD size = (DWORD)(length.QuadPart - sizeof release);
            exe = malloc(size);
            if (exe && ReadFile(file, exe, size, &read, NULL) && read == size &&
                matches_digest(exe, size, expected))
                installed = install(path, exe, size);
        }
    }
    free(exe);
    CloseHandle(file);
    DeleteFileW(pending);
    if (!installed && version >= 0) update_status = INSTALL_FAILED;
    return installed;
}

static LONG check_release(void) {
    HINTERNET session = WinHttpOpen(L"BloodNS", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return CHECK_FAILED;
    WinHttpSetTimeouts(session, 1500, 2000, 2000, 3000);
    HINTERNET server = WinHttpConnect(session, L"github.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
    LONG result = CHECK_FAILED;
    if (server) {
        Release release = {0};
        BYTE expected[DIGEST_SIZE];
        release.length = download(server, DOWNLOAD L"manifest.txt", release.manifest,
                                  sizeof release.manifest - 1);
        if (release.length && download(server, DOWNLOAD L"manifest.sig", release.signature,
                                       sizeof release.signature) == sizeof release.signature) {
            int version = verify_release(&release, expected);
            if (version < 0) result = IDLE;
            if (version > 0) {
                result = DOWNLOAD_FAILED;
                BYTE *exe = malloc(MAX_EXE);
                if (exe) {
                    DWORD size = download(server, DOWNLOAD L"BloodNS.exe", exe, MAX_EXE);
                    if (matches_digest(exe, size, expected))
                        result = stage(&release, exe, size) ? IDLE : INSTALL_FAILED;
                    free(exe);
                }
            }
        }
        WinHttpCloseHandle(server);
    }
    WinHttpCloseHandle(session);
    return result;
}

static DWORD WINAPI update_worker(void *unused) {
    (void)unused;
    InterlockedExchange(&update_status, check_release());
    return 0;
}
#endif

int32_t bloodns_update_status(void) {
#ifdef BLOODNS_RELEASE
    return InterlockedCompareExchange(&update_status, IDLE, IDLE);
#else
    return 0;
#endif
}

int32_t bloodns_startup(void) {
    BOOL admin = FALSE;
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID group;
    if (AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &group)) {
        CheckTokenMembership(NULL, group, &admin);
        FreeSid(group);
    }
    if (!admin) {
        MessageBoxW(NULL, L"BloodNS requires administrator access.", L"BloodNS", MB_ICONERROR);
        return -1;
    }
    // The upgraded process must be able to start while its predecessor is still alive.
    wchar_t name[64] = L"Local\\BloodNS-test";
#ifdef BLOODNS_RELEASE
    swprintf_s(name, 64, L"Local\\BloodNS-%llu", (unsigned long long)BLOODNS_VERSION);
#endif
    HANDLE instance = CreateMutexW(NULL, FALSE, name);
    if (!instance) return -1;
    if (GetLastError() == ERROR_ALREADY_EXISTS) return 1;
#ifdef BLOODNS_RELEASE
    if (!wcsstr(GetCommandLineW(), L" --updated")) {
        if (install_pending()) return 1;
        if (update_status == IDLE) {
            update_status = CHECKING;
            HANDLE thread = CreateThread(NULL, 0, update_worker, NULL, 0, NULL);
            if (thread) CloseHandle(thread);
            else update_status = CHECK_FAILED;
        }
    }
#endif
    return 0;
}
