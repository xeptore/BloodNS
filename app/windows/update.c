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
#define DOWNLOAD L"/" BLOODNS_REPO L"/releases/latest/download/"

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

static BOOL digest(LPCWSTR algorithm, BYTE *bytes, DWORD size, BYTE *result, DWORD result_size) {
    BCRYPT_ALG_HANDLE sha;
    if (BCryptOpenAlgorithmProvider(&sha, algorithm, NULL, 0) < 0) return FALSE;
    NTSTATUS status = BCryptHash(sha, NULL, 0, bytes, size, result, result_size);
    BCryptCloseAlgorithmProvider(sha, 0);
    return status >= 0;
}

static BOOL verified(BYTE *manifest, DWORD length, BYTE signature[SIGNATURE_SIZE]) {
    BYTE hash[64];
    if (!digest(BCRYPT_SHA512_ALGORITHM, manifest, length, hash, sizeof hash)) return FALSE;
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

// The signed bytes are exactly "major.minor.patch\n<lowercase SHA-256>\n".
static BOOL newer(const char *manifest, DWORD length, BYTE expected[32]) {
    unsigned a, b, c;
    if (sscanf_s(manifest, "%5u.%5u.%5u", &a, &b, &c) != 3 ||
        a > 65535 || b > 65535 || c > 65535) return FALSE;
    char prefix[24];
    int n = snprintf(prefix, sizeof prefix, "%u.%u.%u\n", a, b, c);
    if (n < 0 || length != (DWORD)n + 65 || memcmp(prefix, manifest, n) ||
        manifest[length - 1] != '\n') return FALSE;
    uint64_t version = ((uint64_t)a << 32) | ((uint64_t)b << 16) | c;
    if (version <= BLOODNS_VERSION) return FALSE;
    for (int i = 0; i < 64; i++) {
        char ch = manifest[n + i];
        unsigned value;
        if (ch >= '0' && ch <= '9') value = ch - '0';
        else if (ch >= 'a' && ch <= 'f') value = ch - 'a' + 10;
        else return FALSE;
        if (i % 2) expected[i / 2] |= (BYTE)value;
        else expected[i / 2] = (BYTE)(value << 4);
    }
    return TRUE;
}

static BOOL install(BYTE *exe, DWORD size) {
    wchar_t path[MAX_PATH], staged[MAX_PATH], backup[MAX_PATH];
    DWORD length = GetModuleFileNameW(NULL, path, MAX_PATH);
    if (!length || length >= MAX_PATH - 32) return FALSE;
    BYTE nonce[8];
    if (BCryptGenRandom(NULL, nonce, sizeof nonce, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return FALSE;
    unsigned long long token;
    memcpy(&token, nonce, sizeof token);
    swprintf_s(staged, MAX_PATH, L"%ls.%016llx.tmp", path, token);
    swprintf_s(backup, MAX_PATH, L"%ls.previous", path);
    HANDLE file = CreateFileW(staged, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;
    DWORD written;
    BOOL ready = WriteFile(file, exe, size, &written, NULL) && written == size && FlushFileBuffers(file);
    CloseHandle(file);
    if (!ready || !MoveFileExW(path, backup, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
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

static BOOL update(void) {
    HINTERNET session = WinHttpOpen(L"BloodNS", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return FALSE;
    WinHttpSetTimeouts(session, 1500, 2000, 2000, 3000);
    HINTERNET server = WinHttpConnect(session, L"github.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
    BOOL installed = FALSE;
    if (server) {
        BYTE signature[SIGNATURE_SIZE], manifest[128] = {0}, expected[32], actual[32];
        DWORD length = download(server, DOWNLOAD L"manifest.txt", manifest, sizeof manifest - 1);
        if (length && download(server, DOWNLOAD L"manifest.sig", signature, sizeof signature) == sizeof signature &&
            verified(manifest, length, signature) && newer((char *)manifest, length, expected)) {
            BYTE *exe = malloc(MAX_EXE);
            if (exe) {
                DWORD size = download(server, DOWNLOAD L"BloodNS.exe", exe, MAX_EXE);
                if (size && digest(BCRYPT_SHA256_ALGORITHM, exe, size, actual, sizeof actual) &&
                    !memcmp(expected, actual, sizeof actual))
                    installed = install(exe, size);
                free(exe);
            }
        }
        WinHttpCloseHandle(server);
    }
    WinHttpCloseHandle(session);
    return installed;
}
#endif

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
    if (!wcsstr(GetCommandLineW(), L" --updated") && update()) return 1;
#endif
    return 0;
}
