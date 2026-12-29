#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <objbase.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define SETTINGS L"Software\\BloodNS"
#define HISTORY SETTINGS L"\\Previous"
#define GUID_LEN 39
#define DNS_LEN 1024

static LSTATUS store(const wchar_t *key, const wchar_t *value, DWORD type,
                     const void *data, DWORD size) {
    HKEY handle;
    LSTATUS status = RegCreateKeyExW(HKEY_CURRENT_USER, key, 0, NULL, 0,
                                     KEY_SET_VALUE, NULL, &handle, NULL);
    if (!status) {
        status = RegSetValueExW(handle, value, 0, type, data, size);
        RegCloseKey(handle);
    }
    return status;
}

int32_t bloodns_read_presets(uint8_t *out, size_t capacity) {
    DWORD bytes = (DWORD)capacity;
    LSTATUS status = RegGetValueW(HKEY_CURRENT_USER, SETTINGS, L"Presets",
                                  RRF_RT_REG_BINARY, NULL, out, &bytes);
    if (status == ERROR_FILE_NOT_FOUND) return -1;
    return status ? -2 : (int32_t)bytes;
}

int32_t bloodns_save_presets(const uint8_t *data, size_t size) {
    if (size > 65536) return ERROR_BUFFER_OVERFLOW;
    return store(SETTINGS, L"Presets", REG_BINARY, data, (DWORD)size);
}

static DWORD previous(const wchar_t *id, wchar_t *servers) {
    DWORD bytes = DNS_LEN * sizeof(wchar_t);
    return RegGetValueW(HKEY_CURRENT_USER, HISTORY, id, RRF_RT_REG_SZ,
                        NULL, servers, &bytes);
}

static DWORD current(GUID guid, wchar_t *servers) {
    DNS_INTERFACE_SETTINGS settings = { .Version = DNS_INTERFACE_SETTINGS_VERSION1 };
    DWORD error = GetInterfaceDnsSettings(guid, &settings);
    if (error) return error;
    const wchar_t *names = settings.NameServer ? settings.NameServer : L"";
    if (wcscpy_s(servers, DNS_LEN, names)) error = ERROR_BUFFER_OVERFLOW;
    FreeInterfaceDnsSettings(&settings);
    return error;
}

static BOOL active(const IP_ADAPTER_ADDRESSES *a) {
    return a->OperStatus == IfOperStatusUp && a->IfType != IF_TYPE_SOFTWARE_LOOPBACK &&
           a->IfIndex && a->FirstUnicastAddress;
}

static uint64_t metric(const IP_ADAPTER_ADDRESSES *a, const MIB_IPFORWARD_TABLE2 *routes) {
    uint64_t best = UINT64_MAX;
    for (ULONG i = 0; i < routes->NumEntries; i++) {
        const MIB_IPFORWARD_ROW2 *route = &routes->Table[i];
        if (route->InterfaceIndex != a->IfIndex || route->DestinationPrefix.PrefixLength != 0 ||
            route->ValidLifetime == 0) continue;
        uint64_t cost = (uint64_t)route->Metric + a->Ipv4Metric;
        if (cost < best) best = cost;
    }
    return best;
}

static int describe(const IP_ADAPTER_ADDRESSES *a, BOOL preferred, char *out, size_t size) {
    GUID guid;
    wchar_t id[GUID_LEN], servers[DNS_LEN], backup[DNS_LEN];
    if (ConvertInterfaceLuidToGuid(&a->Luid, &guid) || !StringFromGUID2(&guid, id, GUID_LEN) ||
        current(guid, servers)) return -1;

    char name[1024], addresses[4096];
    if (!WideCharToMultiByte(CP_UTF8, 0, a->FriendlyName, -1, name, sizeof name, NULL, NULL) ||
        !WideCharToMultiByte(CP_UTF8, 0, servers, -1, addresses, sizeof addresses, NULL, NULL))
        return -1;
    for (char *p = name; *p; p++) if ((unsigned char)*p < 32) *p = ' ';
    if (!addresses[0]) {
        strcpy_s(addresses, sizeof addresses, "Automatic");
        for (const IP_ADAPTER_DNS_SERVER_ADDRESS *d = a->FirstDnsServerAddress; d; d = d->Next) {
            const SOCKADDR *sa = d->Address.lpSockaddr;
            if (sa->sa_family != AF_INET) continue;
            char ip[INET_ADDRSTRLEN];
            if (!InetNtopA(AF_INET, &((const SOCKADDR_IN *)sa)->sin_addr, ip, sizeof ip)) continue;
            if (strcat_s(addresses, sizeof addresses, " ") || strcat_s(addresses, sizeof addresses, ip))
                return -1;
        }
    }
    int len = snprintf(out, size, "%ls\t%s\t%s\t%d\t%d\n", id, name, addresses,
                       preferred, previous(id, backup) == ERROR_SUCCESS);
    return len < 0 || (size_t)len >= size ? -1 : len;
}

int32_t bloodns_adapters(uint8_t *out, size_t capacity) {
    ULONG size = 15000;
    IP_ADAPTER_ADDRESSES *list = NULL;
    DWORD status = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 3 && status == ERROR_BUFFER_OVERFLOW; attempt++) {
        free(list);
        list = malloc(size);
        if (!list) return -1;
        status = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                      NULL, list, &size);
    }
    MIB_IPFORWARD_TABLE2 *routes;
    if (status || GetIpForwardTable2(AF_INET, &routes)) {
        free(list);
        return -1;
    }
    uint64_t best = UINT64_MAX;
    for (IP_ADAPTER_ADDRESSES *a = list; a; a = a->Next) {
        if (!active(a)) continue;
        uint64_t cost = metric(a, routes);
        if (cost < best) best = cost;
    }
    int32_t used = 0;
    for (IP_ADAPTER_ADDRESSES *a = list; a; a = a->Next) {
        if (!active(a)) continue;
        BOOL preferred = best != UINT64_MAX && metric(a, routes) == best;
        int length = describe(a, preferred, (char *)out + used, capacity - used);
        if (length < 0) {
            used = -1;
            break;
        }
        used += length;
    }
    FreeMibTable(routes);
    free(list);
    return used;
}

static BOOL valid_servers(const wchar_t *servers) {
    wchar_t copy[DNS_LEN], *context = NULL;
    if (wcscpy_s(copy, DNS_LEN, servers)) return FALSE;
    for (wchar_t *ip = wcstok_s(copy, L", ", &context); ip; ip = wcstok_s(NULL, L", ", &context)) {
        IN_ADDR address;
        if (InetPtonW(AF_INET, ip, &address) != 1) return FALSE;
    }
    return TRUE;
}

uint32_t bloodns_change(const uint8_t *id, size_t length, const uint8_t *data, size_t size,
                       bool restore) {
    wchar_t key[GUID_LEN] = {0}, desired[DNS_LEN] = {0}, before[DNS_LEN];
    GUID guid;
    if (length != GUID_LEN - 1 || size >= DNS_LEN ||
        !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)id, (int)length, key, GUID_LEN) ||
        FAILED(CLSIDFromString(key, &guid))) return ERROR_INVALID_PARAMETER;
    if (restore) {
        DWORD error = previous(key, desired);
        if (error) return error;
    } else if (size && !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (const char *)data,
                                            (int)size, desired, DNS_LEN)) {
        return ERROR_INVALID_PARAMETER;
    }
    DWORD error = current(guid, before);
    if (error) return error;
    if (!valid_servers(desired) || !valid_servers(before)) return ERROR_INVALID_DATA;
    if (!wcscmp(before, desired)) return ERROR_SUCCESS;

    // Save first, so a crash after the Windows call still leaves a recovery point.
    wchar_t old[DNS_LEN];
    DWORD history = previous(key, old);
    if (history && history != ERROR_FILE_NOT_FOUND) return history;
    error = store(HISTORY, key, REG_SZ, before, (DWORD)((wcslen(before) + 1) * sizeof(wchar_t)));
    if (error) return error;
    DNS_INTERFACE_SETTINGS settings = {
        .Version = DNS_INTERFACE_SETTINGS_VERSION1,
        .Flags = DNS_SETTING_NAMESERVER,
        .NameServer = desired
    };
    error = SetInterfaceDnsSettings(guid, &settings);
    if (error) {
        if (!history) store(HISTORY, key, REG_SZ, old, (DWORD)((wcslen(old) + 1) * sizeof(wchar_t)));
        else RegDeleteKeyValueW(HKEY_CURRENT_USER, HISTORY, key);
    }
    return error;
}

bool bloodns_flush(void) {
    // The DNS client exports this routine on Windows 10 and 11.
    HMODULE dns = LoadLibraryExW(L"dnsapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!dns) return false;
    typedef BOOL (WINAPI *FlushCache)(void);
    FlushCache flush = (FlushCache)GetProcAddress(dns, "DnsFlushResolverCache");
    BOOL success = flush && flush();
    FreeLibrary(dns);
    return success != FALSE;
}
