#include "hwid.hpp"

#include "config.hpp"
#include "game.hpp"
#include "utf.hpp"

#include <windows.h>
#include <winioctl.h>
#include <bcrypt.h>
#include <winhttp.h>
#include <intrin.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <nlohmann/json.hpp>
#include <vector>

namespace hwid {

namespace {

bool is_lower_hex_of_len(std::string_view s, std::size_t expected_len) {
    if (s.size() != expected_len) return false;
    for (char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

std::string smbios_string(const unsigned char* table_end, const unsigned char* buf_end, unsigned char idx) {
    if (idx == 0) return {};
    const unsigned char* p = table_end;
    unsigned char cur = 1;
    while (p < buf_end && *p != 0) {
        const unsigned char* start = p;
        while (p < buf_end && *p != 0) ++p;
        if (cur == idx) {
            return std::string(reinterpret_cast<const char*>(start),
                               static_cast<std::size_t>(p - start));
        }
        ++cur;
        if (p < buf_end) ++p;
    }
    return {};
}

void collect_cpu(RawInputs& out) {
    int info[4]{};
    char vendor[13]{};
    __cpuid(info, 0);
    std::memcpy(vendor + 0, &info[1], 4);
    std::memcpy(vendor + 4, &info[3], 4);
    std::memcpy(vendor + 8, &info[2], 4);
    vendor[12] = '\0';

    int sig[4]{};
    __cpuid(sig, 1);

    char brand[49]{};
    int ext[4]{};
    __cpuid(ext, static_cast<int>(0x80000000u));
    if (static_cast<unsigned int>(ext[0]) >= 0x80000004u) {
        for (int i = 0; i < 3; ++i) {
            int b[4]{};
            __cpuid(b, static_cast<int>(0x80000002u + static_cast<unsigned int>(i)));
            std::memcpy(brand + i * 16, b, 16);
        }
        brand[48] = '\0';
    }

    out.cpu_vendor.assign(vendor, ::strnlen(vendor, 12));
    out.cpu_signature = static_cast<uint32_t>(sig[0]);
    out.has_cpu_signature = true;
    out.cpu_brand.assign(brand, ::strnlen(brand, 48));
}

void collect_smbios(RawInputs& out) {
    constexpr DWORD kRsmb = 0x52534D42u;
    const UINT needed = GetSystemFirmwareTable(kRsmb, 0, nullptr, 0);
    if (needed < 16 || needed > 262144) return;
    std::vector<unsigned char> raw(needed);
    if (GetSystemFirmwareTable(kRsmb, 0, raw.data(), needed) != needed) return;

    const unsigned char* p = raw.data() + 8;
    const unsigned char* end = raw.data() + raw.size();
    bool got_type1 = false;
    bool got_type2 = false;

    while (p + 4 <= end) {
        const unsigned char type = p[0];
        const unsigned char len = p[1];
        if (len < 4 || p + len > end) break;

        const unsigned char* strings_start = p + len;
        if (type == 1 && len >= 24 && !got_type1) {
            got_type1 = true;
            char ubuf[40]{};
            std::snprintf(ubuf, sizeof(ubuf),
                          "%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x",
                          p[8], p[9], p[10], p[11], p[12], p[13], p[14], p[15],
                          p[16], p[17], p[18], p[19], p[20], p[21], p[22], p[23]);
            out.smbios_uuid_hex = ubuf;
            out.system_serial = smbios_string(strings_start, end, p[7]);
        } else if (type == 2 && len >= 8 && !got_type2) {
            got_type2 = true;
            out.baseboard_serial = smbios_string(strings_start, end, p[7]);
        }

        const unsigned char* next = strings_start;
        while (next + 1 < end && !(next[0] == 0 && next[1] == 0)) ++next;
        if (next + 1 >= end) break;
        p = next + 2;
        if (type == 127) break;
    }
}

void collect_physical_disks(RawInputs& out) {
    for (int idx = 0; idx < 4; ++idx) {
        wchar_t dev_path[32]{};
        std::swprintf(dev_path, std::size(dev_path), L"\\\\.\\PhysicalDrive%d", idx);
        HANDLE h = CreateFileW(dev_path, 0,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;

        STORAGE_PROPERTY_QUERY query{};
        query.PropertyId = StorageDeviceProperty;
        query.QueryType = PropertyStandardQuery;
        std::array<unsigned char, 4096> buf{};
        DWORD bytes = 0;
        if (DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                            buf.data(), static_cast<DWORD>(buf.size()), &bytes, nullptr) &&
            bytes >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
            const auto* desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buf.data());
            if (!desc->RemovableMedia && desc->BusType != BusTypeUsb) {
                if (desc->SerialNumberOffset > 0 && desc->SerialNumberOffset < bytes) {
                    const char* s = reinterpret_cast<const char*>(buf.data() + desc->SerialNumberOffset);
                    const std::size_t max_len = static_cast<std::size_t>(bytes - desc->SerialNumberOffset);
                    out.physical_disk_serials.emplace_back(s, ::strnlen(s, max_len));
                }
            }
        }
        CloseHandle(h);
    }
}

void collect_machine_guid(RawInputs& out) {
    HKEY key = nullptr;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", 0,
                      KEY_READ | KEY_WOW64_64KEY, &key) == ERROR_SUCCESS) {
        char buf[128]{};
        DWORD size = sizeof(buf) - 1;
        DWORD type = 0;
        if (RegQueryValueExA(key, "MachineGuid", nullptr, &type,
                             reinterpret_cast<LPBYTE>(buf), &size) == ERROR_SUCCESS &&
            type == REG_SZ) {
            out.machine_guid.assign(buf, ::strnlen(buf, sizeof(buf) - 1));
        }
        RegCloseKey(key);
    }
}

bool is_loopback_host(std::string_view host) {
    return host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]";
}

}

std::string trim_ascii(std::string_view s) {
    auto is_trim = [](unsigned char c) { return c <= 0x20u || c == 0x7Fu; };
    std::size_t start = 0;
    while (start < s.size() && is_trim(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    std::size_t end = s.size();
    while (end > start && is_trim(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return std::string(s.substr(start, end - start));
}

std::string normalize_serial(std::string_view s) {
    std::string out = trim_ascii(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return out;
}

bool is_generic_serial(std::string_view raw) {
    const std::string s = normalize_serial(raw);
    if (s.empty() || s.size() < 4) return true;

    bool all_same = true;
    for (std::size_t i = 1; i < s.size(); ++i) {
        if (s[i] != s[0]) {
            all_same = false;
            break;
        }
    }
    if (all_same) return true;

    std::string no_dash;
    no_dash.reserve(s.size());
    for (char c : s) {
        if (c != '-') no_dash.push_back(c);
    }
    if (no_dash.size() == 32) {
        bool all_zero = true;
        bool all_ff = true;
        for (char c : no_dash) {
            if (c != '0') all_zero = false;
            if (c != 'f') all_ff = false;
        }
        if (all_zero || all_ff) return true;
    }

    static constexpr std::string_view kOemPlaceholders[] = {
        "to be filled by o.e.m.",
        "default string",
        "system serial number",
        "system product name",
        "base board serial number",
        "chassis serial number",
        "asset tag",
        "none",
        "n/a",
        "not applicable",
        "not specified",
        "unknown",
        "standard",
        "oem",
        "0123456789",
        "123456789",
    };
    for (std::string_view p : kOemPlaceholders) {
        if (s == p) return true;
    }
    return false;
}

bool is_lower_hex_64(std::string_view s) {
    return is_lower_hex_of_len(s, 64);
}

std::string sha256_hex(std::string_view input) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::array<unsigned char, 32> digest{};
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        DWORD obj_len = 0;
        DWORD cb_res = 0;
        if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len),
                              sizeof(obj_len), &cb_res, 0) == 0 && obj_len > 0) {
            std::vector<unsigned char> obj_buf(obj_len);
            if (BCryptCreateHash(alg, &hash, obj_buf.data(), obj_len, nullptr, 0, 0) == 0) {
                if ((input.empty() ||
                     BCryptHashData(hash,
                                    reinterpret_cast<PUCHAR>(const_cast<char*>(input.data())),
                                    static_cast<ULONG>(input.size()), 0) == 0) &&
                    BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) == 0) {
                    ok = true;
                }
                BCryptDestroyHash(hash);
            }
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }

    if (!ok) return {};
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (unsigned char b : digest) {
        out.push_back(kHex[(b >> 4) & 0x0F]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

bool FingerprintV2::valid() const {
    return verify_v2_fingerprint(hwid_hash, hwid_components);
}

FingerprintV2 compute_v2_from_raw(const RawInputs& raw) {
    FingerprintV2 fp;

    const std::string vendor = trim_ascii(raw.cpu_vendor);
    const std::string brand = trim_ascii(raw.cpu_brand);
    if (!vendor.empty() || raw.has_cpu_signature || !brand.empty()) {
        char sig_buf[16]{};
        std::snprintf(sig_buf, sizeof(sig_buf), "%08x", static_cast<unsigned int>(raw.cpu_signature));
        fp.cpu_hash = sha256_hex("CSREBORN-CPU-V2|" + vendor + "|" + std::string(sig_buf) + "|" + brand);
    }

    std::string uuid_hex = normalize_serial(raw.smbios_uuid_hex);
    if (!is_lower_hex_of_len(uuid_hex, 32) || is_generic_serial(uuid_hex)) {
        uuid_hex.clear();
    }
    std::string board_sn = normalize_serial(raw.baseboard_serial);
    if (is_generic_serial(board_sn)) {
        board_sn.clear();
    }
    std::string sys_sn = normalize_serial(raw.system_serial);
    if (is_generic_serial(sys_sn)) {
        sys_sn.clear();
    }
    if (!uuid_hex.empty() || !board_sn.empty() || !sys_sn.empty()) {
        fp.board_hash = sha256_hex("CSREBORN-BOARD-V2|" + uuid_hex + "|" + board_sn + "|" + sys_sn);
    }

    std::vector<std::string> clean_disks;
    clean_disks.reserve(raw.physical_disk_serials.size());
    for (const auto& d : raw.physical_disk_serials) {
        std::string n = normalize_serial(d);
        if (!is_generic_serial(n)) {
            clean_disks.push_back(std::move(n));
        }
    }
    std::sort(clean_disks.begin(), clean_disks.end());
    clean_disks.erase(std::unique(clean_disks.begin(), clean_disks.end()), clean_disks.end());
    if (!clean_disks.empty()) {
        std::string joined;
        for (std::size_t i = 0; i < clean_disks.size(); ++i) {
            if (i > 0) joined.push_back(',');
            joined += clean_disks[i];
        }
        fp.disk_hash = sha256_hex("CSREBORN-PHYS-DISK-V2|" + joined);
    }

    std::string guid = normalize_serial(raw.machine_guid);
    if (!is_generic_serial(guid)) {
        fp.machine_guid_hash = sha256_hex("CSREBORN-GUID-V2|" + guid);
    }

    fp.hwid_hash = sha256_hex(
        "CSREBORN-HWID-V2|" + fp.cpu_hash + "|" + fp.board_hash + "|" +
        fp.disk_hash + "|" + fp.machine_guid_hash
    );
    fp.hwid_components =
        "v=2;cpu=" + fp.cpu_hash +
        ";board=" + fp.board_hash +
        ";disk=" + fp.disk_hash +
        ";guid=" + fp.machine_guid_hash;
    return fp;
}

bool verify_v2_fingerprint(std::string_view hwid_hash, std::string_view hwid_components) {
    if (!is_lower_hex_64(hwid_hash)) return false;

    std::string cpu;
    std::string board;
    std::string disk;
    std::string guid;
    bool has_v2 = false;
    bool saw_cpu = false;
    bool saw_board = false;
    bool saw_disk = false;
    bool saw_guid = false;

    std::size_t pos = 0;
    while (pos <= hwid_components.size()) {
        std::size_t sep = hwid_components.find(';', pos);
        std::string_view part = (sep == std::string_view::npos)
            ? hwid_components.substr(pos)
            : hwid_components.substr(pos, sep - pos);
        const std::size_t eq = part.find('=');
        if (eq == std::string_view::npos) return false;
        const std::string_view key = part.substr(0, eq);
        const std::string_view val = part.substr(eq + 1);

        if (key == "v") {
            if (val != "2" || has_v2) return false;
            has_v2 = true;
        } else if (key == "cpu") {
            if (saw_cpu || (!val.empty() && !is_lower_hex_64(val))) return false;
            saw_cpu = true;
            cpu.assign(val);
        } else if (key == "board") {
            if (saw_board || (!val.empty() && !is_lower_hex_64(val))) return false;
            saw_board = true;
            board.assign(val);
        } else if (key == "disk") {
            if (saw_disk || (!val.empty() && !is_lower_hex_64(val))) return false;
            saw_disk = true;
            disk.assign(val);
        } else if (key == "guid") {
            if (saw_guid || (!val.empty() && !is_lower_hex_64(val))) return false;
            saw_guid = true;
            guid.assign(val);
        } else {
            return false;
        }

        if (sep == std::string_view::npos) break;
        pos = sep + 1;
    }

    if (!has_v2 || !saw_cpu || !saw_board || !saw_disk || !saw_guid) return false;
    if (board.empty() && disk.empty() && guid.empty()) return false;

    const std::string expected = sha256_hex(
        "CSREBORN-HWID-V2|" + cpu + "|" + board + "|" + disk + "|" + guid
    );
    return !expected.empty() && expected == hwid_hash;
}

FingerprintV2 collect_v2() {
    static std::mutex mtx;
    static bool cached = false;
    static FingerprintV2 cached_fp;

    std::lock_guard<std::mutex> lk(mtx);
    if (!cached) {
        RawInputs raw;
        collect_cpu(raw);
        collect_smbios(raw);
        collect_physical_disks(raw);
        collect_machine_guid(raw);
        cached_fp = compute_v2_from_raw(raw);
        cached = true;
    }
    return cached_fp;
}

SubmitResult submit_hwid_v2(const std::string& web_base_url,
                            const std::string& session_cookie,
                            const FingerprintV2& fp) {
    SubmitResult res;
    if (!game::is_safe_overlay_cookie(session_cookie)) {
        res.unauthorized = true;
        res.error = "unauthorized";
        return res;
    }
    if (!fp.valid()) {
        res.error = "invalid_hwid";
        return res;
    }

    const auto origin_opt = config::parse_url_origin(web_base_url);
    if (!origin_opt.has_value()) {
        res.error = "invalid_url";
        return res;
    }
    if (origin_opt->scheme != "https" && !is_loopback_host(origin_opt->host)) {
        res.error = "insecure_url";
        return res;
    }

    const std::string full_url = web_base_url + "/api/launcher/hwid";
    const std::wstring wurl = utf::to_wide(full_url);
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[1024]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = static_cast<DWORD>(std::size(host));
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = static_cast<DWORD>(std::size(path));
    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) {
        res.error = "invalid_url";
        return res;
    }

    const std::string payload = nlohmann::json{
        {"hwid_hash", fp.hwid_hash},
        {"hwid_components", fp.hwid_components},
        {"launcher_version", 2},
    }.dump();

    HINTERNET sess = WinHttpOpen(L"RebornClient/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                 WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!sess) {
        res.error = "winhttp_open_failed";
        return res;
    }

    HINTERNET conn = WinHttpConnect(
        sess,
        std::wstring(uc.lpszHostName, uc.dwHostNameLength).c_str(),
        uc.nPort,
        0
    );
    if (conn) {
        const DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET req = WinHttpOpenRequest(
            conn,
            L"POST",
            std::wstring(uc.lpszUrlPath, uc.dwUrlPathLength).c_str(),
            nullptr,
            WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES,
            flags
        );
        if (req) {
            DWORD no_redir = WINHTTP_DISABLE_REDIRECTS;
            WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &no_redir, sizeof(no_redir));
            WinHttpSetTimeouts(req, 4000, 4000, 5000, 6000);

            std::wstring hdrs =
                L"Content-Type: application/json\r\n"
                L"X-CSReborn-Client: 1\r\n"
                L"Origin: " + utf::to_wide(origin_opt->serialized()) + L"\r\n"
                L"Cookie: csr_session=" + utf::to_wide(session_cookie) + L"\r\n";

            if (WinHttpSendRequest(req, hdrs.c_str(), static_cast<DWORD>(hdrs.size()),
                                   const_cast<char*>(payload.data()),
                                   static_cast<DWORD>(payload.size()),
                                   static_cast<DWORD>(payload.size()), 0) &&
                WinHttpReceiveResponse(req, nullptr)) {
                DWORD status = 0;
                DWORD st_sz = sizeof(status);
                WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &st_sz, WINHTTP_NO_HEADER_INDEX);
                res.transport_ok = true;
                res.http_status = status;

                constexpr std::size_t kMaxRespBytes = 16384;
                std::string resp;
                bool resp_ok = true;
                while (resp.size() < kMaxRespBytes) {
                    DWORD avail = 0;
                    if (!WinHttpQueryDataAvailable(req, &avail)) {
                        resp_ok = false;
                        break;
                    }
                    if (avail == 0) break;
                    const std::size_t remaining = kMaxRespBytes - resp.size();
                    const DWORD to_read = static_cast<DWORD>(std::min<std::size_t>(avail, remaining));
                    if (to_read == 0) break;
                    const std::size_t off = resp.size();
                    resp.resize(off + to_read);
                    DWORD rd = 0;
                    if (!WinHttpReadData(req, resp.data() + off, to_read, &rd)) {
                        resp.resize(off);
                        resp_ok = false;
                        break;
                    }
                    if (rd == 0) {
                        resp.resize(off);
                        break;
                    }
                    resp.resize(off + rd);
                }

                if (resp_ok && !resp.empty()) {
                    try {
                        auto j = nlohmann::json::parse(resp);
                        if (j.is_object()) {
                            const bool j_ok = j.value("ok", false);
                            const bool j_banned = j.value("banned", false);
                            const std::string j_err = j.value("error", "");
                            const std::string j_reason = j.value("ban_reason", "");

                            if (j_banned || (status == 403 && j_err == "banned")) {
                                res.banned = true;
                                res.ok = false;
                                res.error = "banned";
                                res.ban_reason = j_reason;
                            } else if (status == 200 && j_ok) {
                                res.ok = true;
                                res.banned = false;
                            } else {
                                res.error = j_err;
                            }
                        }
                    } catch (...) {}
                }

                if (!res.ok && !res.banned) {
                    if (status == 401) {
                        res.unauthorized = true;
                        if (res.error.empty()) res.error = "unauthorized";
                    } else if (status == 403 && res.error.empty()) {
                        res.error = "forbidden";
                    } else if (status == 429 && res.error.empty()) {
                        res.error = "rate_limit";
                    } else if (status == 400 && res.error.empty()) {
                        res.error = "invalid_hwid";
                    } else if (res.error.empty()) {
                        res.error = "http_" + std::to_string(status);
                    }
                }
            } else {
                res.error = "network_error";
            }

            SecureZeroMemory(hdrs.data(), hdrs.size() * sizeof(wchar_t));
            WinHttpCloseHandle(req);
        } else {
            res.error = "winhttp_req_failed";
        }
        WinHttpCloseHandle(conn);
    } else {
        res.error = "winhttp_conn_failed";
    }
    WinHttpCloseHandle(sess);
    return res;
}

}
