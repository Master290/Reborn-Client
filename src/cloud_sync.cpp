#include "cloud_sync.hpp"
#include "config.hpp"
#include "game.hpp"
#include "protocol.hpp"
#include "utf.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <winhttp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cstring>
#include <cwctype>
#include <fstream>
#include <set>
#include <unordered_set>

namespace cloud_sync {

namespace fs = std::filesystem;

namespace {

std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

const std::unordered_set<std::string>& stock_game_cfg_blocklist() {
    static const std::unordered_set<std::string> kSet = {
        "ai.cfg",
        "config.360.cfg",
        "config_default.cfg",
        "controller.360.cfg",
        "controller.cfg",
        "controller_accelerated_hp.cfg",
        "default.cfg",
        "entity.cfg",
        "game.cfg",
        "game360.cfg",
        "gameps3.cfg",
        "give_all_items.cfg",
        "lab.cfg",
        "listenserver.cfg",
        "map_edit.cfg",
        "modsettings.cfg",
        "nav_bindings.cfg",
        "navedit.cfg",
        "server.cfg",
        "start.cfg",
        "steering_wheel.cfg",
        "test.cfg",
        "thirdperson.cfg",
        "thirdperson_joy360.cfg",
        "thirdperson_keypad.cfg",
        "thirdperson_mayamode.cfg",
        "undo360controller.cfg",
        "valve.rc",
    };
    return kSet;
}

bool is_reparse_point(const fs::path& p) {
    DWORD attr = GetFileAttributesW(p.wstring().c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

bool has_reparse_point(const fs::path& stop_root, const fs::path& target) {
    fs::path cur = target;
    std::wstring stop_norm = stop_root.lexically_normal().wstring();
    for (auto& ch : stop_norm) ch = towlower(ch);
    while (!stop_norm.empty() && stop_norm.back() == L'\\') stop_norm.pop_back();

    for (int depth = 0; depth < 64; ++depth) {
        if (is_reparse_point(cur)) return true;
        std::wstring cur_norm = cur.lexically_normal().wstring();
        for (auto& ch : cur_norm) ch = towlower(ch);
        while (!cur_norm.empty() && cur_norm.back() == L'\\') cur_norm.pop_back();
        if (!stop_norm.empty() && cur_norm.size() <= stop_norm.size()) break;
        fs::path parent = cur.parent_path();
        if (parent == cur || parent.empty()) break;
        cur = parent;
    }
    return false;
}

bool is_safe_cookie_value(std::string_view cookie) {
    if (cookie.empty() || cookie.size() > 4096) return false;
    for (unsigned char c : cookie) {
        if (c <= 0x20 || c >= 0x7F || c == ';' || c == ',' || c == '"' || c == '\\') return false;
    }
    return true;
}

bool is_path_inside_root(const fs::path& root, const fs::path& candidate) {
    std::wstring r = root.lexically_normal().wstring();
    std::wstring c = candidate.lexically_normal().wstring();
    for (auto& ch : r) ch = towlower(ch);
    for (auto& ch : c) ch = towlower(ch);
    if (!r.empty() && r.back() != L'\\') r.push_back(L'\\');
    return c.size() > r.size() && c.compare(0, r.size(), r) == 0;
}

int64_t get_file_mtime_unix(const fs::path& p) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(p.wstring().c_str(), GetFileExInfoStandard, &fad)) return 0;
    ULARGE_INTEGER uli{};
    uli.LowPart = fad.ftLastWriteTime.dwLowDateTime;
    uli.HighPart = fad.ftLastWriteTime.dwHighDateTime;
    constexpr uint64_t kEpochDiff = 116444736000000000ull;
    if (uli.QuadPart < kEpochDiff) return 0;
    return static_cast<int64_t>((uli.QuadPart - kEpochDiff) / 10000000ull);
}

void set_file_mtime_unix(const fs::path& p, int64_t unix_sec) {
    if (unix_sec <= 0) return;
    HANDLE h = CreateFileW(p.wstring().c_str(), FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    const uint64_t ft100 = (static_cast<uint64_t>(unix_sec) + 11644473600ull) * 10000000ull;
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(ft100 & 0xFFFFFFFFull);
    ft.dwHighDateTime = static_cast<DWORD>(ft100 >> 32);
    SetFileTime(h, nullptr, nullptr, &ft);
    CloseHandle(h);
}

std::string sha256_bytes_hex(const uint8_t* data, size_t len) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::string out;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 && alg) {
        DWORD obj_len = 0, cb = 0;
        if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len),
                              sizeof(obj_len), &cb, 0) == 0) {
            std::vector<uint8_t> obj(obj_len);
            if (BCryptCreateHash(alg, &hash, obj.data(), obj_len, nullptr, 0, 0) == 0 && hash) {
                if (len == 0 || BCryptHashData(hash, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) == 0) {
                    std::array<uint8_t, 32> d{};
                    if (BCryptFinishHash(hash, d.data(), static_cast<ULONG>(d.size()), 0) == 0) {
                        static const char* kHex = "0123456789abcdef";
                        out.resize(64);
                        for (size_t i = 0; i < 32; ++i) {
                            out[i * 2] = kHex[(d[i] >> 4) & 0xF];
                            out[i * 2 + 1] = kHex[d[i] & 0xF];
                        }
                    }
                }
            }
        }
    }
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return out;
}

bool read_safe_cfg_bytes(const fs::path& p, std::vector<uint8_t>& out) {
    out.clear();
    if (is_reparse_point(p)) return false;
    std::error_code ec;
    if (!fs::is_regular_file(p, ec)) return false;
    const uint64_t sz = fs::file_size(p, ec);
    if (ec || sz == 0 || sz > kMaxFileBytes) return false;
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return false;
    out.resize(static_cast<size_t>(sz));
    ifs.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(sz));
    if (!ifs || static_cast<size_t>(ifs.gcount()) != sz) {
        out.clear();
        return false;
    }

    if (std::memchr(out.data(), 0, out.size()) != nullptr) {
        out.clear();
        return false;
    }
    return true;
}

std::string url_encode_query_val(std::string_view s) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '/') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0xF]);
            out.push_back(kHex[c & 0xF]);
        }
    }
    return out;
}

struct ParsedUrl {
    bool is_https = false;
    std::wstring host;
    INTERNET_PORT port = 0;
    std::wstring path;
};

bool crack_url(const std::string& url, ParsedUrl& out) {
    const auto orig = config::parse_url_origin(url);
    if (!orig.has_value()) return false;
    if (orig->scheme != "https" && !config::is_loopback_host(orig->host)) return false;

    const std::wstring wurl = utf::to_wide(url);
    if (wurl.empty()) return false;
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[2048]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 2048;
    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) return false;
    if (uc.nScheme != INTERNET_SCHEME_HTTP && uc.nScheme != INTERNET_SCHEME_HTTPS) return false;
    out.is_https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    out.host.assign(uc.lpszHostName, uc.dwHostNameLength);
    out.port = uc.nPort;
    out.path.assign(uc.lpszUrlPath, uc.dwUrlPathLength);
    if (out.path.empty()) out.path = L"/";
    return !out.host.empty();
}

struct HttpResp {
    DWORD status = 0;
    std::vector<uint8_t> body;
    std::string hdr_sha256;
    int64_t hdr_mtime = 0;
    uint64_t hdr_rev = 0;
    bool network_ok = false;
};

std::string query_header_str(HINTERNET req, const wchar_t* name) {
    DWORD cb = 0;
    WinHttpQueryHeaders(req, WINHTTP_QUERY_CUSTOM, name, WINHTTP_NO_OUTPUT_BUFFER, &cb, WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || cb == 0 || cb > 2048) return {};
    std::wstring buf(cb / sizeof(wchar_t), L'\0');
    if (!WinHttpQueryHeaders(req, WINHTTP_QUERY_CUSTOM, name, buf.data(), &cb, WINHTTP_NO_HEADER_INDEX)) {
        return {};
    }
    while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
    return utf::to_utf8(buf);
}

HttpResp http_request(
    HINTERNET sess,
    const std::string& full_url,
    const wchar_t* method,
    const std::string& session_cookie,
    const std::wstring& extra_headers,
    const uint8_t* req_body,
    size_t req_len,
    size_t max_resp_bytes
) {
    HttpResp r;
    if (!is_safe_cookie_value(session_cookie)) return r;
    ParsedUrl u{};
    if (!crack_url(full_url, u)) return r;
    HINTERNET conn = WinHttpConnect(sess, u.host.c_str(), u.port, 0);
    if (!conn) return r;
    HINTERNET req = WinHttpOpenRequest(conn, method, u.path.c_str(), nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                       u.is_https ? WINHTTP_FLAG_SECURE : 0);
    if (!req) {
        WinHttpCloseHandle(conn);
        return r;
    }
    DWORD no_redir = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &no_redir, sizeof(no_redir));
    WinHttpSetTimeouts(req, 3500, 4000, 5000, 15000);

    std::wstring hdrs = L"Cookie: csr_session=" + utf::to_wide(session_cookie) +
                        L"\r\nX-CSReborn-Client: 1\r\n" + extra_headers;

    BOOL sent = WinHttpSendRequest(
        req, hdrs.c_str(), static_cast<DWORD>(hdrs.size()),
        req_len > 0 ? const_cast<uint8_t*>(req_body) : WINHTTP_NO_REQUEST_DATA,
        static_cast<DWORD>(req_len), static_cast<DWORD>(req_len), 0
    );
    if (sent && WinHttpReceiveResponse(req, nullptr)) {
        r.network_ok = true;
        DWORD st_sz = sizeof(r.status);
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &r.status, &st_sz, WINHTTP_NO_HEADER_INDEX);
        r.hdr_sha256 = query_header_str(req, L"X-Cloud-Sha256");
        std::string ms = query_header_str(req, L"X-Cloud-Mtime");
        if (!ms.empty()) {
            std::from_chars(ms.data(), ms.data() + ms.size(), r.hdr_mtime);
        }
        std::string rs = query_header_str(req, L"X-Cloud-Revision");
        if (!rs.empty()) {
            std::from_chars(rs.data(), rs.data() + rs.size(), r.hdr_rev);
        }

        DWORD avail = 0;
        for (;;) {
            if (!WinHttpQueryDataAvailable(req, &avail)) {
                r.network_ok = false;
                r.body.clear();
                break;
            }
            if (avail == 0) break;
            if (r.body.size() + avail > max_resp_bytes) {
                r.network_ok = false;
                r.body.clear();
                break;
            }
            const size_t off = r.body.size();
            r.body.resize(off + avail);
            DWORD rd = 0;
            if (!WinHttpReadData(req, r.body.data() + off, avail, &rd)) {
                r.network_ok = false;
                r.body.clear();
                break;
            }
            r.body.resize(off + rd);
        }
    }

    if (!hdrs.empty()) {
        SecureZeroMemory(hdrs.data(), hdrs.size() * sizeof(wchar_t));
    }
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conn);
    return r;
}

fs::path baseline_file_path(const std::string& steamid64) {
    if (!protocol::is_valid_steamid64_str(steamid64)) {
        return {};
    }
    const fs::path root = config::app_data_dir();
    const fs::path candidate = root / utf::to_wide("cloud_state_" + steamid64 + ".json");
    if (!is_path_inside_root(root, candidate)) {
        return {};
    }
    return candidate;
}

std::unordered_map<std::string, FileEntry> load_baseline(const std::string& steamid64, int64_t& out_last_sync) {
    out_last_sync = 0;
    std::unordered_map<std::string, FileEntry> out;
    const fs::path p = baseline_file_path(steamid64);
    if (p.empty() || has_reparse_point(config::app_data_dir(), p)) return out;
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return out;
    try {
        nlohmann::json j = nlohmann::json::parse(ifs);
        out_last_sync = j.value("last_sync_unix", 0ll);
        if (j.contains("files") && j["files"].is_array()) {
            for (const auto& f : j["files"]) {
                if (!f.is_object()) continue;
                std::string canon;
                if (!valid_cloud_path(f.value("rel_path", ""), canon)) continue;
                FileEntry e;
                e.rel_path = canon;
                e.sha256 = f.value("sha256", "");
                e.size_bytes = f.value("size_bytes", 0ull);
                e.mtime = f.value("mtime", 0ll);
                e.revision = f.value("revision", 0ull);
                if (e.sha256.size() == 64) out[canon] = std::move(e);
            }
        }
    } catch (...) {}
    return out;
}

void save_baseline(
    const std::string& steamid64,
    int64_t last_sync_unix,
    const std::unordered_map<std::string, FileEntry>& map
) {
    const fs::path dst = baseline_file_path(steamid64);
    if (dst.empty()) return;
    const fs::path app_root = config::app_data_dir();
    const fs::path tmp = dst.wstring() + L".tmp";
    if (!is_path_inside_root(app_root, dst) || !is_path_inside_root(app_root, tmp)) return;
    if (has_reparse_point(app_root, dst) || has_reparse_point(app_root, tmp)) return;

    nlohmann::json arr = nlohmann::json::array();
    std::vector<const FileEntry*> sorted;
    sorted.reserve(map.size());
    for (const auto& [_, e] : map) sorted.push_back(&e);
    std::sort(sorted.begin(), sorted.end(), [](const FileEntry* a, const FileEntry* b) {
        return a->rel_path < b->rel_path;
    });
    for (const auto* e : sorted) arr.push_back(e->to_json());
    nlohmann::json doc = {
        {"version", 1},
        {"last_sync_unix", last_sync_unix},
        {"files", arr},
    };
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) return;
        const std::string s = doc.dump(2) + "\n";
        ofs.write(s.data(), static_cast<std::streamsize>(s.size()));
    }
    MoveFileExW(tmp.wstring().c_str(), dst.wstring().c_str(), MOVEFILE_REPLACE_EXISTING);
}

fs::path resolve_target_path(
    const std::string& canonical_rel,
    const fs::path& local_cfg_dir,
    const fs::path& game_cfg_dir,
    fs::path& out_root
) {
    size_t slash = canonical_rel.find('/');
    const std::string scope = canonical_rel.substr(0, slash);
    const std::string fname = canonical_rel.substr(slash + 1);
    out_root = (scope == "local") ? local_cfg_dir : game_cfg_dir;
    return out_root / utf::to_wide(fname);
}

bool write_cfg_atomic(
    const std::string& steamid64,
    const std::string& canonical_rel,
    const fs::path& root,
    const fs::path& reparse_stop_root,
    const fs::path& target,
    const std::vector<uint8_t>& bytes,
    int64_t mtime
) {
    if (!protocol::is_valid_steamid64_str(steamid64)) return false;
    if (!is_path_inside_root(root, target)) return false;
    const fs::path stop_root = reparse_stop_root.empty() ? root : reparse_stop_root;

    if (has_reparse_point(stop_root, target)) return false;
    const fs::path tmp = target.wstring() + L".cloudtmp";
    if (!is_path_inside_root(root, tmp) || has_reparse_point(stop_root, tmp)) return false;
    if (bytes.empty() || bytes.size() > kMaxFileBytes) return false;
    if (std::memchr(bytes.data(), 0, bytes.size()) != nullptr) return false;

    std::error_code ec;
    fs::create_directories(root, ec);
    if (has_reparse_point(stop_root, target) || is_reparse_point(tmp)) return false;

    if (fs::is_regular_file(target, ec) && !is_reparse_point(target)) {
        const fs::path app_root = config::app_data_dir();
        const fs::path bak_dir = app_root / L"cloud_backups" / utf::to_wide(steamid64);
        std::string safe_name = canonical_rel;
        std::replace(safe_name.begin(), safe_name.end(), '/', '_');
        const fs::path bak_file = bak_dir / utf::to_wide(safe_name + ".bak");
        if (!is_path_inside_root(app_root, bak_dir) || !is_path_inside_root(bak_dir, bak_file) ||
            has_reparse_point(app_root, bak_file)) {
            return false;
        }
        fs::create_directories(bak_dir, ec);
        if (has_reparse_point(app_root, bak_file)) return false;
        fs::copy_file(target, bak_file, fs::copy_options::overwrite_existing, ec);
    }

    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) return false;
        ofs.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        if (!ofs) {
            ofs.close();
            fs::remove(tmp, ec);
            return false;
        }
    }
    if (has_reparse_point(stop_root, target) || is_reparse_point(tmp)) {
        fs::remove(tmp, ec);
        return false;
    }
    if (!MoveFileExW(tmp.wstring().c_str(), target.wstring().c_str(), MOVEFILE_REPLACE_EXISTING)) {
        fs::remove(tmp, ec);
        return false;
    }
    if (mtime > 0) set_file_mtime_unix(target, mtime);
    return true;
}

}

nlohmann::json FileEntry::to_json() const {
    return {
        {"rel_path", rel_path},
        {"sha256", sha256},
        {"size_bytes", size_bytes},
        {"mtime", mtime},
        {"revision", revision},
    };
}

nlohmann::json ConflictEntry::to_json() const {
    return {
        {"rel_path", rel_path},
        {"local_size", local_size},
        {"local_mtime", local_mtime},
        {"local_sha256", local_sha256},
        {"remote_size", remote_size},
        {"remote_mtime", remote_mtime},
        {"remote_sha256", remote_sha256},
    };
}

nlohmann::json SyncResult::to_json() const {
    nlohmann::json farr = nlohmann::json::array();
    for (const auto& f : files) farr.push_back(f.to_json());
    nlohmann::json carr = nlohmann::json::array();
    for (const auto& c : conflicts) carr.push_back(c.to_json());
    return {
        {"ok", ok},
        {"status", status},
        {"error", error},
        {"uploaded_count", uploaded_count},
        {"downloaded_count", downloaded_count},
        {"used_bytes", used_bytes},
        {"quota_bytes", quota_bytes},
        {"last_sync_unix", last_sync_unix},
        {"local_cfg_dir", local_cfg_dir},
        {"files", farr},
        {"conflicts", carr},
    };
}

bool valid_cloud_path(std::string_view raw, std::string& canonical_out) {
    canonical_out.clear();
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front()))) raw.remove_prefix(1);
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.back()))) raw.remove_suffix(1);
    if (raw.empty() || raw.size() > 96) return false;
    if (raw.find('\\') != std::string_view::npos ||
        raw.find("..") != std::string_view::npos ||
        raw.find('\0') != std::string_view::npos) {
        return false;
    }
    const size_t slash = raw.find('/');
    if (slash == std::string_view::npos || raw.find('/', slash + 1) != std::string_view::npos) {
        return false;
    }
    const std::string scope = to_lower_ascii(raw.substr(0, slash));
    const std::string_view fname = raw.substr(slash + 1);
    if (scope != "local" && scope != "game") return false;
    if (fname.empty() || fname.size() > 64 || fname.front() == '.') return false;
    for (unsigned char c : fname) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    const std::string low = to_lower_ascii(fname);
    {
        const size_t dot = low.find('.');
        std::string_view stem = (dot == std::string::npos) ? std::string_view(low) : std::string_view(low).substr(0, dot);
        if (stem == "con" || stem == "prn" || stem == "aux" || stem == "nul") return false;
        if (stem.size() == 4 &&
            (stem.compare(0, 3, "com") == 0 || stem.compare(0, 3, "lpt") == 0) &&
            stem[3] >= '0' && stem[3] <= '9') {
            return false;
        }
    }

    if (low.rfind("cs2_", 0) == 0 || low.rfind("video.change", 0) == 0 ||
        low == "trustedlaunch.cfg" || low == "remotecache.vdf" || low == "socache.dt") {
        return false;
    }

    auto ends_with = [&](std::string_view suf) {
        return low.size() >= suf.size() && low.compare(low.size() - suf.size(), suf.size(), suf) == 0;
    };

    if (scope == "local") {
        const bool ok = (low == "config.cfg" || low == "video.txt" || low == "videodefaults.txt" ||
                         low == "autoexec.cfg" ||
                         (low.rfind("buypresets", 0) == 0 && ends_with(".vdf")) ||
                         ends_with(".cfg"));
        if (!ok) return false;
    } else {
        if (!ends_with(".cfg")) return false;
        if (low.rfind("gamemode_", 0) == 0 || low.rfind("op08_", 0) == 0 ||
            stock_game_cfg_blocklist().count(low) > 0) {
            return false;
        }
    }

    canonical_out = scope + "/" + low;
    return true;
}

SyncPlan compute_sync_plan(
    const std::unordered_map<std::string, FileEntry>& baseline,
    const std::unordered_map<std::string, FileEntry>& local_files,
    const std::unordered_map<std::string, FileEntry>& remote_files,
    SyncMode mode
) {
    SyncPlan plan;
    if (mode == SyncMode::StatusOnly) return plan;

    std::set<std::string> all_keys;
    for (const auto& [k, _] : local_files) all_keys.insert(k);
    for (const auto& [k, _] : remote_files) all_keys.insert(k);

    for (const auto& rel : all_keys) {
        const auto lit = local_files.find(rel);
        const auto rit = remote_files.find(rel);
        const auto bit = baseline.find(rel);
        const bool has_l = (lit != local_files.end());
        const bool has_r = (rit != remote_files.end());
        const bool has_b = (bit != baseline.end());

        if (mode == SyncMode::ForceUploadLocal) {
            if (has_l && (!has_r || lit->second.sha256 != rit->second.sha256)) {
                plan.uploads.push_back(rel);
            }
            continue;
        }
        if (mode == SyncMode::ForceDownloadCloud) {
            if (has_r && (!has_l || lit->second.sha256 != rit->second.sha256)) {
                plan.downloads.push_back(rel);
            }
            continue;
        }

        if (has_l && !has_r) {
            plan.uploads.push_back(rel);
        } else if (!has_l && has_r) {

            if (mode == SyncMode::PreLaunch || mode == SyncMode::Manual) {
                plan.downloads.push_back(rel);
            }
        } else if (has_l && has_r) {
            if (lit->second.sha256 == rit->second.sha256) {
                continue;
            }
            const bool local_changed = (!has_b || lit->second.sha256 != bit->second.sha256);
            const bool remote_changed = (!has_b || rit->second.sha256 != bit->second.sha256);
            if (local_changed && !remote_changed) {
                plan.uploads.push_back(rel);
            } else if (!local_changed && remote_changed) {
                plan.downloads.push_back(rel);
            } else {

                if (mode == SyncMode::PostExit) {

                    plan.uploads.push_back(rel);
                } else {
                    ConflictEntry ce;
                    ce.rel_path = rel;
                    ce.local_size = lit->second.size_bytes;
                    ce.local_mtime = lit->second.mtime;
                    ce.local_sha256 = lit->second.sha256;
                    ce.remote_size = rit->second.size_bytes;
                    ce.remote_mtime = rit->second.mtime;
                    ce.remote_sha256 = rit->second.sha256;
                    plan.conflicts.push_back(std::move(ce));
                }
            }
        }
    }
    return plan;
}

fs::path safe_baseline_path(const std::string& steamid64) {
    return baseline_file_path(steamid64);
}

fs::path resolve_local_cfg_dir(const std::string& steamid64, const std::string& game_dir) {
    uint64_t sid = 0;
    if (protocol::is_valid_steamid64_str(steamid64)) {
        std::from_chars(steamid64.data(), steamid64.data() + steamid64.size(), sid);
    }
    constexpr uint64_t kBase = 76561197960265728ull;
    const uint32_t account_id = (sid > kBase) ? static_cast<uint32_t>(sid - kBase) : 0;

    if (account_id > 0) {
        HKEY hk = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", 0, KEY_READ, &hk) == ERROR_SUCCESS && hk) {
            wchar_t buf[1024]{};
            DWORD cb = sizeof(buf) - sizeof(wchar_t);
            DWORD type = 0;
            LONG rc = RegQueryValueExW(hk, L"SteamPath", nullptr, &type, reinterpret_cast<BYTE*>(buf), &cb);
            RegCloseKey(hk);
            if (rc == ERROR_SUCCESS && type == REG_SZ && cb >= sizeof(wchar_t)) {
                size_t wlen = cb / sizeof(wchar_t);
                buf[wlen] = L'\0';
                while (wlen > 0 && buf[wlen - 1] == L'\0') --wlen;
                fs::path steam_root(std::wstring(buf, wlen));
                fs::path steam_userdata_dir = steam_root / L"userdata";
                fs::path acct_dir = steam_userdata_dir / std::to_wstring(account_id);
                std::error_code ec;
                if (fs::is_directory(acct_dir, ec) && !has_reparse_point(steam_userdata_dir, acct_dir)) {
                    fs::path cfg_dir = acct_dir / L"730" / L"local" / L"cfg";
                    fs::create_directories(cfg_dir, ec);
                    if (fs::is_directory(cfg_dir, ec) && !has_reparse_point(steam_userdata_dir, cfg_dir)) {
                        return cfg_dir;
                    }
                }
            }
        }
    }

    return fs::path(utf::to_wide(game_dir)) / L"csgo" / L"cfg";
}

std::unordered_map<std::string, FileEntry> scan_local_cfg_files(
    const fs::path& local_cfg_dir,
    const fs::path& game_cfg_dir
) {
    std::unordered_map<std::string, FileEntry> out;
    auto scan_dir = [&](const fs::path& dir, const fs::path& stop_root, const std::string& scope) {
        std::error_code ec;
        if (!fs::is_directory(dir, ec) || has_reparse_point(stop_root, dir)) return;
        for (const auto& entry : fs::directory_iterator(dir, ec)) {
            if (ec) break;
            if (!entry.is_regular_file(ec)) continue;
            const fs::path fp = entry.path();
            if (is_reparse_point(fp)) continue;
            const std::string fname = utf::to_utf8(fp.filename().wstring());
            std::string canonical;
            if (!valid_cloud_path(scope + "/" + fname, canonical)) continue;
            std::vector<uint8_t> bytes;
            if (!read_safe_cfg_bytes(fp, bytes)) continue;
            const std::string sha = sha256_bytes_hex(bytes.data(), bytes.size());
            if (sha.size() != 64) continue;
            FileEntry fe;
            fe.rel_path = canonical;
            fe.sha256 = sha;
            fe.size_bytes = bytes.size();
            fe.mtime = get_file_mtime_unix(fp);
            out[canonical] = std::move(fe);
        }
    };

    const fs::path game_root = game_cfg_dir.parent_path().parent_path();
    const fs::path local_stop = is_path_inside_root(game_root, local_cfg_dir) ? game_root : local_cfg_dir;
    scan_dir(local_cfg_dir, local_stop, "local");

    std::error_code eq_ec;
    if (!fs::equivalent(local_cfg_dir, game_cfg_dir, eq_ec)) {
        scan_dir(game_cfg_dir, game_root, "game");
    }
    return out;
}

SyncResult perform_sync(
    const std::string& web_base_url,
    const std::string& session_cookie,
    const std::string& steamid64,
    const std::string& game_dir,
    SyncMode mode
) {
    SyncResult res;
    if (!protocol::is_valid_steamid64_str(steamid64)) {
        res.status = "unauthorized";
        res.error = "invalid_steamid64";
        return res;
    }
    if (session_cookie.empty()) {
        res.status = "unauthorized";
        res.error = "sign_in_required";
        return res;
    }
    if (!is_safe_cookie_value(session_cookie)) {
        res.status = "unauthorized";
        res.error = "invalid_session_cookie";
        return res;
    }
    if (baseline_file_path(steamid64).empty()) {
        res.status = "error";
        res.error = "invalid_baseline_path";
        return res;
    }
    if (!game::is_safe_game_dir(game_dir, false)) {
        res.status = "error";
        res.error = "unsafe_game_dir";
        return res;
    }

    const fs::path game_root = fs::path(utf::to_wide(game_dir));
    const fs::path local_cfg_dir = resolve_local_cfg_dir(steamid64, game_dir);
    const fs::path game_cfg_dir = game_root / L"csgo" / L"cfg";
    if (has_reparse_point(game_root, game_cfg_dir)) {
        res.status = "error";
        res.error = "unsafe_game_dir";
        return res;
    }
    res.local_cfg_dir = utf::to_utf8(local_cfg_dir.wstring());

    HINTERNET sess = WinHttpOpen(L"RebornClient-Cloud/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                 WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!sess) {
        res.status = "error";
        res.error = "winhttp_open_failed";
        return res;
    }

    HttpResp mr = http_request(sess, web_base_url + "/api/cloud/manifest", L"GET",
                               session_cookie, L"", nullptr, 0, 512 * 1024);
    if (!mr.network_ok) {
        WinHttpCloseHandle(sess);
        res.status = "offline";
        res.error = "cloud_unreachable";
        return res;
    }
    if (mr.status == 401 || mr.status == 403) {
        WinHttpCloseHandle(sess);
        res.status = "unauthorized";
        res.error = "unauthorized";
        return res;
    }
    if (mr.status != 200) {
        WinHttpCloseHandle(sess);
        res.status = "error";
        res.error = "http_" + std::to_string(mr.status);
        return res;
    }

    std::unordered_map<std::string, FileEntry> remote_files;
    try {
        std::string body_str(reinterpret_cast<const char*>(mr.body.data()), mr.body.size());
        auto j = nlohmann::json::parse(body_str);
        if (!j.is_object() || !j.value("ok", false)) {
            WinHttpCloseHandle(sess);
            res.status = "error";
            res.error = "bad_manifest";
            return res;
        }
        res.quota_bytes = j.value("quota_bytes", kQuotaBytes);
        res.used_bytes = j.value("used_bytes", 0ull);
        if (j.contains("files") && j["files"].is_array()) {
            for (const auto& f : j["files"]) {
                if (!f.is_object()) continue;
                std::string canon;
                if (!valid_cloud_path(f.value("rel_path", ""), canon)) continue;
                FileEntry e;
                e.rel_path = canon;
                e.sha256 = f.value("sha256", "");
                e.size_bytes = f.value("size_bytes", 0ull);
                e.mtime = f.value("client_mtime", 0ll);
                e.revision = f.value("revision", 0ull);
                if (e.sha256.size() == 64) remote_files[canon] = std::move(e);
            }
        }
    } catch (...) {
        WinHttpCloseHandle(sess);
        res.status = "error";
        res.error = "manifest_parse_error";
        return res;
    }

    int64_t prev_sync_unix = 0;
    auto baseline = load_baseline(steamid64, prev_sync_unix);
    auto local_files = scan_local_cfg_files(local_cfg_dir, game_cfg_dir);

    if (mode == SyncMode::StatusOnly) {
        WinHttpCloseHandle(sess);
        res.ok = true;
        res.status = "synced";
        res.last_sync_unix = prev_sync_unix;
        for (const auto& [_, e] : remote_files) res.files.push_back(e);
        std::sort(res.files.begin(), res.files.end(), [](const FileEntry& a, const FileEntry& b) {
            return a.rel_path < b.rel_path;
        });
        return res;
    }

    SyncPlan plan = compute_sync_plan(baseline, local_files, remote_files, mode);
    if (!plan.conflicts.empty()) {
        WinHttpCloseHandle(sess);
        res.ok = false;
        res.status = "conflict";
        res.conflicts = std::move(plan.conflicts);
        res.last_sync_unix = prev_sync_unix;
        for (const auto& [_, e] : remote_files) res.files.push_back(e);
        return res;
    }

    for (const auto& rel : plan.downloads) {
        const auto rit = remote_files.find(rel);
        if (rit == remote_files.end()) continue;
        std::string url = web_base_url + "/api/cloud/file?path=" + url_encode_query_val(rel);
        HttpResp dr = http_request(sess, url, L"GET", session_cookie, L"", nullptr, 0, kMaxFileBytes + 1024);
        if (!dr.network_ok || dr.status != 200 || dr.body.empty()) {
            WinHttpCloseHandle(sess);
            res.status = "error";
            res.error = "download_failed:" + rel;
            return res;
        }
        const std::string actual_sha = sha256_bytes_hex(dr.body.data(), dr.body.size());
        if (actual_sha != rit->second.sha256) {
            WinHttpCloseHandle(sess);
            res.status = "error";
            res.error = "download_sha_mismatch:" + rel;
            return res;
        }
        fs::path root;
        fs::path target = resolve_target_path(rel, local_cfg_dir, game_cfg_dir, root);
        const fs::path stop_root = is_path_inside_root(game_root, target) ? game_root : root;
        if (!write_cfg_atomic(steamid64, rel, root, stop_root, target, dr.body, rit->second.mtime)) {
            WinHttpCloseHandle(sess);
            res.status = "error";
            res.error = "write_failed:" + rel;
            return res;
        }
        baseline[rel] = rit->second;
        local_files[rel] = rit->second;
        res.downloaded_count++;
    }

    for (const auto& rel : plan.uploads) {
        const auto lit = local_files.find(rel);
        if (lit == local_files.end()) continue;
        fs::path root;
        fs::path target = resolve_target_path(rel, local_cfg_dir, game_cfg_dir, root);
        std::vector<uint8_t> bytes;
        if (!read_safe_cfg_bytes(target, bytes)) continue;

        const std::string sha = sha256_bytes_hex(bytes.data(), bytes.size());
        const int64_t mtime = lit->second.mtime;
        std::wstring extra_hdrs =
            L"Content-Type: application/octet-stream\r\n"
            L"X-Cloud-Sha256: " + utf::to_wide(sha) + L"\r\n"
            L"X-Cloud-Mtime: " + std::to_wstring(mtime) + L"\r\n";

        std::string url = web_base_url + "/api/cloud/file?path=" + url_encode_query_val(rel);
        HttpResp ur = http_request(sess, url, L"PUT", session_cookie, extra_hdrs,
                                   bytes.data(), bytes.size(), 64 * 1024);
        if (!ur.network_ok || ur.status != 200) {
            WinHttpCloseHandle(sess);
            res.status = "error";
            res.error = "upload_failed:" + rel + ":http_" + std::to_string(ur.status);
            return res;
        }
        try {
            std::string bs(reinterpret_cast<const char*>(ur.body.data()), ur.body.size());
            auto uj = nlohmann::json::parse(bs);
            FileEntry updated = lit->second;
            updated.sha256 = sha;
            updated.revision = uj.value("revision", updated.revision + 1);
            res.used_bytes = uj.value("used_bytes", res.used_bytes);
            res.quota_bytes = uj.value("quota_bytes", res.quota_bytes);
            remote_files[rel] = updated;
            baseline[rel] = updated;
            res.uploaded_count++;
        } catch (...) {}
    }

    for (const auto& [rel, le] : local_files) {
        auto rit = remote_files.find(rel);
        if (rit != remote_files.end() && rit->second.sha256 == le.sha256) {
            baseline[rel] = rit->second;
        }
    }

    WinHttpCloseHandle(sess);

    const int64_t now_unix = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    save_baseline(steamid64, now_unix, baseline);

    res.ok = true;
    res.status = "synced";
    res.last_sync_unix = now_unix;
    res.used_bytes = 0;
    for (const auto& [_, e] : remote_files) {
        res.used_bytes += e.size_bytes;
        res.files.push_back(e);
    }
    std::sort(res.files.begin(), res.files.end(), [](const FileEntry& a, const FileEntry& b) {
        return a.rel_path < b.rel_path;
    });
    return res;
}

}
