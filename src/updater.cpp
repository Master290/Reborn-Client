#include "updater.hpp"
#include "config.hpp"
#include "game.hpp"
#include "utf.hpp"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <winhttp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <vector>

namespace updater {

namespace fs = std::filesystem;

namespace {

constexpr uint64_t kMaxUpdateFileBytes = 256ull * 1024ull * 1024ull;
constexpr size_t kChunkBytes = 65536;

bool hex_to_bytes(std::string_view hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2 != 0) return false;
    out.resize(hex.size() / 2);
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < out.size(); ++i) {
        int hi = nib(hex[i * 2]);
        int lo = nib(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

class Sha256Cng {
public:
    Sha256Cng() {
        if (BCryptOpenAlgorithmProvider(&alg_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return;
        DWORD obj_len = 0, cb = 0;
        if (BCryptGetProperty(alg_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len),
                              sizeof(obj_len), &cb, 0) != 0) return;
        obj_.resize(obj_len);
        if (BCryptCreateHash(alg_, &hash_, obj_.data(), obj_len, nullptr, 0, 0) == 0) ok_ = true;
    }
    ~Sha256Cng() {
        if (hash_) BCryptDestroyHash(hash_);
        if (alg_) BCryptCloseAlgorithmProvider(alg_, 0);
    }
    bool valid() const { return ok_; }
    bool update(const uint8_t* data, size_t len) {
        if (!ok_) return false;
        if (len == 0) return true;
        return BCryptHashData(hash_, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) == 0;
    }
    bool finish_bytes(std::array<uint8_t, 32>& out) {
        if (!ok_) return false;
        return BCryptFinishHash(hash_, out.data(), static_cast<ULONG>(out.size()), 0) == 0;
    }
    std::string finish_hex() {
        std::array<uint8_t, 32> d{};
        if (!finish_bytes(d)) return {};
        static const char* kHex = "0123456789abcdef";
        std::string s(64, '0');
        for (size_t i = 0; i < 32; ++i) {
            s[i * 2] = kHex[(d[i] >> 4) & 0xF];
            s[i * 2 + 1] = kHex[d[i] & 0xF];
        }
        return s;
    }

private:
    BCRYPT_ALG_HANDLE alg_{nullptr};
    BCRYPT_HASH_HANDLE hash_{nullptr};
    std::vector<uint8_t> obj_;
    bool ok_{false};
};

bool compute_file_sha256_hex(const fs::path& p, uint64_t& out_size, std::string& out_hex) {
    out_size = 0;
    out_hex.clear();
    std::error_code ec;
    if (!fs::is_regular_file(p, ec)) return false;
    out_size = fs::file_size(p, ec);
    if (ec) return false;
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return false;
    Sha256Cng h;
    if (!h.valid()) return false;
    std::vector<uint8_t> buf(kChunkBytes);
    while (ifs) {
        ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const auto got = static_cast<size_t>(ifs.gcount());
        if (got == 0) break;
        if (!h.update(buf.data(), got)) return false;
    }
    out_hex = h.finish_hex();
    return out_hex.size() == 64;
}

bool is_path_inside_root(const fs::path& root, const fs::path& candidate) {
    std::wstring r = root.lexically_normal().wstring();
    std::wstring c = candidate.lexically_normal().wstring();
    for (auto& ch : r) ch = towlower(ch);
    for (auto& ch : c) ch = towlower(ch);
    if (!r.empty() && r.back() != L'\\') r.push_back(L'\\');
    return c.size() > r.size() && c.compare(0, r.size(), r) == 0;
}

bool is_reparse_point(const fs::path& p) {
    DWORD attr = GetFileAttributesW(p.wstring().c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

bool has_reparse_point(const fs::path& root, const fs::path& target) {
    fs::path cur = target;
    std::wstring root_norm = root.lexically_normal().wstring();
    for (auto& ch : root_norm) ch = towlower(ch);
    while (!root_norm.empty() && root_norm.back() == L'\\') root_norm.pop_back();

    for (int depth = 0; depth < 64; ++depth) {
        if (is_reparse_point(cur)) {
            return true;
        }
        std::wstring cur_norm = cur.lexically_normal().wstring();
        for (auto& ch : cur_norm) ch = towlower(ch);
        while (!cur_norm.empty() && cur_norm.back() == L'\\') cur_norm.pop_back();
        if (!root_norm.empty() && cur_norm.size() <= root_norm.size()) break;
        fs::path parent = cur.parent_path();
        if (parent == cur || parent.empty()) break;
        cur = parent;
    }
    return false;
}

std::wstring get_current_exe_path() {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) return {};
        if (len < buf.size()) {
            buf.resize(len);
            return buf;
        }
        if (buf.size() >= 32768) return {};
        buf.resize(std::min<size_t>(buf.size() * 2, 32768));
    }
}

bool is_reserved_name(std::string_view seg) {

    const size_t dot = seg.find('.');
    std::string_view stem = (dot == std::string_view::npos) ? seg : seg.substr(0, dot);

    while (!stem.empty() && (stem.back() == ' ' || stem.back() == '.')) {
        stem.remove_suffix(1);
    }
    if (stem.size() < 3 || stem.size() > 4) return false;
    std::string up(stem);
    for (char& c : up) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    if (up == "CON" || up == "PRN" || up == "AUX" || up == "NUL") return true;
    if (up.size() == 4 &&
        (up.compare(0, 3, "COM") == 0 || up.compare(0, 3, "LPT") == 0) &&
        up[3] >= '0' && up[3] <= '9') {
        return true;
    }
    return false;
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

bool http_get_string(const std::string& full_url, size_t max_bytes, std::string& out_body, std::string& out_err) {
    out_body.clear();
    ParsedUrl u{};
    if (!crack_url(full_url, u)) {
        out_err = "invalid_url";
        return false;
    }
    HINTERNET sess = WinHttpOpen(L"RebornClient-Updater/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                 WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!sess) {
        out_err = "winhttp_open_failed";
        return false;
    }
    HINTERNET conn = WinHttpConnect(sess, u.host.c_str(), u.port, 0);
    if (!conn) {
        WinHttpCloseHandle(sess);
        out_err = "connect_failed";
        return false;
    }
    HINTERNET req = WinHttpOpenRequest(conn, L"GET", u.path.c_str(), nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                       u.is_https ? WINHTTP_FLAG_SECURE : 0);
    if (!req) {
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(sess);
        out_err = "request_failed";
        return false;
    }
    DWORD no_redir = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &no_redir, sizeof(no_redir));
    WinHttpSetTimeouts(req, 4000, 5000, 5000, 15000);

    bool ok = false;
    if (WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(req, nullptr)) {
        DWORD status = 0, sz = sizeof(status);
        if (WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX) &&
            status == 200) {
            DWORD avail = 0;
            bool read_err = false;
            for (;;) {
                if (!WinHttpQueryDataAvailable(req, &avail)) {
                    out_err = "read_failed";
                    read_err = true;
                    break;
                }
                if (avail == 0) break;
                if (out_body.size() + avail > max_bytes) {
                    out_err = "response_too_large";
                    read_err = true;
                    break;
                }
                const size_t off = out_body.size();
                out_body.resize(off + avail);
                DWORD rd = 0;
                if (!WinHttpReadData(req, out_body.data() + off, avail, &rd)) {
                    out_err = "read_failed";
                    read_err = true;
                    break;
                }
                out_body.resize(off + rd);
            }
            if (!read_err) ok = true;
        } else {
            out_err = "http_" + std::to_string(status);
        }
    } else {
        out_err = "network_unreachable";
    }

    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conn);
    WinHttpCloseHandle(sess);
    return ok;
}

bool download_verified_file(
    HINTERNET sess,
    const std::string& full_url,
    const UpdateFile& file,
    const fs::path& dst_part,
    const std::atomic<bool>* cancel_flag,
    uint64_t& cumulative_done,
    std::function<void(uint64_t, double)> on_chunk,
    std::string& out_err
) {
    ParsedUrl u{};
    if (!crack_url(full_url, u)) {
        out_err = "invalid_download_url";
        return false;
    }
    std::error_code ec;
    fs::create_directories(dst_part.parent_path(), ec);
    fs::remove(dst_part, ec);

    HINTERNET conn = WinHttpConnect(sess, u.host.c_str(), u.port, 0);
    if (!conn) {
        out_err = "connect_failed";
        return false;
    }
    HINTERNET req = WinHttpOpenRequest(conn, L"GET", u.path.c_str(), nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                       u.is_https ? WINHTTP_FLAG_SECURE : 0);
    if (!req) {
        WinHttpCloseHandle(conn);
        out_err = "request_failed";
        return false;
    }
    DWORD no_redir = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &no_redir, sizeof(no_redir));
    WinHttpSetTimeouts(req, 5000, 6000, 10000, 60000);

    bool ok = false;
    std::ofstream ofs(dst_part, std::ios::binary | std::ios::trunc);
    Sha256Cng hasher;
    uint64_t received = 0;
    auto t_start = std::chrono::steady_clock::now();

    if (ofs && hasher.valid() &&
        WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(req, nullptr)) {
        DWORD status = 0, st_sz = sizeof(status);
        if (WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &status, &st_sz, WINHTTP_NO_HEADER_INDEX) &&
            status == 200) {
            std::vector<uint8_t> buf(kChunkBytes);
            DWORD avail = 0;
            bool failed = false;
            for (;;) {
                if (cancel_flag && cancel_flag->load()) {
                    out_err = "cancelled";
                    failed = true;
                    break;
                }
                if (!WinHttpQueryDataAvailable(req, &avail)) {
                    out_err = "read_failed";
                    failed = true;
                    break;
                }
                if (avail == 0) break;
                while (avail > 0) {
                    const DWORD to_read = static_cast<DWORD>(std::min<size_t>(avail, buf.size()));
                    DWORD rd = 0;
                    if (!WinHttpReadData(req, buf.data(), to_read, &rd)) {
                        out_err = "read_failed";
                        failed = true;
                        break;
                    }
                    if (rd == 0) break;
                    received += rd;
                    if (received > file.size_bytes || received > kMaxUpdateFileBytes) {
                        out_err = "size_exceeded";
                        failed = true;
                        break;
                    }
                    ofs.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(rd));
                    if (!ofs || !hasher.update(buf.data(), rd)) {
                        out_err = "disk_or_hash_error";
                        failed = true;
                        break;
                    }
                    cumulative_done += rd;
                    avail -= rd;
                    const double elapsed = std::max(0.05, std::chrono::duration<double>(
                        std::chrono::steady_clock::now() - t_start).count());
                    if (on_chunk) on_chunk(cumulative_done, static_cast<double>(received) / elapsed);
                }
                if (failed) break;
            }
            ofs.flush();
            ofs.close();
            if (!failed) {
                if (received != file.size_bytes) {
                    out_err = "size_mismatch";
                } else {
                    const std::string actual_sha = hasher.finish_hex();
                    if (actual_sha != file.sha256) {
                        out_err = "sha256_mismatch";
                    } else {
                        ok = true;
                    }
                }
            }
        } else {
            out_err = "http_" + std::to_string(status);
        }
    } else {
        out_err = "network_error";
    }

    if (ofs.is_open()) ofs.close();
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conn);
    if (!ok) {
        fs::remove(dst_part, ec);
    }
    return ok;
}

bool download_verified(
    HINTERNET sess,
    const std::string& web_base_url,
    const std::vector<std::string>& cdn_mirrors,
    const UpdateFile& file,
    const fs::path& dst_part,
    const std::atomic<bool>* cancel_flag,
    uint64_t& cumulative_done,
    std::function<void(uint64_t, double)> on_chunk,
    std::string& out_err
) {
    for (const auto& mirror : cdn_mirrors) {
        const std::string cdn_url = build_cdn_update_url(mirror, file.url);
        if (cdn_url.empty()) continue;
        const uint64_t saved_done = cumulative_done;
        std::string cdn_err;
        if (download_verified_file(sess, cdn_url, file, dst_part, cancel_flag, cumulative_done, on_chunk, cdn_err)) {
            return true;
        }
        cumulative_done = saved_done;
        if (cdn_err == "cancelled") {
            out_err = "cancelled";
            return false;
        }
    }
    return download_verified_file(
        sess, web_base_url + file.url, file, dst_part, cancel_flag, cumulative_done, on_chunk, out_err
    );
}

bool parse_update_file(const nlohmann::json& j, bool require_rel, UpdateFile& out) {
    if (!j.is_object()) return false;
    out.file_id = j.value("file_id", "");
    out.rel_path = j.value("rel_path", "");
    out.url = j.value("url", "");
    out.sha256 = j.value("sha256", "");
    out.size_bytes = j.value("size_bytes", 0ull);
    out.required = j.value("required", true);
    if (out.file_id.empty() || out.file_id.size() > 128) return false;
    if (!is_safe_update_url(out.url)) return false;
    if (!is_valid_sha256_hex(out.sha256)) return false;
    if (out.size_bytes == 0 || out.size_bytes > kMaxUpdateFileBytes) return false;
    if (require_rel && !is_safe_game_rel_path(out.rel_path)) return false;
    return true;
}

}

nlohmann::json CheckResult::to_json() const {
    return {
        {"ok", ok},
        {"signature_verified", signature_verified},
        {"has_launcher_update", has_launcher_update},
        {"has_game_update", has_game_update},
        {"has_any_update", has_any_update()},
        {"total_download_bytes", total_download_bytes},
        {"error", error},
        {"current_launcher_build", kCurrentLauncherBuild},
        {"current_launcher_version", kCurrentLauncherVersion},
        {"remote_launcher_build", manifest.launcher_build},
        {"remote_launcher_version", manifest.launcher_version},
        {"remote_game_build", manifest.game_build},
        {"remote_game_version", manifest.game_version},
        {"published_at", manifest.published_at},
        {"notes_en", manifest.notes_en},
        {"notes_ru", manifest.notes_ru},
        {"pending_game_files_count", pending_game_files.size()},
    };
}

nlohmann::json Progress::to_json() const {
    return {
        {"active", active},
        {"stage", stage},
        {"current_file", current_file},
        {"file_index", file_index},
        {"file_total", file_total},
        {"bytes_done", bytes_done},
        {"bytes_total", bytes_total},
        {"speed_bps", speed_bps},
        {"restart_required", restart_required},
        {"applied_game_build", applied_game_build},
        {"error", error},
    };
}

bool is_valid_sha256_hex(std::string_view hex) {
    if (hex.size() != 64) return false;
    for (unsigned char c : hex) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

bool is_safe_update_url(std::string_view url) {
    constexpr std::string_view kPrefix = "/api/updates/files/";
    if (url.size() <= kPrefix.size() || url.substr(0, kPrefix.size()) != kPrefix) return false;
    std::string_view rest = url.substr(kPrefix.size());
    if (rest.empty() || rest.size() > 128 || rest.front() == '.' || rest.find("..") != std::string_view::npos) {
        return false;
    }
    for (unsigned char c : rest) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

bool is_safe_cdn_base_url(std::string_view url) {
    if (url.empty() || url.size() > 256) return false;
    if (url.find('?') != std::string_view::npos ||
        url.find('#') != std::string_view::npos ||
        url.find('\\') != std::string_view::npos ||
        url.find("..") != std::string_view::npos) {
        return false;
    }
    const auto orig = config::parse_url_origin(url);
    if (!orig.has_value() || !orig->valid()) return false;
    if (orig->scheme != "https") return false;
    if (config::is_loopback_host(orig->host)) return false;

    const size_t sep = url.find("://");
    const size_t path_pos = url.find('/', sep + 3);
    if (path_pos != std::string_view::npos) {
        std::string_view p = url.substr(path_pos);
        while (!p.empty() && p.back() == '/') p.remove_suffix(1);
        bool prev_slash = false;
        for (unsigned char c : p) {
            if (c == '/') {
                if (prev_slash) return false;
                prev_slash = true;
                continue;
            }
            prev_slash = false;
            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
            if (!ok) return false;
        }
    }
    return true;
}

std::string build_cdn_update_url(std::string_view cdn_base_url, std::string_view update_url) {
    if (!is_safe_cdn_base_url(cdn_base_url) || !is_safe_update_url(update_url)) {
        return {};
    }
    while (!cdn_base_url.empty() && cdn_base_url.back() == '/') {
        cdn_base_url.remove_suffix(1);
    }

    constexpr std::string_view kApiPrefix = "/api";
    std::string out;
    out.reserve(cdn_base_url.size() + update_url.size());
    out.append(cdn_base_url);
    out.append(update_url.substr(kApiPrefix.size()));
    return out;
}

bool parse_signed_cdn_mirrors(
    const nlohmann::json& m,
    std::string& out_primary,
    std::vector<std::string>& out_mirrors
) {
    out_primary.clear();
    out_mirrors.clear();
    constexpr size_t kMaxCdnMirrors = 8;

    auto push_unique = [&](std::string cdn) -> bool {
        if (cdn.empty()) return true;
        if (!is_safe_cdn_base_url(cdn)) return false;
        while (!cdn.empty() && cdn.back() == '/') cdn.pop_back();
        if (std::find(out_mirrors.begin(), out_mirrors.end(), cdn) == out_mirrors.end()) {
            if (out_mirrors.size() >= kMaxCdnMirrors) return false;
            out_mirrors.push_back(std::move(cdn));
        }
        return true;
    };

    if (m.contains("cdn_mirrors") && !m["cdn_mirrors"].is_null()) {
        if (!m["cdn_mirrors"].is_array() || m["cdn_mirrors"].size() > kMaxCdnMirrors) {
            return false;
        }
        for (const auto& entry : m["cdn_mirrors"]) {
            if (!entry.is_string()) return false;
            if (!push_unique(entry.get<std::string>())) return false;
        }
    }

    if (m.contains("cdn_base_url") && !m["cdn_base_url"].is_null()) {
        if (!m["cdn_base_url"].is_string()) return false;
        if (!push_unique(m["cdn_base_url"].get<std::string>())) return false;
    }

    if (!out_mirrors.empty()) {
        out_primary = out_mirrors.front();
    }
    return true;
}

bool is_safe_game_rel_path(std::string_view rel) {
    if (rel.empty() || rel.size() > 240) return false;
    if (rel.front() == '/' || rel.front() == '\\' ||
        rel.find('\\') != std::string_view::npos ||
        rel.find(':') != std::string_view::npos ||
        rel.find('\0') != std::string_view::npos) {
        return false;
    }
    size_t pos = 0;
    while (pos <= rel.size()) {
        size_t slash = rel.find('/', pos);
        std::string_view seg = (slash == std::string_view::npos)
            ? rel.substr(pos)
            : rel.substr(pos, slash - pos);
        if (seg.empty() || seg == "." || seg == "..") return false;

        if (seg.back() == '.' || seg.back() == ' ') return false;

        if (is_reserved_name(seg)) return false;
        for (unsigned char c : seg) {

            if (c < 0x20 || c > 0x7E || c == '<' || c == '>' || c == '"' ||
                c == '|' || c == '?' || c == '*') {
                return false;
            }
        }
        if (slash == std::string_view::npos) break;
        pos = slash + 1;
    }
    return true;
}

static bool verify_p256_key(
    const std::array<uint8_t, 32>& digest,
    const std::vector<uint8_t>& sig_bytes,
    std::string_view pubkey_xy_hex
) {
    if (pubkey_xy_hex.size() != 128) return false;
    std::vector<uint8_t> pk_bytes;
    if (!hex_to_bytes(pubkey_xy_hex, pk_bytes) || pk_bytes.size() != 64) return false;

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    bool verified = false;

    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) == 0 && alg) {
        struct EccPubBlob {
            BCRYPT_ECCKEY_BLOB hdr;
            uint8_t xy[64];
        } blob{};
        blob.hdr.dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
        blob.hdr.cbKey = 32;
        std::memcpy(blob.xy, pk_bytes.data(), 64);

        if (BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key,
                                reinterpret_cast<PUCHAR>(&blob), sizeof(blob), 0) == 0 && key) {
            NTSTATUS st = BCryptVerifySignature(
                key,
                nullptr,
                const_cast<PUCHAR>(digest.data()),
                static_cast<ULONG>(digest.size()),
                const_cast<PUCHAR>(sig_bytes.data()),
                static_cast<ULONG>(sig_bytes.size()),
                0
            );
            verified = (st == 0);
        }
    }

    if (key) BCryptDestroyKey(key);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return verified;
}

bool verify_p256(
    std::string_view payload,
    std::string_view signature_hex,
    std::string_view pubkey_xy_hex
) {
    if (signature_hex.size() != 128 || pubkey_xy_hex.size() != 128) return false;
    std::vector<uint8_t> sig_bytes;
    if (!hex_to_bytes(signature_hex, sig_bytes) || sig_bytes.size() != 64) return false;

    Sha256Cng hasher;
    std::array<uint8_t, 32> digest{};
    if (!hasher.valid() ||
        !hasher.update(reinterpret_cast<const uint8_t*>(payload.data()), payload.size()) ||
        !hasher.finish_bytes(digest)) {
        return false;
    }

    if (pubkey_xy_hex == std::string_view(kPinnedUpdatePubKeyHex)) {
        for (std::string_view pinned : kPinnedUpdatePubKeysHex) {
            if (verify_p256_key(digest, sig_bytes, pinned)) {
                return true;
            }
        }
        return false;
    }

    return verify_p256_key(digest, sig_bytes, pubkey_xy_hex);
}

bool verify_envelope(
    std::string_view envelope_json,
    uint64_t current_launcher_build,
    uint64_t installed_game_build,
    const std::string& game_dir,
    CheckResult& out,
    std::string_view pubkey_xy_hex,
    uint64_t min_published_at,
    int64_t now_unix_override
) {
    out = CheckResult{};
    try {
        auto env = nlohmann::json::parse(envelope_json);
        if (!env.is_object() || !env.value("ok", false)) {
            out.error = env.is_object() ? env.value("error", "server_error") : "bad_envelope";
            return false;
        }
        const std::string manifest_str = env.value("manifest_json", "");
        const std::string sig_hex = env.value("signature_hex", "");
        if (manifest_str.empty() || sig_hex.size() != 128) {
            out.error = "missing_signature";
            return false;
        }

        if (!verify_p256(manifest_str, sig_hex, pubkey_xy_hex)) {
            out.error = "invalid_signature";
            return false;
        }
        out.signature_verified = true;

        auto m = nlohmann::json::parse(manifest_str);
        if (!m.is_object() || m.value("schema_version", 0) != 1) {
            out.error = "unsupported_manifest_schema";
            return false;
        }

        out.manifest.launcher_build = m.value("launcher_build", 0ull);
        out.manifest.launcher_version = m.value("launcher_version", "");
        out.manifest.game_build = m.value("game_build", 0ull);
        out.manifest.game_version = m.value("game_version", "");
        out.manifest.published_at = m.value("published_at", 0ll);
        out.manifest.notes_en = m.value("notes_en", "");
        out.manifest.notes_ru = m.value("notes_ru", "");

        if (!parse_signed_cdn_mirrors(m, out.manifest.cdn_base_url, out.manifest.cdn_mirrors)) {
            out.error = "invalid_cdn_base_url";
            return false;
        }

        if (out.manifest.launcher_build < current_launcher_build ||
            out.manifest.game_build < installed_game_build) {
            out.error = "downgrade_rejected";
            return false;
        }

        if (out.manifest.published_at <= 0) {
            out.error = "invalid_published_at";
            return false;
        }
        if (min_published_at > 0 &&
            static_cast<uint64_t>(out.manifest.published_at) < min_published_at) {
            out.error = "rollback_rejected";
            return false;
        }
        {
            const int64_t now_unix = (now_unix_override > 0)
                ? now_unix_override
                : std::chrono::duration_cast<std::chrono::seconds>(
                      std::chrono::system_clock::now().time_since_epoch()).count();
            constexpr int64_t kMaxFutureSkewSec = 24LL * 3600LL;
            constexpr int64_t kMaxStaleSec = 90LL * 86400LL;
            if (out.manifest.published_at > now_unix + kMaxFutureSkewSec) {
                out.error = "manifest_timestamp_future";
                return false;
            }
            if (now_unix > kMaxStaleSec && out.manifest.published_at < now_unix - kMaxStaleSec) {
                out.error = "manifest_timestamp_stale";
                return false;
            }
        }

        if (m.contains("launcher") && m["launcher"].is_object()) {
            UpdateFile lf;
            if (!parse_update_file(m["launcher"], false, lf)) {
                out.error = "invalid_launcher_entry";
                return false;
            }
            out.manifest.launcher = lf;
            if (out.manifest.launcher_build > current_launcher_build) {
                out.has_launcher_update = true;
                out.total_download_bytes += lf.size_bytes;
            }
        }

        if (m.contains("game_files") && m["game_files"].is_array()) {
            if (m["game_files"].size() > 512) {
                out.error = "too_many_game_files";
                return false;
            }
            const bool dir_safe = game::is_safe_game_dir(game_dir, false);
            fs::path root = dir_safe ? fs::path(utf::to_wide(game_dir)) : fs::path{};
            for (const auto& gf_j : m["game_files"]) {
                UpdateFile gf;
                if (!parse_update_file(gf_j, true, gf)) {
                    out.error = "invalid_game_file_entry";
                    return false;
                }
                out.manifest.game_files.push_back(gf);

                bool up_to_date = false;
                if (dir_safe) {
                    fs::path local_path = root / utf::to_wide(gf.rel_path);
                    if (is_path_inside_root(root, local_path) && !has_reparse_point(root, local_path)) {
                        uint64_t lsize = 0;
                        std::string lsha;
                        up_to_date = compute_file_sha256_hex(local_path, lsize, lsha) &&
                                     lsize == gf.size_bytes && lsha == gf.sha256;
                    }
                }
                if (!up_to_date) {
                    out.pending_game_files.push_back(gf);
                    out.total_download_bytes += gf.size_bytes;
                }
            }
            if (!out.pending_game_files.empty()) {
                out.has_game_update = true;
            }
        }

        out.ok = true;
        return true;
    } catch (...) {
        out.error = "manifest_parse_failed";
        return false;
    }
}

CheckResult check_for_updates(
    const std::string& web_base_url,
    const std::string& game_dir,
    uint64_t installed_game_build,
    uint64_t current_launcher_build,
    std::string_view pubkey_xy_hex,
    uint64_t min_published_at
) {
    CheckResult out;
    std::string body, err;
    if (!http_get_string(web_base_url + "/api/updates/manifest", 512 * 1024, body, err)) {
        out.error = err;
        return out;
    }
    verify_envelope(
        body,
        current_launcher_build,
        installed_game_build,
        game_dir,
        out,
        pubkey_xy_hex,
        min_published_at
    );
    return out;
}

Progress apply_updates(
    const std::string& web_base_url,
    const std::string& game_dir,
    const CheckResult& check,
    bool game_currently_running,
    const std::atomic<bool>* cancel_flag,
    std::function<void(const Progress&)> on_progress
) {
    Progress p;
    if (!check.ok || !check.signature_verified) {
        p.stage = "error";
        p.error = "unverified_manifest";
        return p;
    }
    if (check.has_game_update && game_currently_running) {
        p.stage = "error";
        p.error = "close_game_first";
        return p;
    }
    if (check.has_game_update && !game::is_safe_game_dir(game_dir, true)) {
        p.stage = "error";
        p.error = "unsafe_game_dir";
        return p;
    }

    const size_t total_files = check.pending_game_files.size() + (check.has_launcher_update ? 1 : 0);
    if (total_files == 0) {
        p.stage = "done";
        p.applied_game_build = check.manifest.game_build;
        return p;
    }

    p.active = true;
    p.stage = "downloading";
    p.file_total = total_files;
    p.bytes_total = check.total_download_bytes;
    if (on_progress) on_progress(p);

    HINTERNET sess = WinHttpOpen(L"RebornClient-Updater/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                 WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!sess) {
        p.active = false;
        p.stage = "error";
        p.error = "winhttp_open_failed";
        return p;
    }

    const fs::path game_root = fs::path(utf::to_wide(game_dir));
    std::error_code ec;

    uint64_t cumulative_done = 0;
    size_t idx = 0;

    for (const auto& gf : check.pending_game_files) {
        idx++;
        p.file_index = idx;
        p.current_file = gf.rel_path;
        p.stage = "downloading";
        if (on_progress) on_progress(p);

        if (!is_safe_game_rel_path(gf.rel_path)) {
            WinHttpCloseHandle(sess);
            p.active = false;
            p.stage = "error";
            p.error = "unsafe_target_path";
            return p;
        }
        fs::path target = game_root / utf::to_wide(gf.rel_path);
        if (!is_path_inside_root(game_root, target) || has_reparse_point(game_root, target)) {
            WinHttpCloseHandle(sess);
            p.active = false;
            p.stage = "error";
            p.error = "unsafe_target_path";
            return p;
        }

        fs::create_directories(target.parent_path(), ec);
        if (has_reparse_point(game_root, target)) {
            WinHttpCloseHandle(sess);
            p.active = false;
            p.stage = "error";
            p.error = "unsafe_target_path";
            return p;
        }

        fs::path staged = target.parent_path() / utf::to_wide(".csreborn_upd_" + gf.sha256.substr(0, 16) + ".part");
        if (!is_path_inside_root(game_root, staged) || has_reparse_point(game_root, staged)) {
            WinHttpCloseHandle(sess);
            p.active = false;
            p.stage = "error";
            p.error = "unsafe_target_path";
            return p;
        }

        std::string err;
        bool dl_ok = download_verified(
            sess, web_base_url, check.manifest.cdn_mirrors, gf, staged, cancel_flag, cumulative_done,
            [&](uint64_t done_b, double speed) {
                p.bytes_done = done_b;
                p.speed_bps = speed;
                if (on_progress) on_progress(p);
            },
            err
        );
        if (!dl_ok) {
            WinHttpCloseHandle(sess);
            p.active = false;
            p.stage = "error";
            p.error = err;
            return p;
        }

        p.stage = "applying";
        if (on_progress) on_progress(p);

        if (!is_path_inside_root(game_root, target) ||
            has_reparse_point(game_root, target) ||
            has_reparse_point(game_root, staged)) {
            fs::remove(staged, ec);
            WinHttpCloseHandle(sess);
            p.active = false;
            p.stage = "error";
            p.error = "unsafe_target_path";
            return p;
        }
        const std::wstring target_w = target.wstring();
        const std::wstring staged_w = staged.wstring();
        constexpr DWORD kClearMask = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;
        DWORD dst_attr = GetFileAttributesW(target_w.c_str());
        if (dst_attr != INVALID_FILE_ATTRIBUTES && (dst_attr & kClearMask)) {
            SetFileAttributesW(target_w.c_str(), dst_attr & ~kClearMask);
        }
        DWORD src_attr = GetFileAttributesW(staged_w.c_str());
        if (src_attr != INVALID_FILE_ATTRIBUTES && (src_attr & kClearMask)) {
            SetFileAttributesW(staged_w.c_str(), src_attr & ~kClearMask);
        }
        bool moved = false;
        for (int m_try = 0; m_try < 10; ++m_try) {
            if (MoveFileExW(staged_w.c_str(), target_w.c_str(), MOVEFILE_REPLACE_EXISTING)) {
                moved = true;
                break;
            }
            if (cancel_flag && cancel_flag->load()) break;
            if (m_try + 1 < 10) {
                DWORD retry_attr = GetFileAttributesW(target_w.c_str());
                if (retry_attr != INVALID_FILE_ATTRIBUTES && (retry_attr & kClearMask)) {
                    SetFileAttributesW(target_w.c_str(), retry_attr & ~kClearMask);
                }
                Sleep(static_cast<DWORD>(std::min(500, 120 + m_try * 60)));
            }
        }
        if (!moved) {
            fs::remove(staged, ec);
            WinHttpCloseHandle(sess);
            p.active = false;
            p.stage = "error";
            p.error = "apply_game_file_failed";
            return p;
        }
    }

    if (check.has_game_update) {
        p.applied_game_build = check.manifest.game_build;
    }

    if (check.has_launcher_update && check.manifest.launcher.has_value()) {
        const auto& lf = *check.manifest.launcher;
        idx++;
        p.file_index = idx;
        p.current_file = "csreborn-launcher.exe";
        p.stage = "downloading";
        if (on_progress) on_progress(p);

        const std::wstring exe_w = get_current_exe_path();
        if (exe_w.empty()) {
            WinHttpCloseHandle(sess);
            p.active = false;
            p.stage = "error";
            p.error = "exe_path_unavailable";
            return p;
        }
        const fs::path exe_path(exe_w);
        const fs::path staged_new = exe_path.wstring() + L".new";
        const fs::path backup_old = exe_path.wstring() + L".old";
        if (is_reparse_point(exe_path) || is_reparse_point(staged_new) || is_reparse_point(backup_old)) {
            WinHttpCloseHandle(sess);
            p.active = false;
            p.stage = "error";
            p.error = "unsafe_launcher_path";
            return p;
        }

        std::string err;
        bool dl_ok = download_verified(
            sess, web_base_url, check.manifest.cdn_mirrors, lf, staged_new, cancel_flag, cumulative_done,
            [&](uint64_t done_b, double speed) {
                p.bytes_done = done_b;
                p.speed_bps = speed;
                if (on_progress) on_progress(p);
            },
            err
        );
        if (!dl_ok) {
            WinHttpCloseHandle(sess);
            p.active = false;
            p.stage = "error";
            p.error = err;
            return p;
        }

        {
            std::ifstream pe(staged_new, std::ios::binary);
            char magic[2]{};
            pe.read(magic, 2);
            if (!pe || magic[0] != 'M' || magic[1] != 'Z' || lf.size_bytes < 64 * 1024) {
                pe.close();
                fs::remove(staged_new, ec);
                WinHttpCloseHandle(sess);
                p.active = false;
                p.stage = "error";
                p.error = "invalid_pe_binary";
                return p;
            }
        }

        p.stage = "applying";
        if (on_progress) on_progress(p);

        if (is_reparse_point(exe_path) || is_reparse_point(staged_new) || is_reparse_point(backup_old)) {
            if (!is_reparse_point(staged_new)) {
                fs::remove(staged_new, ec);
            }
            WinHttpCloseHandle(sess);
            p.active = false;
            p.stage = "error";
            p.error = "unsafe_launcher_path";
            return p;
        }

        fs::remove(backup_old, ec);
        if (!MoveFileExW(exe_path.wstring().c_str(), backup_old.wstring().c_str(), MOVEFILE_REPLACE_EXISTING)) {
            fs::remove(staged_new, ec);
            WinHttpCloseHandle(sess);
            p.active = false;
            p.stage = "error";
            p.error = "self_swap_backup_failed";
            return p;
        }
        if (!MoveFileExW(staged_new.wstring().c_str(), exe_path.wstring().c_str(), MOVEFILE_REPLACE_EXISTING)) {

            MoveFileExW(backup_old.wstring().c_str(), exe_path.wstring().c_str(), MOVEFILE_REPLACE_EXISTING);
            fs::remove(staged_new, ec);
            WinHttpCloseHandle(sess);
            p.active = false;
            p.stage = "error";
            p.error = "self_swap_replace_failed";
            return p;
        }
        p.restart_required = true;
    }

    WinHttpCloseHandle(sess);
    p.active = false;
    p.stage = "done";
    p.bytes_done = p.bytes_total;
    if (on_progress) on_progress(p);
    return p;
}

void cleanup_old_binary(bool retry) {
    const std::wstring exe_w = get_current_exe_path();
    if (exe_w.empty()) return;
    std::error_code ec;
    const fs::path old_p = exe_w + L".old";
    if (is_reparse_point(old_p) || !fs::exists(old_p, ec)) return;

    const int max_attempts = retry ? 20 : 1;
    for (int i = 0; i < max_attempts; ++i) {
        ec.clear();
        fs::remove(old_p, ec);
        if (!ec || !fs::exists(old_p, ec)) {
            break;
        }
        if (i + 1 < max_attempts) {
            Sleep(150);
        }
    }
    SHChangeNotify(SHCNE_UPDATEITEM, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, exe_w.c_str(), nullptr);
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST | SHCNF_FLUSHNOWAIT, nullptr, nullptr);
}

bool relaunch_updated_self() {
    const std::wstring exe_path = get_current_exe_path();
    if (exe_path.empty()) return false;
    std::wstring cmdline = L"\"" + exe_path + L"\" --post-update-cleanup";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe_path.c_str(), cmdline.data(), nullptr, nullptr, FALSE,
                        0, nullptr, nullptr, &si, &pi)) {
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

}
