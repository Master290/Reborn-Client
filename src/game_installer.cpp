#include "game_installer.hpp"
#include "config.hpp"
#include "game.hpp"
#include "updater.hpp"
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
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cwctype>
#include <deque>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace game_installer {

namespace fs = std::filesystem;

namespace {

constexpr size_t kIoChunkBytes = 128 * 1024;
constexpr size_t kHashChunkBytes = 4 * 1024 * 1024;
constexpr uint64_t kDiskSafetyMarginBytes = 512ull * 1024ull * 1024ull;
constexpr int kMaxRetriesPerFile = 5;
constexpr int kMaxMoveRetries = 15;
constexpr int kCdnCircuitTripFailures = 8;

std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

int category_priority(std::string_view c) {
    if (c == "reborn") return 0;
    if (c == "bin") return 1;
    return 2;
}

class Sha256Cng {
public:
    Sha256Cng() {
        if (BCryptOpenAlgorithmProvider(&alg_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return;
        DWORD obj_len = 0, cb = 0;
        if (BCryptGetProperty(alg_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len),
                              sizeof(obj_len), &cb, 0) != 0) return;
        obj_.resize(obj_len);
        ok_ = true;
    }
    ~Sha256Cng() {
        if (alg_) BCryptCloseAlgorithmProvider(alg_, 0);
    }
    bool valid() const { return ok_; }

    bool hash_file(const fs::path& p, uint64_t& out_size, std::string& out_hex,
                   const std::atomic<bool>* cancel_flag = nullptr,
                   std::atomic<uint64_t>* bytes_counter = nullptr,
                   uint64_t* out_bytes_counted = nullptr) {
        out_size = 0;
        out_hex.clear();
        if (out_bytes_counted) *out_bytes_counted = 0;
        if (!ok_) return false;

        HANDLE fh = CreateFileW(
            p.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
            nullptr
        );
        if (fh == INVALID_HANDLE_VALUE) return false;

        LARGE_INTEGER li{};
        if (!GetFileSizeEx(fh, &li) || li.QuadPart < 0) {
            CloseHandle(fh);
            return false;
        }
        out_size = static_cast<uint64_t>(li.QuadPart);

        BCRYPT_HASH_HANDLE h = nullptr;
        if (BCryptCreateHash(alg_, &h, obj_.data(), static_cast<ULONG>(obj_.size()), nullptr, 0, 0) != 0) {
            CloseHandle(fh);
            return false;
        }
        bool ok = true;
        if (out_size > 0) {
            if (buf_.size() < kHashChunkBytes) buf_.resize(kHashChunkBytes);
            for (;;) {
                if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) {
                    ok = false;
                    break;
                }
                DWORD got = 0;
                if (!ReadFile(fh, buf_.data(), static_cast<DWORD>(buf_.size()), &got, nullptr)) {
                    ok = false;
                    break;
                }
                if (got == 0) break;
                if (BCryptHashData(h, buf_.data(), got, 0) != 0) {
                    ok = false;
                    break;
                }
                if (bytes_counter) bytes_counter->fetch_add(got, std::memory_order_relaxed);
                if (out_bytes_counted) *out_bytes_counted += got;
            }
        }
        CloseHandle(fh);

        std::array<uint8_t, 32> digest{};
        if (ok && BCryptFinishHash(h, digest.data(), static_cast<ULONG>(digest.size()), 0) != 0) {
            ok = false;
        }
        BCryptDestroyHash(h);
        if (!ok) return false;
        static constexpr char kHex[] = "0123456789abcdef";
        out_hex.resize(64);
        for (size_t i = 0; i < 32; ++i) {
            out_hex[i * 2] = kHex[(digest[i] >> 4) & 0xF];
            out_hex[i * 2 + 1] = kHex[digest[i] & 0xF];
        }
        return true;
    }

    bool quick_hash_file(const fs::path& p, uint64_t expected_size, std::string& out_hex,
                         const std::atomic<bool>* cancel_flag = nullptr,
                         std::atomic<uint64_t>* bytes_counter = nullptr,
                         uint64_t* out_bytes_counted = nullptr) {
        out_hex.clear();
        if (out_bytes_counted) *out_bytes_counted = 0;
        if (!ok_ || expected_size <= kQuickHashThresholdBytes) return false;

        HANDLE fh = CreateFileW(
            p.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_RANDOM_ACCESS,
            nullptr
        );
        if (fh == INVALID_HANDLE_VALUE) return false;

        LARGE_INTEGER li{};
        if (!GetFileSizeEx(fh, &li) || li.QuadPart < 0 || static_cast<uint64_t>(li.QuadPart) != expected_size) {
            CloseHandle(fh);
            return false;
        }

        BCRYPT_HASH_HANDLE h = nullptr;
        if (BCryptCreateHash(alg_, &h, obj_.data(), static_cast<ULONG>(obj_.size()), nullptr, 0, 0) != 0) {
            CloseHandle(fh);
            return false;
        }

        bool ok = true;
        uint8_t le_size[8];
        for (int b = 0; b < 8; ++b) {
            le_size[b] = static_cast<uint8_t>((expected_size >> (b * 8)) & 0xFFu);
        }
        if (BCryptHashData(h, le_size, 8, 0) != 0) {
            ok = false;
        }

        const uint64_t offsets[4] = {
            0ull,
            expected_size / 3ull,
            (expected_size * 2ull) / 3ull,
            expected_size - kQuickHashSliceBytes,
        };
        if (quick_buf_.size() < kQuickHashSliceBytes) quick_buf_.resize(kQuickHashSliceBytes);

        for (int s = 0; ok && s < 4; ++s) {
            if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) {
                ok = false;
                break;
            }
            LARGE_INTEGER seek_pos{};
            seek_pos.QuadPart = static_cast<LONGLONG>(offsets[s]);
            if (!SetFilePointerEx(fh, seek_pos, nullptr, FILE_BEGIN)) {
                ok = false;
                break;
            }
            size_t total_got = 0;
            while (total_got < kQuickHashSliceBytes) {
                DWORD got = 0;
                const DWORD want = static_cast<DWORD>(kQuickHashSliceBytes - total_got);
                if (!ReadFile(fh, quick_buf_.data() + total_got, want, &got, nullptr) || got == 0) {
                    ok = false;
                    break;
                }
                total_got += got;
            }
            if (!ok) break;
            if (BCryptHashData(h, quick_buf_.data(), static_cast<ULONG>(kQuickHashSliceBytes), 0) != 0) {
                ok = false;
                break;
            }
            if (bytes_counter) bytes_counter->fetch_add(kQuickHashSliceBytes, std::memory_order_relaxed);
            if (out_bytes_counted) *out_bytes_counted += kQuickHashSliceBytes;
        }
        CloseHandle(fh);

        std::array<uint8_t, 32> digest{};
        if (ok && BCryptFinishHash(h, digest.data(), static_cast<ULONG>(digest.size()), 0) != 0) {
            ok = false;
        }
        BCryptDestroyHash(h);
        if (!ok) return false;

        static constexpr char kHex[] = "0123456789abcdef";
        out_hex.resize(64);
        for (size_t i = 0; i < 32; ++i) {
            out_hex[i * 2] = kHex[(digest[i] >> 4) & 0xF];
            out_hex[i * 2 + 1] = kHex[digest[i] & 0xF];
        }
        return true;
    }

    bool start_stream(BCRYPT_HASH_HANDLE& out_h) {
        if (!ok_) return false;
        return BCryptCreateHash(alg_, &out_h, obj_.data(), static_cast<ULONG>(obj_.size()), nullptr, 0, 0) == 0;
    }

    static std::string finish_stream_hex(BCRYPT_HASH_HANDLE h) {
        std::array<uint8_t, 32> digest{};
        const bool ok = (BCryptFinishHash(h, digest.data(), static_cast<ULONG>(digest.size()), 0) == 0);
        BCryptDestroyHash(h);
        if (!ok) return {};
        static constexpr char kHex[] = "0123456789abcdef";
        std::string hex(64, '0');
        for (size_t i = 0; i < 32; ++i) {
            hex[i * 2] = kHex[(digest[i] >> 4) & 0xF];
            hex[i * 2 + 1] = kHex[digest[i] & 0xF];
        }
        return hex;
    }

private:
    BCRYPT_ALG_HANDLE alg_{nullptr};
    std::vector<uint8_t> obj_;
    std::vector<uint8_t> buf_;
    std::vector<uint8_t> quick_buf_;
    bool ok_{false};
};

struct LocalFileStat {
    bool exists_regular = false;
    bool is_reparse = false;
    uint64_t size_bytes = 0;
    uint64_t mtime_100ns = 0;
};

LocalFileStat stat_local_file(const std::wstring& full_path) {
    LocalFileStat st{};
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(full_path.c_str(), GetFileExInfoStandard, &fad)) {
        return st;
    }
    if (fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
        st.is_reparse = true;
        return st;
    }
    if (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        return st;
    }
    st.exists_regular = true;
    st.size_bytes = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | static_cast<uint64_t>(fad.nFileSizeLow);
    st.mtime_100ns = (static_cast<uint64_t>(fad.ftLastWriteTime.dwHighDateTime) << 32) |
                     static_cast<uint64_t>(fad.ftLastWriteTime.dwLowDateTime);
    return st;
}

bool is_quick_hash_eligible(const DistFile& f) {
    if (f.quick_sha256.size() != 64) return false;
    if (f.category != "content") return false;
    if (f.size_bytes <= kQuickHashThresholdBytes) return false;
    const std::string low = to_lower_ascii(f.rel_path);
    if (low.size() >= 4 && low.compare(low.size() - 4, 4, ".swf") == 0) return false;
    if (low == "csgo/pak01_dir.vpk") return false;
    return true;
}

struct ScanCacheEntry {
    uint64_t size_bytes = 0;
    uint64_t mtime_100ns = 0;
    std::string sha256;
};

std::string normalize_dir_key(const std::string& game_dir) {
    std::wstring w = fs::path(utf::to_wide(game_dir)).lexically_normal().wstring();
    for (auto& ch : w) ch = towlower(ch);
    while (!w.empty() && (w.back() == L'\\' || w.back() == L'/')) w.pop_back();
    return utf::to_utf8(w);
}

fs::path scan_cache_path_for_dir(const std::string& game_dir) {
    const std::string key = normalize_dir_key(game_dir);
    uint64_t h = 14695981039346656037ull;
    for (unsigned char c : key) {
        h ^= c;
        h *= 1099511628211ull;
    }
    wchar_t name[64]{};
    std::swprintf(name, 64, L"scan_%016llx.tsv", static_cast<unsigned long long>(h));
    return config::app_data_dir() / L"scan_cache" / name;
}

bool is_reparse_point(const fs::path& p);
bool has_reparse_point(const fs::path& root, const fs::path& target);

std::unordered_map<std::string, ScanCacheEntry> load_scan_cache(const std::string& game_dir) {
    std::unordered_map<std::string, ScanCacheEntry> out;
    const fs::path p = scan_cache_path_for_dir(game_dir);
    if (has_reparse_point(config::app_data_dir(), p)) return out;
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs.is_open()) return out;

    const std::string expected_hdr = "#v1\t" + normalize_dir_key(game_dir);
    std::string line;
    if (!std::getline(ifs, line)) return out;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line != expected_hdr) return out;

    out.reserve(2600);
    while (std::getline(ifs, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        size_t t1 = line.find('\t');
        if (t1 == std::string::npos) continue;
        size_t t2 = line.find('\t', t1 + 1);
        if (t2 == std::string::npos) continue;
        size_t t3 = line.find('\t', t2 + 1);
        if (t3 == std::string::npos) continue;

        std::string rel = line.substr(0, t1);
        uint64_t sz = 0, mt = 0;
        auto r1 = std::from_chars(line.data() + t1 + 1, line.data() + t2, sz);
        auto r2 = std::from_chars(line.data() + t2 + 1, line.data() + t3, mt);
        std::string sha = line.substr(t3 + 1);
        if (r1.ec != std::errc{} || r2.ec != std::errc{} || sha.size() != 64) continue;
        out.emplace(std::move(rel), ScanCacheEntry{sz, mt, std::move(sha)});
    }
    return out;
}

void save_scan_cache(const std::string& game_dir, const std::unordered_map<std::string, ScanCacheEntry>& entries) {
    if (entries.empty()) return;
    const fs::path app_root = config::app_data_dir();
    const fs::path p = scan_cache_path_for_dir(game_dir);
    const fs::path tmp = p.parent_path() / (p.filename().wstring() + L".tmp");
    if (has_reparse_point(app_root, p) || has_reparse_point(app_root, tmp)) return;
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    if (has_reparse_point(app_root, p) || has_reparse_point(app_root, tmp)) return;
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) return;
        ofs << "#v1\t" << normalize_dir_key(game_dir) << "\n";
        for (const auto& kv : entries) {
            ofs << kv.first << '\t' << kv.second.size_bytes << '\t' << kv.second.mtime_100ns << '\t' << kv.second.sha256 << "\n";
        }
        ofs.flush();
        if (!ofs) return;
    }
    if (has_reparse_point(app_root, p) || has_reparse_point(app_root, tmp)) {
        fs::remove(tmp, ec);
        return;
    }
    MoveFileExW(tmp.c_str(), p.c_str(), MOVEFILE_REPLACE_EXISTING);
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
        if (is_reparse_point(cur)) return true;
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

struct ParsedUrl {
    bool is_https = false;
    std::wstring host;
    INTERNET_PORT port = 0;
    std::wstring base_path;
};

bool crack_base_url(const std::string& url, ParsedUrl& out) {
    const auto orig = config::parse_url_origin(url);
    if (!orig.has_value()) return false;
    if (orig->scheme != "https" && !config::is_loopback_host(orig->host)) return false;

    const std::wstring wurl = utf::to_wide(url);
    if (wurl.empty()) return false;
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{};
    wchar_t path[1024]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 1024;
    if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) return false;
    if (uc.nScheme != INTERNET_SCHEME_HTTP && uc.nScheme != INTERNET_SCHEME_HTTPS) return false;
    out.is_https = (uc.nScheme == INTERNET_SCHEME_HTTPS);
    out.host.assign(uc.lpszHostName, uc.dwHostNameLength);
    out.port = uc.nPort;
    out.base_path.assign(uc.lpszUrlPath, uc.dwUrlPathLength);
    while (!out.base_path.empty() && out.base_path.back() == L'/') out.base_path.pop_back();
    return !out.host.empty();
}

bool http_get_string(const ParsedUrl& base, const std::wstring& req_path, size_t max_bytes,
                     std::string& out_body, std::string& out_err) {
    out_body.clear();
    HINTERNET sess = WinHttpOpen(L"RebornClient-Installer/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                 WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!sess) {
        out_err = "winhttp_open_failed";
        return false;
    }
    HINTERNET conn = WinHttpConnect(sess, base.host.c_str(), base.port, 0);
    if (!conn) {
        WinHttpCloseHandle(sess);
        out_err = "connect_failed";
        return false;
    }
    std::wstring full_path = base.base_path + req_path;
    HINTERNET req = WinHttpOpenRequest(conn, L"GET", full_path.c_str(), nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                       base.is_https ? WINHTTP_FLAG_SECURE : 0);
    if (!req) {
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(sess);
        out_err = "request_failed";
        return false;
    }
    DWORD no_redir = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &no_redir, sizeof(no_redir));
    WinHttpSetTimeouts(req, 5000, 8000, 10000, 30000);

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

bool download_resumed(
    HINTERNET& conn,
    HINTERNET sess,
    const ParsedUrl& base,
    const std::wstring& path_prefix,
    const DistFile& file,
    const fs::path& staged_part,
    Sha256Cng& hasher,
    std::vector<uint8_t>& io_buf,
    const std::atomic<bool>* cancel_flag,
    std::atomic<uint64_t>& global_bytes_done,
    uint64_t& out_attempt_credited,
    std::string& out_err
) {
    out_attempt_credited = 0;
    std::error_code ec;
    fs::create_directories(staged_part.parent_path(), ec);

    uint64_t resume_offset = 0;
    if (file.size_bytes > 0 && fs::is_regular_file(staged_part, ec)) {
        uint64_t cur_sz = fs::file_size(staged_part, ec);
        if (!ec && cur_sz > 0 && cur_sz < file.size_bytes) {
            resume_offset = cur_sz;
        } else if (!ec && cur_sz == file.size_bytes) {
            uint64_t hsz = 0;
            std::string hex;
            if (hasher.hash_file(staged_part, hsz, hex, cancel_flag) &&
                hsz == file.size_bytes && hex == file.sha256) {
                global_bytes_done.fetch_add(file.size_bytes, std::memory_order_relaxed);
                out_attempt_credited += file.size_bytes;
                return true;
            }
            fs::remove(staged_part, ec);
        } else {
            fs::remove(staged_part, ec);
        }
    } else if (fs::exists(staged_part, ec)) {
        fs::remove(staged_part, ec);
    }

    if (!conn) {
        conn = WinHttpConnect(sess, base.host.c_str(), base.port, 0);
        if (!conn) {
            out_err = "connect_failed";
            return false;
        }
    }

    const std::string enc_rel = encode_url_rel_path(file.rel_path);
    const std::wstring req_path = base.base_path + path_prefix + utf::to_wide(enc_rel);
    HINTERNET req = WinHttpOpenRequest(conn, L"GET", req_path.c_str(), nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                       base.is_https ? WINHTTP_FLAG_SECURE : 0);
    if (!req) {
        out_err = "request_failed";
        return false;
    }
    DWORD no_redir = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &no_redir, sizeof(no_redir));
    WinHttpSetTimeouts(req, 8000, 10000, 15000, 60000);

    std::wstring extra_hdrs;
    if (resume_offset > 0) {
        extra_hdrs = L"Range: bytes=" + std::to_wstring(resume_offset) + L"-\r\n";
    }
    const wchar_t* hdr_ptr = extra_hdrs.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : extra_hdrs.c_str();
    const DWORD hdr_len = extra_hdrs.empty() ? 0 : static_cast<DWORD>(extra_hdrs.size());

    bool ok = false;
    bool keep_part_for_resume = false;
    if (WinHttpSendRequest(req, hdr_ptr, hdr_len, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(req, nullptr)) {
        DWORD status = 0, st_sz = sizeof(status);
        if (WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &status, &st_sz, WINHTTP_NO_HEADER_INDEX) &&
            (status == 200 || (status == 206 && resume_offset > 0))) {
            bool range_valid = true;
            if (status == 206 && resume_offset > 0) {
                wchar_t cr_buf[256]{};
                DWORD cr_sz = sizeof(cr_buf);
                if (WinHttpQueryHeaders(req, WINHTTP_QUERY_CONTENT_RANGE,
                                        WINHTTP_HEADER_NAME_BY_INDEX, cr_buf, &cr_sz, WINHTTP_NO_HEADER_INDEX)) {
                    const std::wstring expected_prefix = L"bytes " + std::to_wstring(resume_offset) + L"-";
                    if (std::wstring_view(cr_buf).rfind(expected_prefix, 0) != 0) {
                        range_valid = false;
                    }
                }
            }
            const bool resumed = (status == 206 && resume_offset > 0 && range_valid);
            if (status == 206 && !range_valid) {
                fs::remove(staged_part, ec);
                out_err = "range_mismatch";
            } else {
                if (resumed) {
                    global_bytes_done.fetch_add(resume_offset, std::memory_order_relaxed);
                    out_attempt_credited += resume_offset;
                } else {
                    resume_offset = 0;
                }

                std::ofstream ofs(
                    staged_part,
                    std::ios::binary | (resumed ? (std::ios::app | std::ios::out) : (std::ios::trunc | std::ios::out))
                );
                BCRYPT_HASH_HANDLE stream_h = nullptr;
                const bool use_stream_hash = (!resumed && hasher.start_stream(stream_h));
                uint64_t total_written = resume_offset;
                bool failed = !ofs.is_open() || (!resumed && !use_stream_hash);
                if (failed && out_err.empty()) out_err = "disk_open_failed";

                DWORD avail = 0;
                while (!failed) {
                    if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) {
                        out_err = "cancelled";
                        keep_part_for_resume = true;
                        failed = true;
                        break;
                    }
                    if (!WinHttpQueryDataAvailable(req, &avail)) {
                        out_err = "read_failed";
                        keep_part_for_resume = true;
                        failed = true;
                        break;
                    }
                    if (avail == 0) break;
                    while (avail > 0) {
                        if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) {
                            out_err = "cancelled";
                            keep_part_for_resume = true;
                            failed = true;
                            break;
                        }
                        const DWORD to_read = static_cast<DWORD>(std::min<size_t>(avail, io_buf.size()));
                        DWORD rd = 0;
                        if (!WinHttpReadData(req, io_buf.data(), to_read, &rd)) {
                            out_err = "read_failed";
                            keep_part_for_resume = true;
                            failed = true;
                            break;
                        }
                        if (rd == 0) break;
                        total_written += rd;
                        if (total_written > file.size_bytes || total_written > kMaxGameDistFileBytes) {
                            out_err = "size_exceeded";
                            failed = true;
                            break;
                        }
                        ofs.write(reinterpret_cast<const char*>(io_buf.data()), static_cast<std::streamsize>(rd));
                        if (!ofs) {
                            out_err = "disk_write_failed";
                            failed = true;
                            break;
                        }
                        if (use_stream_hash && BCryptHashData(stream_h, io_buf.data(), rd, 0) != 0) {
                            out_err = "hash_error";
                            failed = true;
                            break;
                        }
                        global_bytes_done.fetch_add(rd, std::memory_order_relaxed);
                        out_attempt_credited += rd;
                        avail -= rd;
                    }
                }
                ofs.flush();
                ofs.close();

                if (!failed) {
                    if (total_written != file.size_bytes) {
                        if (use_stream_hash) BCryptDestroyHash(stream_h);
                        out_err = "size_mismatch";
                        keep_part_for_resume = (total_written > 0 && total_written < file.size_bytes);
                    } else if (use_stream_hash) {
                        const std::string actual_sha = Sha256Cng::finish_stream_hex(stream_h);
                        if (actual_sha == file.sha256) {
                            ok = true;
                        } else {
                            out_err = "sha256_mismatch";
                        }
                    } else {

                        uint64_t hsz = 0;
                        std::string actual_sha;
                        if (hasher.hash_file(staged_part, hsz, actual_sha, cancel_flag) &&
                            hsz == file.size_bytes && actual_sha == file.sha256) {
                            ok = true;
                        } else {
                            out_err = (cancel_flag && cancel_flag->load()) ? "cancelled" : "sha256_mismatch";
                        }
                    }
                } else if (use_stream_hash) {
                    BCryptDestroyHash(stream_h);
                }
            }
        } else {
            out_err = "http_" + std::to_string(status);
            if (status == 416) {
                fs::remove(staged_part, ec);
            }
        }
    } else {
        out_err = "network_error";
        keep_part_for_resume = true;
    }

    WinHttpCloseHandle(req);
    if (!ok && !keep_part_for_resume) {
        fs::remove(staged_part, ec);
    }
    return ok;
}

std::vector<ParsedUrl> sort_cdn_mirrors(
    HINTERNET sess,
    const std::vector<ParsedUrl>& mirrors,
    const std::vector<DistFile>& pending,
    const std::atomic<bool>* cancel_flag
) {
    if (mirrors.size() <= 1 || pending.empty()) {
        return mirrors;
    }

    const DistFile* probe_file = &pending.front();
    for (const auto& f : pending) {
        if (f.size_bytes >= 65536ull) {
            probe_file = &f;
            break;
        }
    }
    const std::wstring rel_w = utf::to_wide(encode_url_rel_path(probe_file->rel_path));
    const bool use_range = (probe_file->size_bytes >= 65536ull);
    const uint64_t expected_min = use_range ? 65536ull : probe_file->size_bytes;

    std::vector<MirrorProbeSample> samples(mirrors.size());
    std::vector<std::thread> threads;
    threads.reserve(mirrors.size());

    for (size_t idx = 0; idx < mirrors.size(); ++idx) {
        threads.emplace_back([&, idx]() {
            const auto& m = mirrors[idx];
            auto t0 = std::chrono::steady_clock::now();
            HINTERNET conn = WinHttpConnect(sess, m.host.c_str(), m.port, 0);
            if (!conn) return;
            const std::wstring req_path = m.base_path + L"/game/" + rel_w;
            HINTERNET req = WinHttpOpenRequest(conn, L"GET", req_path.c_str(), nullptr,
                                               WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                               m.is_https ? WINHTTP_FLAG_SECURE : 0);
            if (!req) {
                WinHttpCloseHandle(conn);
                return;
            }
            DWORD no_redir = WINHTTP_DISABLE_REDIRECTS;
            WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &no_redir, sizeof(no_redir));
            WinHttpSetTimeouts(req, 1500, 1500, 2000, 2500);

            constexpr std::wstring_view kProbeRangeHdr = L"Range: bytes=0-65535\r\n";
            const wchar_t* hdr_ptr = use_range ? kProbeRangeHdr.data() : WINHTTP_NO_ADDITIONAL_HEADERS;
            const DWORD hdr_len = use_range ? static_cast<DWORD>(kProbeRangeHdr.size()) : 0;

            if (WinHttpSendRequest(req, hdr_ptr, hdr_len, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                WinHttpReceiveResponse(req, nullptr)) {
                DWORD status = 0, st_sz = sizeof(status);
                if (WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &st_sz, WINHTTP_NO_HEADER_INDEX) &&
                    (status == 200 || status == 206)) {
                    uint8_t buf[16384];
                    uint64_t got_total = 0;
                    bool read_ok = true;
                    while (got_total < expected_min) {
                        if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) {
                            read_ok = false;
                            break;
                        }
                        DWORD avail = 0;
                        if (!WinHttpQueryDataAvailable(req, &avail)) {
                            read_ok = false;
                            break;
                        }
                        if (avail == 0) break;
                        const DWORD want = static_cast<DWORD>(std::min<uint64_t>(
                            std::min<uint64_t>(avail, sizeof(buf)),
                            expected_min - got_total
                        ));
                        DWORD rd = 0;
                        if (!WinHttpReadData(req, buf, want, &rd) || rd == 0) {
                            read_ok = false;
                            break;
                        }
                        got_total += rd;
                    }
                    if (read_ok && got_total >= expected_min) {
                        auto t1 = std::chrono::steady_clock::now();
                        samples[idx].reachable = true;
                        samples[idx].elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
                    }
                }
            }
            WinHttpCloseHandle(req);
            WinHttpCloseHandle(conn);
        });
    }
    for (auto& th : threads) {
        if (th.joinable()) th.join();
    }

    const auto order = rank_mirrors(samples);
    std::vector<ParsedUrl> ordered;
    ordered.reserve(order.size());
    for (size_t idx : order) {
        ordered.push_back(mirrors[idx]);
    }
    return ordered;
}

}

std::vector<size_t> rank_mirrors(const std::vector<MirrorProbeSample>& samples) {
    const size_t n = samples.size();
    std::vector<size_t> reachable;
    std::vector<size_t> unreachable;
    reachable.reserve(n);
    unreachable.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        if (samples[i].reachable) {
            reachable.push_back(i);
        } else {
            unreachable.push_back(i);
        }
    }
    std::stable_sort(reachable.begin(), reachable.end(), [&](size_t a, size_t b) {
        return samples[a].elapsed_ms < samples[b].elapsed_ms;
    });
    if (reachable.size() >= 2 && samples[0].reachable && reachable.front() != 0) {
        const double fastest_ms = std::max(1.0, samples[reachable.front()].elapsed_ms);
        if (samples[0].elapsed_ms <= 600.0 && samples[0].elapsed_ms <= fastest_ms * 1.5) {
            auto it = std::find(reachable.begin(), reachable.end(), static_cast<size_t>(0));
            if (it != reachable.end()) {
                reachable.erase(it);
                reachable.insert(reachable.begin(), 0);
            }
        }
    }
    reachable.insert(reachable.end(), unreachable.begin(), unreachable.end());
    return reachable;
}

nlohmann::json InstallProgress::to_json() const {
    return {
        {"active", active},
        {"stage", stage},
        {"current_file", current_file},
        {"files_done", files_done},
        {"files_total", files_total},
        {"files_skipped", files_skipped},
        {"files_downloaded", files_downloaded},
        {"bytes_done", bytes_done},
        {"bytes_total", bytes_total},
        {"speed_bps", speed_bps},
        {"peak_bps", peak_bps},
        {"game_build", game_build},
        {"published_at", published_at},
        {"game_version", game_version},
        {"error", error},
    };
}

std::string encode_url_rel_path(std::string_view rel_path) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(rel_path.size() + 16);
    for (unsigned char c : rel_path) {
        const bool unreserved =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '/' || c == '-' ||
            c == '_' || c == '.' || c == '~';
        if (unreserved) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0xF]);
            out.push_back(kHex[c & 0xF]);
        }
    }
    return out;
}

bool verify_game_manifest(
    std::string_view envelope_json,
    DistManifest& out,
    std::string& out_err,
    std::string_view pubkey_xy_hex,
    int64_t now_unix_override,
    uint64_t min_published_at,
    uint64_t min_game_build
) {
    out = DistManifest{};
    out_err.clear();
    try {
        auto env = nlohmann::json::parse(envelope_json);
        if (!env.is_object() || !env.value("ok", false)) {
            out_err = env.is_object() ? env.value("error", "server_error") : "bad_envelope";
            return false;
        }
        const std::string manifest_str = env.value("manifest_json", "");
        const std::string sig_hex = env.value("signature_hex", "");
        if (manifest_str.empty() || sig_hex.size() != 128) {
            out_err = "missing_signature";
            return false;
        }

        if (!updater::verify_p256(manifest_str, sig_hex, pubkey_xy_hex)) {
            out_err = "invalid_signature";
            return false;
        }

        auto m = nlohmann::json::parse(manifest_str);
        if (!m.is_object() || m.value("schema_version", 0) != 1) {
            out_err = "unsupported_manifest_schema";
            return false;
        }

        out.game_build = m.value("game_build", 0ull);
        out.game_version = m.value("game_version", "");
        out.published_at = m.value("published_at", 0ll);
        if (out.published_at <= 0) {
            out_err = "invalid_published_at";
            return false;
        }
        {
            const int64_t now_unix = (now_unix_override > 0)
                ? now_unix_override
                : std::chrono::duration_cast<std::chrono::seconds>(
                      std::chrono::system_clock::now().time_since_epoch()).count();
            constexpr int64_t kMaxFutureSkewSec = 24LL * 3600LL;
            constexpr int64_t kMaxStaleSec = 365LL * 86400LL;
            if (out.published_at > now_unix + kMaxFutureSkewSec) {
                out_err = "manifest_timestamp_future";
                return false;
            }
            if (now_unix > kMaxStaleSec && out.published_at < now_unix - kMaxStaleSec) {
                out_err = "manifest_timestamp_stale";
                return false;
            }
        }
        if (min_published_at > 0 && static_cast<uint64_t>(out.published_at) < min_published_at) {
            out_err = "rollback_rejected";
            return false;
        }
        if (min_game_build > 0 && out.game_build < min_game_build) {
            out_err = "downgrade_rejected";
            return false;
        }

        if (!updater::parse_signed_cdn_mirrors(m, out.cdn_base_url, out.cdn_mirrors)) {
            out_err = "invalid_cdn_base_url";
            return false;
        }

        if (!m.contains("files") || !m["files"].is_array()) {
            out_err = "missing_files_array";
            return false;
        }
        const auto& arr = m["files"];
        if (arr.empty() || arr.size() > kMaxGameDistFiles) {
            out_err = "invalid_file_count";
            return false;
        }

        out.files.reserve(arr.size());
        std::unordered_set<std::string> seen_lower;
        seen_lower.reserve(arr.size());
        uint64_t total_b = 0;

        for (const auto& entry : arr) {
            if (!entry.is_object()) {
                out_err = "invalid_file_entry";
                return false;
            }
            DistFile f;
            f.category = entry.value("c", "");
            f.rel_path = entry.value("p", "");
            f.size_bytes = entry.value("s", 0ull);
            f.sha256 = entry.value("h", "");
            if (entry.contains("q") && entry["q"].is_string()) {
                f.quick_sha256 = entry["q"].get<std::string>();
            }

            if (f.category != "reborn" && f.category != "bin" && f.category != "content") {
                out_err = "invalid_file_category";
                return false;
            }
            if (!updater::is_safe_game_rel_path(f.rel_path)) {
                out_err = "unsafe_file_path";
                return false;
            }
            if (f.size_bytes > kMaxGameDistFileBytes) {
                out_err = "file_size_exceeded";
                return false;
            }
            if (!updater::is_valid_sha256_hex(f.sha256)) {
                out_err = "invalid_file_sha256";
                return false;
            }
            if (!f.quick_sha256.empty() && !updater::is_valid_sha256_hex(f.quick_sha256)) {
                out_err = "invalid_file_quick_sha256";
                return false;
            }
            if (!seen_lower.insert(to_lower_ascii(f.rel_path)).second) {
                out_err = "duplicate_file_path";
                return false;
            }
            total_b += f.size_bytes;
            out.files.push_back(std::move(f));
        }

        out.total_files = out.files.size();
        out.total_bytes = total_b;
        return true;
    } catch (...) {
        out_err = "manifest_parse_failed";
        return false;
    }
}

bool hash_file_quick(const std::wstring& full_path, uint64_t expected_size, std::string& out_hex) {
    Sha256Cng hasher;
    return hasher.quick_hash_file(fs::path(full_path), expected_size, out_hex);
}

void clear_scan_cache_for_dir(const std::string& game_dir) {
    std::error_code ec;
    fs::remove(scan_cache_path_for_dir(game_dir), ec);
}

std::vector<DistFile> scan_pending_files(
    const std::string& game_dir,
    const DistManifest& manifest,
    const std::atomic<bool>* cancel_flag,
    size_t& out_skipped_count,
    std::function<void(size_t, size_t, const std::string&)> on_scan_progress,
    bool use_scan_cache,
    std::function<void(uint64_t, uint64_t, double)> on_scan_bytes
) {
    out_skipped_count = 0;
    const size_t n = manifest.files.size();
    if (n == 0) return {};

    std::wstring root_w = utf::to_wide(game_dir);
    if (!root_w.empty() && root_w.back() != L'\\' && root_w.back() != L'/') {
        root_w.push_back(L'\\');
    }

    const auto existing_cache = load_scan_cache(game_dir);

    std::vector<uint64_t> weights(n, 4096ull);
    uint64_t total_weight = 0;
    for (size_t i = 0; i < n; ++i) {
        const auto& f = manifest.files[i];
        if (use_scan_cache && is_quick_hash_eligible(f)) {
            weights[i] = 4ull * kQuickHashSliceBytes;
        } else {
            weights[i] = std::max<uint64_t>(4096ull, f.size_bytes);
        }
        total_weight += weights[i];
    }

    std::vector<uint8_t> needs_download(n, 1);
    std::vector<uint64_t> matched_mtime(n, 0);
    std::atomic<size_t> next_idx{0};
    std::atomic<size_t> scanned{0};
    std::atomic<uint64_t> progress_bytes{0};
    std::atomic<uint64_t> actual_read_bytes{0};
    std::mutex cur_mu;
    std::string cur_file;

    const unsigned int hw = std::thread::hardware_concurrency();
    const unsigned int max_scan = std::max(2u, std::min<unsigned int>(4u, hw ? hw : 4u));
    const unsigned int n_threads = std::max(1u, std::min<unsigned int>(max_scan, static_cast<unsigned int>(n)));

    auto worker = [&]() {
        Sha256Cng hasher;
        for (;;) {
            if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) break;
            const size_t i = next_idx.fetch_add(1, std::memory_order_relaxed);
            if (i >= n) break;
            const auto& f = manifest.files[i];
            {
                std::lock_guard<std::mutex> lk(cur_mu);
                cur_file = f.rel_path;
            }

            std::wstring rel_w = utf::to_wide(f.rel_path);
            for (wchar_t& ch : rel_w) {
                if (ch == L'/') ch = L'\\';
            }
            const std::wstring full_w = root_w + rel_w;
            const LocalFileStat st = stat_local_file(full_w);

            bool match = false;
            uint64_t counted = 0;

            if (st.exists_regular && !st.is_reparse && st.size_bytes == f.size_bytes) {

                bool cache_hit = false;
                if (use_scan_cache && f.category != "reborn" && f.category != "bin") {
                    auto it = existing_cache.find(f.rel_path);
                    if (it != existing_cache.end() &&
                        it->second.size_bytes == f.size_bytes &&
                        it->second.mtime_100ns == st.mtime_100ns &&
                        it->second.sha256 == f.sha256) {
                        cache_hit = true;
                        match = true;
                    }
                }

                if (!cache_hit) {
                    if (use_scan_cache && is_quick_hash_eligible(f)) {
                        std::string qhex;
                        if (hasher.quick_hash_file(fs::path(full_w), f.size_bytes, qhex,
                                                   cancel_flag, &progress_bytes, &counted) &&
                            qhex == f.quick_sha256) {
                            match = true;
                        }
                        actual_read_bytes.fetch_add(counted, std::memory_order_relaxed);
                    } else {
                        uint64_t hsz = 0;
                        std::string lsha;
                        if (hasher.hash_file(fs::path(full_w), hsz, lsha,
                                             cancel_flag, &progress_bytes, &counted) &&
                            hsz == f.size_bytes && lsha == f.sha256) {
                            match = true;
                        }
                        actual_read_bytes.fetch_add(counted, std::memory_order_relaxed);
                    }
                }
            }

            if (weights[i] > counted) {
                progress_bytes.fetch_add(weights[i] - counted, std::memory_order_relaxed);
            }
            if (match) {
                needs_download[i] = 0;
                matched_mtime[i] = st.mtime_100ns;
            } else {
                needs_download[i] = 1;
            }
            scanned.fetch_add(1, std::memory_order_relaxed);
        }
    };

    std::vector<std::thread> pool;
    pool.reserve(n_threads);
    for (unsigned int t = 0; t < n_threads; ++t) pool.emplace_back(worker);

    if (on_scan_progress || on_scan_bytes) {
        auto last_ts = std::chrono::steady_clock::now();
        uint64_t last_read = 0;
        double smooth_bps = 0.0;
        while (scanned.load(std::memory_order_relaxed) < n) {
            if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(60));
            auto now = std::chrono::steady_clock::now();
            const double dt = std::chrono::duration<double>(now - last_ts).count();
            const uint64_t cur_read = actual_read_bytes.load(std::memory_order_relaxed);
            if (dt >= 0.05) {
                const uint64_t delta = (cur_read >= last_read) ? (cur_read - last_read) : 0;
                const double inst = static_cast<double>(delta) / dt;
                smooth_bps = (smooth_bps <= 1.0) ? inst : (smooth_bps * 0.6 + inst * 0.4);
                last_ts = now;
                last_read = cur_read;
            }
            if (on_scan_bytes) {
                const uint64_t cur_pb = std::min(progress_bytes.load(std::memory_order_relaxed), total_weight);
                on_scan_bytes(cur_pb, total_weight, smooth_bps);
            }
            if (on_scan_progress) {
                std::string cf;
                {
                    std::lock_guard<std::mutex> lk(cur_mu);
                    cf = cur_file;
                }
                on_scan_progress(scanned.load(std::memory_order_relaxed), n, cf);
            }
        }
    }

    for (auto& th : pool) {
        if (th.joinable()) th.join();
    }

    const bool cancelled = (cancel_flag && cancel_flag->load(std::memory_order_relaxed));
    std::vector<DistFile> pending;
    pending.reserve(n);
    std::unordered_map<std::string, ScanCacheEntry> updated_cache;
    if (!cancelled) {
        updated_cache.reserve(n);
    }

    for (size_t i = 0; i < n; ++i) {
        if (needs_download[i]) {
            pending.push_back(manifest.files[i]);
        } else {
            out_skipped_count++;
            if (!cancelled && manifest.files[i].category != "reborn" && manifest.files[i].category != "bin") {
                updated_cache.emplace(
                    manifest.files[i].rel_path,
                    ScanCacheEntry{manifest.files[i].size_bytes, matched_mtime[i], manifest.files[i].sha256}
                );
            }
        }
    }

    if (!cancelled && !updated_cache.empty()) {
        save_scan_cache(game_dir, updated_cache);
    }

    std::stable_sort(pending.begin(), pending.end(), [](const DistFile& a, const DistFile& b) {
        const int pa = category_priority(a.category);
        const int pb = category_priority(b.category);
        if (pa != pb) return pa < pb;
        return a.rel_path < b.rel_path;
    });
    return pending;
}

InstallProgress install_or_repair_game(
    const std::string& web_base_url,
    const std::string& game_dir,
    bool game_currently_running,
    const std::atomic<bool>* cancel_flag,
    std::function<void(const InstallProgress&)> on_progress,
    std::string_view pubkey_xy_hex,
    unsigned int parallel_workers,
    bool use_scan_cache,
    uint64_t min_published_at,
    uint64_t min_game_build
) {
    InstallProgress p;
    auto emit = [&]() {
        if (on_progress) on_progress(p);
    };

    if (game_currently_running) {
        p.stage = "error";
        p.error = "close_game_first";
        emit();
        return p;
    }
    if (!game::is_safe_game_dir(game_dir, false)) {
        p.stage = "error";
        p.error = "unsafe_game_dir";
        emit();
        return p;
    }

    ParsedUrl base{};
    if (!crack_base_url(web_base_url, base)) {
        p.stage = "error";
        p.error = "invalid_server_url";
        emit();
        return p;
    }

    p.active = true;
    p.stage = "fetching_manifest";
    emit();

    std::string env_body, err;
    if (!http_get_string(base, L"/api/game/manifest", 4 * 1024 * 1024, env_body, err)) {
        p.active = false;
        p.stage = "error";
        p.error = err;
        emit();
        return p;
    }

    DistManifest manifest;
    if (!verify_game_manifest(env_body, manifest, err, pubkey_xy_hex, 0, min_published_at, min_game_build)) {
        p.active = false;
        p.stage = "error";
        p.error = err;
        emit();
        return p;
    }

    p.game_build = manifest.game_build;
    p.published_at = static_cast<uint64_t>(manifest.published_at);
    p.game_version = manifest.game_version;
    p.files_total = manifest.total_files;

    const fs::path game_root = fs::path(utf::to_wide(game_dir));
    std::error_code ec;
    fs::create_directories(game_root, ec);
    if (ec || !game::is_safe_game_dir(game_dir, true)) {
        p.active = false;
        p.stage = "error";
        p.error = "cannot_create_game_dir";
        emit();
        return p;
    }

    p.stage = "scanning";
    emit();

    size_t skipped_cnt = 0;
    auto pending = scan_pending_files(
        game_dir,
        manifest,
        cancel_flag,
        skipped_cnt,
        [&](size_t sc, size_t tot, const std::string& cf) {
            p.files_done = sc;
            p.files_total = tot;
            p.current_file = cf;
            emit();
        },
        use_scan_cache,
        [&](uint64_t bd, uint64_t bt, double sbps) {
            p.bytes_done = bd;
            p.bytes_total = bt;
            p.speed_bps = sbps;
        }
    );

    if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) {
        p.active = false;
        p.stage = "cancelled";
        emit();
        return p;
    }

    p.files_skipped = skipped_cnt;
    if (pending.empty()) {
        p.active = false;
        p.stage = "done";
        p.files_done = manifest.total_files;
        p.files_total = manifest.total_files;
        p.bytes_done = 0;
        p.bytes_total = 0;
        emit();
        return p;
    }

    uint64_t pending_bytes = 0;
    for (const auto& f : pending) pending_bytes += f.size_bytes;

    ULARGE_INTEGER free_avail{}, total_disk{}, total_free{};
    const uint64_t required_with_margin =
        (pending_bytes > UINT64_MAX - kDiskSafetyMarginBytes)
            ? UINT64_MAX
            : (pending_bytes + kDiskSafetyMarginBytes);
    if (GetDiskFreeSpaceExW(game_root.wstring().c_str(), &free_avail, &total_disk, &total_free)) {
        if (free_avail.QuadPart < required_with_margin) {
            p.active = false;
            p.stage = "error";
            p.error = "insufficient_disk_space";
            emit();
            return p;
        }
    }

    p.stage = "downloading";
    p.files_total = pending.size();
    p.files_done = 0;
    p.files_downloaded = 0;
    p.bytes_total = pending_bytes;
    p.bytes_done = 0;
    emit();

    HINTERNET sess = WinHttpOpen(L"RebornClient-Installer/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                 WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!sess) {
        p.active = false;
        p.stage = "error";
        p.error = "winhttp_open_failed";
        emit();
        return p;
    }

    std::atomic<size_t> next_idx{0};
    std::atomic<size_t> files_done_atom{0};
    std::atomic<uint64_t> bytes_done_atom{0};
    std::atomic<bool> abort_flag{false};
    std::vector<uint8_t> dl_succeeded(pending.size(), 0);
    std::vector<uint64_t> dl_mtime(pending.size(), 0);
    std::mutex err_mu;
    std::string first_err;
    std::string latest_file;

    auto set_error = [&](const std::string& e) {
        std::lock_guard<std::mutex> lk(err_mu);
        if (first_err.empty()) first_err = e;
        abort_flag.store(true, std::memory_order_relaxed);
    };

    std::vector<ParsedUrl> parsed_mirrors;
    for (const auto& m_url : manifest.cdn_mirrors) {
        ParsedUrl pm{};
        if (crack_base_url(m_url, pm)) {
            parsed_mirrors.push_back(std::move(pm));
        }
    }
    const std::vector<ParsedUrl> cdn_mirrors =
        sort_cdn_mirrors(sess, parsed_mirrors, pending, cancel_flag);
    std::deque<std::atomic<int>> mirror_net_failures;
    std::deque<std::atomic<bool>> mirror_circuit_open;
    for (size_t m = 0; m < cdn_mirrors.size(); ++m) {
        mirror_net_failures.emplace_back(0);
        mirror_circuit_open.emplace_back(false);
    }

    const unsigned int n_workers = std::max(
        1u,
        std::min<unsigned int>(std::max(1u, parallel_workers), static_cast<unsigned int>(pending.size()))
    );

    auto dl_worker = [&]() {
        std::vector<HINTERNET> mirror_conns(cdn_mirrors.size(), nullptr);
        HINTERNET origin_conn = nullptr;
        Sha256Cng hasher;
        std::vector<uint8_t> io_buf(kIoChunkBytes);

        for (;;) {
            if (abort_flag.load(std::memory_order_relaxed)) break;
            if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) break;

            const size_t i = next_idx.fetch_add(1, std::memory_order_relaxed);
            if (i >= pending.size()) break;

            const auto& f = pending[i];
            {
                std::lock_guard<std::mutex> lk(err_mu);
                latest_file = f.rel_path;
            }

            if (!updater::is_safe_game_rel_path(f.rel_path)) {
                set_error("unsafe_target_path");
                break;
            }
            const fs::path target = game_root / utf::to_wide(f.rel_path);
            if (!is_path_inside_root(game_root, target) || has_reparse_point(game_root, target)) {
                set_error("unsafe_target_path");
                break;
            }
            std::error_code dec;
            fs::create_directories(target.parent_path(), dec);
            if (has_reparse_point(game_root, target)) {
                set_error("unsafe_target_path");
                break;
            }

            const fs::path staged = target.parent_path() / (target.filename().wstring() + L".csreborn.part");
            if (!is_path_inside_root(game_root, staged) || has_reparse_point(game_root, staged)) {
                set_error("unsafe_target_path");
                break;
            }

            bool file_ok = false;
            std::string last_err;
            size_t mirror_idx = 0;
            int mirror_tries = 0;
            int origin_tries = 0;

            for (;;) {
                if (abort_flag.load(std::memory_order_relaxed) ||
                    (cancel_flag && cancel_flag->load(std::memory_order_relaxed))) {
                    last_err = "cancelled";
                    break;
                }

                while (mirror_idx < cdn_mirrors.size() &&
                       mirror_circuit_open[mirror_idx].load(std::memory_order_relaxed)) {
                    ++mirror_idx;
                    mirror_tries = 0;
                }

                const bool via_cdn = (mirror_idx < cdn_mirrors.size());
                if (via_cdn) {
                    ++mirror_tries;
                } else {
                    ++origin_tries;
                }

                uint64_t attempt_credited = 0;
                file_ok = download_resumed(
                    via_cdn ? mirror_conns[mirror_idx] : origin_conn,
                    sess,
                    via_cdn ? cdn_mirrors[mirror_idx] : base,
                    via_cdn ? L"/game/" : L"/api/game/files/",
                    f, staged, hasher, io_buf, cancel_flag,
                    bytes_done_atom, attempt_credited, last_err
                );
                if (file_ok) {
                    if (via_cdn) {
                        mirror_net_failures[mirror_idx].store(0, std::memory_order_relaxed);
                    }
                    break;
                }

                if (attempt_credited > 0) {
                    bytes_done_atom.fetch_sub(attempt_credited, std::memory_order_relaxed);
                }
                if (last_err == "cancelled") break;

                if (via_cdn) {
                    if (mirror_conns[mirror_idx]) {
                        WinHttpCloseHandle(mirror_conns[mirror_idx]);
                        mirror_conns[mirror_idx] = nullptr;
                    }

                    const bool is_object_missing = (last_err == "http_404" || last_err == "http_403");
                    if (!is_object_missing) {
                        const int prev = mirror_net_failures[mirror_idx].fetch_add(1, std::memory_order_relaxed);
                        if (prev + 1 >= kCdnCircuitTripFailures) {
                            mirror_circuit_open[mirror_idx].store(true, std::memory_order_relaxed);
                        }
                    }
                    if (is_object_missing || mirror_tries >= 2 ||
                        mirror_circuit_open[mirror_idx].load(std::memory_order_relaxed)) {
                        ++mirror_idx;
                        mirror_tries = 0;
                        continue;
                    }
                    Sleep(400);
                    continue;
                }

                if (origin_conn) {
                    WinHttpCloseHandle(origin_conn);
                    origin_conn = nullptr;
                }
                if (origin_tries >= kMaxRetriesPerFile) {
                    break;
                }
                const DWORD wait_ms = (last_err == "http_429")
                    ? 2000u
                    : static_cast<DWORD>(origin_tries * 600);
                Sleep(wait_ms);
            }

            if (!file_ok) {
                if (last_err != "cancelled") {
                    set_error(last_err.empty() ? "download_failed" : last_err);
                }
                break;
            }

            if (!is_path_inside_root(game_root, target) ||
                has_reparse_point(game_root, target) ||
                has_reparse_point(game_root, staged)) {
                fs::remove(staged, dec);
                set_error("unsafe_target_path");
                break;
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
            DWORD last_move_err = 0;
            for (int m_try = 0; m_try < kMaxMoveRetries; ++m_try) {
                if (MoveFileExW(staged_w.c_str(), target_w.c_str(), MOVEFILE_REPLACE_EXISTING)) {
                    moved = true;
                    break;
                }
                last_move_err = GetLastError();
                if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) {
                    break;
                }

                if (m_try + 1 < kMaxMoveRetries) {
                    DWORD retry_attr = GetFileAttributesW(target_w.c_str());
                    if (retry_attr != INVALID_FILE_ATTRIBUTES && (retry_attr & kClearMask)) {
                        SetFileAttributesW(target_w.c_str(), retry_attr & ~kClearMask);
                    }
                    const DWORD delay_ms = static_cast<DWORD>(std::min(500, 100 + m_try * 60));
                    Sleep(delay_ms);
                }
            }
            if (!moved) {
                if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) {
                    break;
                }
                if (last_move_err != ERROR_SHARING_VIOLATION && last_move_err != ERROR_LOCK_VIOLATION) {
                    fs::remove(staged, dec);
                }
                set_error("apply_game_file_failed (win32=" + std::to_string(last_move_err) + "): " + f.rel_path);
                break;
            }

            const fs::path legacy_part = target.parent_path() / utf::to_wide(".csreborn_dl_" + f.sha256.substr(0, 16) + ".part");
            if (fs::exists(legacy_part, dec)) {
                fs::remove(legacy_part, dec);
            }

            const LocalFileStat dst_st = stat_local_file(target_w);
            if (dst_st.exists_regular && dst_st.size_bytes == f.size_bytes) {
                dl_succeeded[i] = 1;
                dl_mtime[i] = dst_st.mtime_100ns;
            }
            files_done_atom.fetch_add(1, std::memory_order_relaxed);
        }

        for (HINTERNET mc : mirror_conns) {
            if (mc) WinHttpCloseHandle(mc);
        }
        if (origin_conn) WinHttpCloseHandle(origin_conn);
    };

    std::vector<std::thread> workers;
    workers.reserve(n_workers);
    for (unsigned int t = 0; t < n_workers; ++t) workers.emplace_back(dl_worker);

    auto last_ts = std::chrono::steady_clock::now();
    uint64_t last_bytes = 0;
    double smooth_bps = 0.0;
    double peak_bps = 0.0;

    while (files_done_atom.load(std::memory_order_relaxed) < pending.size() &&
           !abort_flag.load(std::memory_order_relaxed) &&
           !(cancel_flag && cancel_flag->load(std::memory_order_relaxed))) {
        std::this_thread::sleep_for(std::chrono::milliseconds(120));
        auto now = std::chrono::steady_clock::now();
        const uint64_t cur_bytes = std::min(bytes_done_atom.load(std::memory_order_relaxed), pending_bytes);
        const double dt = std::chrono::duration<double>(now - last_ts).count();
        if (dt >= 0.08) {
            const uint64_t delta = (cur_bytes >= last_bytes) ? (cur_bytes - last_bytes) : 0;
            const double inst = static_cast<double>(delta) / dt;
            smooth_bps = (smooth_bps <= 1.0) ? inst : (smooth_bps * 0.65 + inst * 0.35);
            if (smooth_bps > peak_bps) peak_bps = smooth_bps;
            last_ts = now;
            last_bytes = cur_bytes;
        }
        p.files_done = files_done_atom.load(std::memory_order_relaxed);
        p.files_downloaded = p.files_done;
        p.bytes_done = cur_bytes;
        p.speed_bps = smooth_bps;
        p.peak_bps = peak_bps;
        {
            std::lock_guard<std::mutex> lk(err_mu);
            p.current_file = latest_file;
        }
        emit();
    }

    for (auto& th : workers) {
        if (th.joinable()) th.join();
    }
    WinHttpCloseHandle(sess);

    {
        bool any_new = false;
        for (size_t i = 0; i < pending.size(); ++i) {
            if (dl_succeeded[i] && pending[i].category != "reborn" && pending[i].category != "bin") {
                any_new = true;
                break;
            }
        }
        if (any_new) {
            auto cache = load_scan_cache(game_dir);
            for (size_t i = 0; i < pending.size(); ++i) {
                if (dl_succeeded[i] && pending[i].category != "reborn" && pending[i].category != "bin") {
                    cache[pending[i].rel_path] = ScanCacheEntry{
                        pending[i].size_bytes, dl_mtime[i], pending[i].sha256
                    };
                }
            }
            save_scan_cache(game_dir, cache);
        }
    }

    p.active = false;
    p.files_done = files_done_atom.load(std::memory_order_relaxed);
    p.files_downloaded = p.files_done;
    p.bytes_done = std::min(bytes_done_atom.load(std::memory_order_relaxed), pending_bytes);
    p.speed_bps = 0.0;
    p.peak_bps = peak_bps;

    if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) {
        p.stage = "cancelled";
    } else if (abort_flag.load(std::memory_order_relaxed)) {
        p.stage = "error";
        std::lock_guard<std::mutex> lk(err_mu);
        p.error = first_err.empty() ? "download_failed" : first_err;
    } else {
        p.stage = "done";
        p.bytes_done = pending_bytes;
    }
    emit();
    return p;
}

}
