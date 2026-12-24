#include "workshop_sync.hpp"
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
#include <objbase.h>
#include <wincodec.h>
#include <winhttp.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace workshop_sync {

namespace fs = std::filesystem;

namespace {

constexpr std::uint64_t kMinBspBytes = 1036;
constexpr std::uint64_t kMaxBspBytes = 64ull * 1024ull * 1024ull;
constexpr std::uint64_t kMaxPreviewBytes = 4ull * 1024ull * 1024ull;
constexpr std::size_t kChunkBytes = 65536;

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool ends_with_bsp(const std::string& name) {
    if (name.size() < 5) return false;
    const std::string low = to_lower_ascii(name);
    return low.size() >= 5 && low.compare(low.size() - 4, 4, ".bsp") == 0 &&
           name.find('/') == std::string::npos &&
           name.find('\\') == std::string::npos &&
           name.find("..") == std::string::npos;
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

class Sha256Hasher {
public:
    Sha256Hasher() {
        if (BCryptOpenAlgorithmProvider(&alg_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return;
        DWORD obj_len = 0, cb_res = 0;
        if (BCryptGetProperty(alg_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len),
                              sizeof(obj_len), &cb_res, 0) != 0) {
            return;
        }
        obj_buf_.resize(obj_len);
        if (BCryptCreateHash(alg_, &hash_, obj_buf_.data(), obj_len, nullptr, 0, 0) == 0) {
            ok_ = true;
        }
    }

    ~Sha256Hasher() {
        if (hash_) BCryptDestroyHash(hash_);
        if (alg_) BCryptCloseAlgorithmProvider(alg_, 0);
    }

    bool valid() const { return ok_; }

    bool update(const std::uint8_t* data, std::size_t len) {
        if (!ok_) return false;
        if (len == 0) return true;
        return BCryptHashData(hash_, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) == 0;
    }

    std::string finish_hex() {
        if (!ok_) return {};
        std::uint8_t digest[32]{};
        if (BCryptFinishHash(hash_, digest, sizeof(digest), 0) != 0) return {};
        static const char* kHex = "0123456789abcdef";
        std::string out(64, '0');
        for (int i = 0; i < 32; ++i) {
            out[i * 2] = kHex[(digest[i] >> 4) & 0xF];
            out[i * 2 + 1] = kHex[digest[i] & 0xF];
        }
        return out;
    }

private:
    BCRYPT_ALG_HANDLE alg_{nullptr};
    BCRYPT_HASH_HANDLE hash_{nullptr};
    std::vector<std::uint8_t> obj_buf_;
    bool ok_{false};
};

bool hash_bsp_file(const fs::path& p, std::uint64_t expected_size,
                                  std::string& sha_out) {
    sha_out.clear();
    if (is_reparse_point(p)) return false;
    std::error_code ec;
    if (!fs::is_regular_file(p, ec)) return false;
    const auto sz = fs::file_size(p, ec);
    if (ec || sz != expected_size || sz < kMinBspBytes || sz > kMaxBspBytes) return false;

    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return false;
    Sha256Hasher hasher;
    if (!hasher.valid()) return false;

    std::vector<std::uint8_t> buf(kChunkBytes);
    std::uint8_t hdr[8]{};
    std::size_t hdr_got = 0;
    bool hdr_checked = false;
    while (ifs) {
        ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const auto got = static_cast<std::size_t>(ifs.gcount());
        if (got == 0) break;
        if (!hdr_checked) {
            const std::size_t take = std::min<std::size_t>(8 - hdr_got, got);
            std::memcpy(hdr + hdr_got, buf.data(), take);
            hdr_got += take;
            if (hdr_got == 8) {
                hdr_checked = true;
                if (!is_valid_vbsp_prefix(hdr, 8)) return false;
            }
        }
        if (!hasher.update(buf.data(), got)) return false;
    }
    if (!hdr_checked) return false;
    sha_out = hasher.finish_hex();
    return sha_out.size() == 64;
}

void set_file_mtime_unix(const fs::path& p, std::uint64_t unix_sec) {
    if (unix_sec == 0) return;
    HANDLE h = CreateFileW(p.wstring().c_str(), FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;

    const ULONGLONG ft100 = (unix_sec + 11644473600ull) * 10000000ull;
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(ft100 & 0xFFFFFFFFull);
    ft.dwHighDateTime = static_cast<DWORD>(ft100 >> 32);
    SetFileTime(h, nullptr, nullptr, &ft);
    CloseHandle(h);
}

struct ParsedUrl {
    bool is_https{false};
    std::wstring host;
    INTERNET_PORT port{0};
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

bool save_as_jpeg(const std::vector<std::uint8_t>& raw, const fs::path& dst_jpg) {
    if (raw.size() < 24 || raw.size() > kMaxPreviewBytes) return false;
    const HRESULT com_hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    IWICImagingFactory* wic = nullptr;
    IWICStream* in_stream = nullptr;
    IWICBitmapDecoder* decoder = nullptr;
    IWICBitmapFrameDecode* frame = nullptr;
    IWICFormatConverter* conv = nullptr;
    IWICStream* out_stream = nullptr;
    IWICBitmapEncoder* encoder = nullptr;
    IWICBitmapFrameEncode* enc_frame = nullptr;
    bool ok = false;

    const fs::path tmp = dst_jpg.wstring() + L".part";
    if ((SUCCEEDED(com_hr) || com_hr == RPC_E_CHANGED_MODE) &&
        SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_PPV_ARGS(&wic))) &&
        SUCCEEDED(wic->CreateStream(&in_stream)) &&
        SUCCEEDED(in_stream->InitializeFromMemory(const_cast<BYTE*>(raw.data()),
                                                  static_cast<DWORD>(raw.size()))) &&
        SUCCEEDED(wic->CreateDecoderFromStream(in_stream, nullptr,
                                               WICDecodeMetadataCacheOnLoad, &decoder)) &&
        SUCCEEDED(decoder->GetFrame(0, &frame))) {
        UINT w = 0, h = 0;
        if (SUCCEEDED(frame->GetSize(&w, &h)) && w > 0 && h > 0 && w <= 4096 && h <= 4096 &&
            SUCCEEDED(wic->CreateFormatConverter(&conv)) &&
            SUCCEEDED(conv->Initialize(frame, GUID_WICPixelFormat24bppBGR,
                                       WICBitmapDitherTypeNone, nullptr, 0.0,
                                       WICBitmapPaletteTypeCustom)) &&
            SUCCEEDED(wic->CreateStream(&out_stream)) &&
            SUCCEEDED(out_stream->InitializeFromFilename(tmp.wstring().c_str(), GENERIC_WRITE)) &&
            SUCCEEDED(wic->CreateEncoder(GUID_ContainerFormatJpeg, nullptr, &encoder)) &&
            SUCCEEDED(encoder->Initialize(out_stream, WICBitmapEncoderNoCache)) &&
            SUCCEEDED(encoder->CreateNewFrame(&enc_frame, nullptr)) &&
            SUCCEEDED(enc_frame->Initialize(nullptr)) &&
            SUCCEEDED(enc_frame->SetSize(w, h))) {
            WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
            if (SUCCEEDED(enc_frame->SetPixelFormat(&pf)) &&
                SUCCEEDED(enc_frame->WriteSource(conv, nullptr)) &&
                SUCCEEDED(enc_frame->Commit()) &&
                SUCCEEDED(encoder->Commit())) {
                ok = true;
            }
        }
    }

    if (enc_frame) enc_frame->Release();
    if (encoder) encoder->Release();
    if (out_stream) out_stream->Release();
    if (conv) conv->Release();
    if (frame) frame->Release();
    if (decoder) decoder->Release();
    if (in_stream) in_stream->Release();
    if (wic) wic->Release();
    if (SUCCEEDED(com_hr)) CoUninitialize();

    if (ok) {
        if (!MoveFileExW(tmp.wstring().c_str(), dst_jpg.wstring().c_str(),
                         MOVEFILE_REPLACE_EXISTING)) {
            std::error_code ec;
            fs::remove(tmp, ec);
            return false;
        }
    } else {
        std::error_code ec;
        fs::remove(tmp, ec);
    }
    return ok;
}

void download_preview_jpg(HINTERNET session, const std::string& web_base,
                          const std::string& preview_url, const fs::path& ws_root,
                          const fs::path& dst_jpg) {
    if (preview_url.empty() || !is_safe_preview_url(preview_url)) return;
    if (!is_path_inside_root(ws_root, dst_jpg) || has_reparse_point(ws_root, dst_jpg)) return;
    const fs::path tmp_jpg = dst_jpg.wstring() + L".part";
    if (has_reparse_point(ws_root, tmp_jpg)) return;
    std::error_code ec;
    if (fs::is_regular_file(dst_jpg, ec) && fs::file_size(dst_jpg, ec) > 64) return;

    ParsedUrl u{};
    if (!crack_url(web_base + preview_url, u)) return;

    HINTERNET conn = WinHttpConnect(session, u.host.c_str(), u.port, 0);
    if (!conn) return;
    HINTERNET req = WinHttpOpenRequest(conn, L"GET", u.path.c_str(), nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                       u.is_https ? WINHTTP_FLAG_SECURE : 0);
    if (!req) {
        WinHttpCloseHandle(conn);
        return;
    }
    DWORD no_redir = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &no_redir, sizeof(no_redir));
    WinHttpSetTimeouts(req, 3000, 4000, 5000, 15000);

    std::vector<std::uint8_t> raw;
    if (WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(req, nullptr)) {
        DWORD status = 0, st_sz = sizeof(status);
        if (WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &status, &st_sz,
                                WINHTTP_NO_HEADER_INDEX) &&
            status == 200) {
            DWORD avail = 0;
            for (;;) {
                if (!WinHttpQueryDataAvailable(req, &avail)) {
                    raw.clear();
                    break;
                }
                if (avail == 0) break;
                if (raw.size() + avail > kMaxPreviewBytes) {
                    raw.clear();
                    break;
                }
                const std::size_t off = raw.size();
                raw.resize(off + avail);
                DWORD rd = 0;
                if (!WinHttpReadData(req, raw.data() + off, avail, &rd)) {
                    raw.clear();
                    break;
                }
                raw.resize(off + rd);
            }
        }
    }
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conn);

    if (!raw.empty() && !has_reparse_point(ws_root, dst_jpg)) {
        save_as_jpeg(raw, dst_jpg);
    }
}

std::unordered_set<std::uint64_t> read_managed_ids(const fs::path& manifest_path) {
    std::unordered_set<std::uint64_t> ids;
    try {
        std::ifstream ifs(manifest_path);
        if (!ifs) return ids;
        nlohmann::json j;
        ifs >> j;
        if (j.is_object() && j.contains("subscriptions") && j["subscriptions"].is_array()) {
            for (const auto& it : j["subscriptions"]) {
                if (it.is_object() && it.contains("id") && it["id"].is_number_unsigned()) {
                    const auto id = it["id"].get<std::uint64_t>();
                    if (id > 0) ids.insert(id);
                }
            }
        }
    } catch (...) {}
    return ids;
}

void write_subs_manifest(const fs::path& manifest_path,
                                  const std::vector<SubscriptionItem>& items) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& s : items) {
        arr.push_back({
            {"id", s.id},
            {"title", s.title},
            {"map_slug", s.map_slug},
            {"description", s.description},
            {"game_modes", s.game_modes},
            {"tags", s.tags},
            {"author_steamid64", s.author_steamid64},
            {"file_name", s.file_name},
            {"file_size_bytes", s.file_size_bytes},
            {"file_sha256", s.file_sha256},
            {"preview_url", s.preview_url},
            {"download_url", s.download_url},
            {"created_ts", s.created_ts},
            {"updated_ts", s.updated_ts},
            {"subscribed_ts", s.subscribed_ts},
        });
    }
    nlohmann::json doc = {
        {"version", 1},
        {"subscriptions", arr},
    };
    const fs::path tmp = manifest_path.wstring() + L".tmp";
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) return;
        const std::string text = doc.dump(2) + "\n";
        ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
    }
    MoveFileExW(tmp.wstring().c_str(), manifest_path.wstring().c_str(),
                MOVEFILE_REPLACE_EXISTING);
}

}

nlohmann::json ProgressSnapshot::to_json() const {
    return nlohmann::json{
        {"active", active},
        {"map_id", map_id},
        {"map_title", map_title},
        {"map_slug", map_slug},
        {"queue_index", queue_index},
        {"queue_total", queue_total},
        {"bytes_done", bytes_done},
        {"bytes_total", bytes_total},
        {"speed_bps", speed_bps},
        {"peak_bps", peak_bps},
        {"session_bytes_total", session_bytes_total},
        {"installed_count", installed_count},
        {"error_msg", error_msg},
        {"recent_completed", recent_completed},
    };
}

bool is_safe_map_slug(const std::string& slug) {
    if (slug.empty() || slug.size() > 64) return false;
    for (unsigned char c : slug) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                        c == '_' || c == '-';
        if (!ok) return false;
    }
    if (slug == "con" || slug == "prn" || slug == "aux" || slug == "nul") return false;
    if (slug.size() == 4 &&
        (slug.compare(0, 3, "com") == 0 || slug.compare(0, 3, "lpt") == 0) &&
        slug[3] >= '0' && slug[3] <= '9') {
        return false;
    }
    return true;
}

bool is_valid_sha256_hex(const std::string& hex) {
    if (hex.size() != 64) return false;
    for (unsigned char c : hex) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                        (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

bool is_safe_preview_url(const std::string& url) {
    if (url.empty()) return true;
    constexpr std::string_view kPrefix = "/uploads/previews/";
    if (url.size() <= kPrefix.size() || url.size() > 200) return false;
    if (url.compare(0, kPrefix.size(), kPrefix) != 0) return false;
    const std::string_view rest = std::string_view(url).substr(kPrefix.size());
    if (rest.empty() || rest.front() == '.' || rest.front() == '/' || rest.back() == '/') return false;
    if (rest.find("..") != std::string_view::npos || rest.find("//") != std::string_view::npos) return false;
    for (unsigned char c : rest) {

        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '/';
        if (!ok) return false;
    }
    return true;
}

bool is_valid_vbsp_prefix(const std::uint8_t* data, std::size_t len) {
    if (!data || len < 8) return false;
    if (data[0] != 'V' || data[1] != 'B' || data[2] != 'S' || data[3] != 'P') return false;
    const std::uint32_t ver = static_cast<std::uint32_t>(data[4]) |
                              (static_cast<std::uint32_t>(data[5]) << 8) |
                              (static_cast<std::uint32_t>(data[6]) << 16) |
                              (static_cast<std::uint32_t>(data[7]) << 24);
    return ver >= 19 && ver <= 21;
}

bool parse_and_validate_item(const nlohmann::json& j, SubscriptionItem& out) {
    if (!j.is_object()) return false;
    if (!j.contains("id")) return false;
    std::uint64_t id = 0;
    if (j["id"].is_number_unsigned()) {
        id = j["id"].get<std::uint64_t>();
    } else if (j["id"].is_number_integer()) {
        const auto signed_id = j["id"].get<std::int64_t>();
        if (signed_id <= 0) return false;
        id = static_cast<std::uint64_t>(signed_id);
    } else {
        return false;
    }
    if (id == 0) return false;

    const std::string slug = j.value("map_slug", "");
    if (!is_safe_map_slug(slug)) return false;

    const std::string fname = j.value("file_name", "");
    if (!ends_with_bsp(fname)) return false;

    const auto fsize = j.value("file_size_bytes", 0ull);
    if (fsize < kMinBspBytes || fsize > kMaxBspBytes) return false;

    const std::string sha = to_lower_ascii(j.value("file_sha256", ""));
    if (!is_valid_sha256_hex(sha)) return false;

    const std::string dl = j.value("download_url", "");
    const std::string expected_dl = "/workshop/download/" + std::to_string(id);
    if (dl != expected_dl) return false;

    const std::string prev = j.value("preview_url", "");
    if (!is_safe_preview_url(prev)) return false;

    out = SubscriptionItem{};
    out.id = id;
    out.title = j.value("title", slug);
    out.map_slug = slug;
    out.description = j.value("description", "");
    out.game_modes = j.value("game_modes", "");
    out.tags = j.value("tags", "Classic");
    out.author_steamid64 = j.value("author_steamid64", "");
    out.file_name = slug + ".bsp";
    out.file_size_bytes = fsize;
    out.file_sha256 = sha;
    out.preview_url = prev;
    out.download_url = dl;
    out.created_ts = j.value("created_ts", 0ull);
    out.updated_ts = j.value("updated_ts", out.created_ts);
    out.subscribed_ts = j.value("subscribed_ts", out.updated_ts);
    return true;
}

struct SyncJob {
    std::string signature;
    std::string game_dir;
    std::string web_base_url;
    std::string session_cookie;
    std::vector<SubscriptionItem> items;
    ProgressCallback on_progress;
};

struct SyncManager::Impl {
    std::mutex mu;
    std::condition_variable cv;
    bool stop{false};
    bool has_pending{false};
    bool job_running{false};
    SyncJob pending_job;
    std::string running_signature;
    std::string last_signature;
    std::string last_failed_signature;
    std::chrono::steady_clock::time_point last_failed_at{};
    std::uint64_t session_bytes_total{0};
    double peak_bps{0.0};
    std::vector<std::string> recent_completed;
    std::thread worker;

    Impl() {
        worker = std::thread([this]() { run_loop(); });
    }

    ~Impl() {
        stop_and_join();
    }

    void stop_and_join() {
        {
            std::lock_guard<std::mutex> lk(mu);
            stop = true;
            if (!pending_job.session_cookie.empty()) {
                SecureZeroMemory(pending_job.session_cookie.data(), pending_job.session_cookie.size());
                pending_job.session_cookie.clear();
            }
        }
        cv.notify_all();
        if (worker.joinable()) worker.join();
    }

    bool download_bsp_verified(HINTERNET session, const SyncJob& job,
                               const SubscriptionItem& item, const fs::path& ws_root,
                               const fs::path& bsp_path,
                               int q_idx, int q_total, int installed_so_far,
                               std::string& err_out) {
        err_out.clear();
        if (!is_safe_cookie_value(job.session_cookie)) {
            err_out = "invalid_cookie";
            return false;
        }
        if (!is_path_inside_root(ws_root, bsp_path) || has_reparse_point(ws_root, bsp_path)) {
            err_out = "unsafe_path";
            return false;
        }
        ParsedUrl u{};
        if (!crack_url(job.web_base_url + item.download_url, u)) {
            err_out = "invalid_url";
            return false;
        }

        HINTERNET conn = WinHttpConnect(session, u.host.c_str(), u.port, 0);
        if (!conn) {
            err_out = "connect_failed";
            return false;
        }
        HINTERNET req = WinHttpOpenRequest(conn, L"GET", u.path.c_str(), nullptr,
                                           WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                           u.is_https ? WINHTTP_FLAG_SECURE : 0);
        if (!req) {
            WinHttpCloseHandle(conn);
            err_out = "request_failed";
            return false;
        }

        DWORD no_redir = WINHTTP_DISABLE_REDIRECTS;
        WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &no_redir, sizeof(no_redir));
        WinHttpSetTimeouts(req, 4000, 6000, 10000, 30000);

        std::wstring hdr = L"Cookie: csr_session=" + utf::to_wide(job.session_cookie) + L"\r\n";
        bool ok = false;
        const fs::path part_path = bsp_path.wstring() + L".part";

        if (has_reparse_point(ws_root, part_path)) {
            err_out = "unsafe_path";
        } else if (WinHttpSendRequest(req, hdr.c_str(), static_cast<DWORD>(hdr.size()),
                                      WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                   WinHttpReceiveResponse(req, nullptr)) {
            DWORD status = 0, st_sz = sizeof(status);
            if (WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &st_sz,
                                    WINHTTP_NO_HEADER_INDEX) &&
                status == 200) {
                std::error_code ec;
                fs::create_directories(bsp_path.parent_path(), ec);
                if (has_reparse_point(ws_root, bsp_path) || has_reparse_point(ws_root, part_path)) {
                    err_out = "unsafe_path";
                } else {
                    std::ofstream ofs(part_path, std::ios::binary | std::ios::trunc);
                    Sha256Hasher hasher;
                    if (ofs && hasher.valid()) {
                        std::vector<std::uint8_t> buf(kChunkBytes);
                        std::uint64_t received = 0;
                        std::uint8_t vbsp_hdr[8]{};
                        std::size_t vbsp_hdr_got = 0;
                        bool vbsp_hdr_checked = false;
                        bool failed = false;
                        const auto t_start = std::chrono::steady_clock::now();
                        auto t_last_emit = t_start - std::chrono::milliseconds(200);

                        auto emit = [&](bool force) {
                            const auto now = std::chrono::steady_clock::now();
                            if (!force && (now - t_last_emit) < std::chrono::milliseconds(90)) return;
                            t_last_emit = now;
                            const double secs = std::max(0.01,
                                std::chrono::duration<double>(now - t_start).count());
                            const double bps = static_cast<double>(received) / secs;
                            if (bps > peak_bps) peak_bps = bps;
                            ProgressSnapshot snap{};
                            snap.active = true;
                            snap.map_id = item.id;
                            snap.map_title = item.title;
                            snap.map_slug = item.map_slug;
                            snap.queue_index = q_idx;
                            snap.queue_total = q_total;
                            snap.bytes_done = received;
                            snap.bytes_total = item.file_size_bytes;
                            snap.speed_bps = bps;
                            snap.peak_bps = peak_bps;
                            snap.session_bytes_total = session_bytes_total + received;
                            snap.installed_count = installed_so_far;
                            snap.recent_completed = recent_completed;
                            if (job.on_progress) job.on_progress(snap);
                        };

                        emit(true);

                        for (;;) {
                            {
                                std::lock_guard<std::mutex> lk(mu);
                                if (stop) {
                                    failed = true;
                                    err_out = "cancelled";
                                    break;
                                }
                            }
                            DWORD avail = 0;
                            if (!WinHttpQueryDataAvailable(req, &avail)) {
                                failed = true;
                                err_out = "network_read";
                                break;
                            }
                            if (avail == 0) break;

                            DWORD to_read = std::min<DWORD>(avail, static_cast<DWORD>(buf.size()));
                            DWORD got = 0;
                            if (!WinHttpReadData(req, buf.data(), to_read, &got)) {
                                failed = true;
                                err_out = "network_read";
                                break;
                            }
                            if (got == 0) break;

                            if (received + got > item.file_size_bytes ||
                                received + got > kMaxBspBytes) {
                                failed = true;
                                err_out = "size_exceeded";
                                break;
                            }

                            if (!vbsp_hdr_checked) {
                                const std::size_t take = std::min<std::size_t>(8 - vbsp_hdr_got, got);
                                std::memcpy(vbsp_hdr + vbsp_hdr_got, buf.data(), take);
                                vbsp_hdr_got += take;
                                if (vbsp_hdr_got == 8) {
                                    vbsp_hdr_checked = true;
                                    if (!is_valid_vbsp_prefix(vbsp_hdr, 8)) {
                                        failed = true;
                                        err_out = "invalid_bsp_header";
                                        break;
                                    }
                                }
                            }
                            ofs.write(reinterpret_cast<const char*>(buf.data()),
                                      static_cast<std::streamsize>(got));
                            if (!ofs.good() || !hasher.update(buf.data(), got)) {
                                failed = true;
                                err_out = "disk_write";
                                break;
                            }
                            received += got;
                            emit(false);
                        }

                        ofs.close();

                        if (!failed && !vbsp_hdr_checked) {
                            failed = true;
                            err_out = "invalid_bsp_header";
                        }

                        if (!failed) {
                            const std::string got_sha = hasher.finish_hex();
                            if (received == item.file_size_bytes && got_sha == item.file_sha256) {
                                if (has_reparse_point(ws_root, bsp_path) ||
                                    has_reparse_point(ws_root, part_path)) {
                                    err_out = "unsafe_path";
                                } else if (MoveFileExW(part_path.wstring().c_str(),
                                                       bsp_path.wstring().c_str(),
                                                       MOVEFILE_REPLACE_EXISTING)) {
                                    set_file_mtime_unix(bsp_path, item.updated_ts);
                                    session_bytes_total += received;
                                    ok = true;
                                } else {
                                    err_out = "rename_failed";
                                }
                            } else {
                                err_out = "sha256_mismatch";
                            }
                        }
                    } else {
                        err_out = "file_open_failed";
                    }
                }
            } else {
                err_out = "http_" + std::to_string(status);
            }
        } else {
            err_out = "send_failed";
        }

        if (!hdr.empty()) {
            SecureZeroMemory(hdr.data(), hdr.size() * sizeof(wchar_t));
        }
        if (!ok) {
            std::error_code ec;
            fs::remove(part_path, ec);
        }

        WinHttpCloseHandle(req);
        WinHttpCloseHandle(conn);
        return ok;
    }

    bool process_job(const SyncJob& job) {
        if (!game::is_safe_game_dir(job.game_dir, false) ||
            job.web_base_url.empty() || !is_safe_cookie_value(job.session_cookie)) {
            return false;
        }

        const fs::path game_root = fs::path(utf::to_wide(job.game_dir));
        const fs::path ws_root = game_root / L"csgo" / L"maps" / L"workshop";
        if (has_reparse_point(game_root, ws_root)) return false;
        std::error_code ec;
        fs::create_directories(ws_root, ec);
        if (has_reparse_point(game_root, ws_root)) return false;

        const fs::path manifest_path = ws_root / L"reborn_subscriptions.json";
        if (has_reparse_point(ws_root, manifest_path)) return false;

        const auto prev_ids = read_managed_ids(manifest_path);
        std::unordered_set<std::uint64_t> active_ids;
        for (const auto& it : job.items) active_ids.insert(it.id);

        for (auto old_id : prev_ids) {
            if (!active_ids.contains(old_id) && old_id > 0) {
                const fs::path old_dir = ws_root / std::to_wstring(old_id);
                if (is_path_inside_root(ws_root, old_dir) &&
                    !has_reparse_point(ws_root, old_dir) &&
                    fs::exists(old_dir, ec)) {
                    fs::remove_all(old_dir, ec);
                }
            }
        }

        std::vector<SubscriptionItem> need_download;
        int already_installed = 0;
        for (const auto& item : job.items) {
            const fs::path item_dir = ws_root / std::to_wstring(item.id);
            const fs::path bsp_path = item_dir / utf::to_wide(item.file_name);
            if (!is_path_inside_root(ws_root, bsp_path) ||
                has_reparse_point(ws_root, bsp_path)) {
                continue;
            }
            std::string existing_sha;
            if (hash_bsp_file(bsp_path, item.file_size_bytes, existing_sha) &&
                existing_sha == item.file_sha256) {
                ++already_installed;
            } else {
                need_download.push_back(item);
            }
        }

        if (!has_reparse_point(ws_root, manifest_path) &&
            !is_reparse_point(manifest_path.wstring() + L".tmp")) {
            write_subs_manifest(manifest_path, job.items);
        }

        HINTERNET session = WinHttpOpen(L"RebornClient-Workshop/1.0",
                                        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                        WINHTTP_NO_PROXY_NAME,
                                        WINHTTP_NO_PROXY_BYPASS, 0);
        if (!session) return false;

        for (const auto& item : job.items) {
            const fs::path jpg_path = ws_root / std::to_wstring(item.id) /
                                      utf::to_wide("thumb" + std::to_string(item.id) + ".jpg");
            if (is_path_inside_root(ws_root, jpg_path) &&
                !has_reparse_point(ws_root, jpg_path)) {
                download_preview_jpg(session, job.web_base_url, item.preview_url, ws_root, jpg_path);
                if (fs::is_regular_file(jpg_path, ec)) {
                    set_file_mtime_unix(jpg_path, item.updated_ts);
                }
            }
        }

        std::string last_err;
        bool all_ok = true;
        if (!need_download.empty()) {
            const int total_q = static_cast<int>(need_download.size());
            for (int i = 0; i < total_q; ++i) {
                {
                    std::lock_guard<std::mutex> lk(mu);
                    if (stop) { all_ok = false; break; }
                }
                const auto& item = need_download[i];
                const fs::path item_dir = ws_root / std::to_wstring(item.id);
                const fs::path bsp_path = item_dir / utf::to_wide(item.file_name);
                if (!is_path_inside_root(ws_root, bsp_path) ||
                    has_reparse_point(ws_root, bsp_path)) {
                    all_ok = false;
                    continue;
                }

                std::string err;
                if (download_bsp_verified(session, job, item, ws_root, bsp_path, i + 1, total_q,
                                          already_installed, err)) {
                    ++already_installed;
                    const fs::path jpg_path = item_dir / utf::to_wide("thumb" + std::to_string(item.id) + ".jpg");
                    download_preview_jpg(session, job.web_base_url, item.preview_url, ws_root, jpg_path);
                    if (fs::is_regular_file(jpg_path, ec)) {
                        set_file_mtime_unix(jpg_path, item.updated_ts);
                    }
                    recent_completed.insert(recent_completed.begin(), item.title);
                    if (recent_completed.size() > 10) recent_completed.resize(10);
                } else {
                    last_err = err;
                    all_ok = false;
                }
            }

            ProgressSnapshot done{};
            done.active = false;
            done.queue_index = total_q;
            done.queue_total = total_q;
            done.speed_bps = 0.0;
            done.peak_bps = peak_bps;
            done.session_bytes_total = session_bytes_total;
            done.installed_count = already_installed;
            done.error_msg = last_err;
            done.recent_completed = recent_completed;
            if (job.on_progress) job.on_progress(done);
        } else {

            ProgressSnapshot idle{};
            idle.active = false;
            idle.peak_bps = peak_bps;
            idle.session_bytes_total = session_bytes_total;
            idle.installed_count = already_installed;
            idle.recent_completed = recent_completed;
            if (job.on_progress) job.on_progress(idle);
        }

        WinHttpCloseHandle(session);
        return all_ok && last_err.empty();
    }

    void run_loop() {
        for (;;) {
            SyncJob job;
            {
                std::unique_lock<std::mutex> lk(mu);
                cv.wait(lk, [this]() { return stop || has_pending; });
                if (stop) break;
                job = std::move(pending_job);
                has_pending = false;
                job_running = true;
                running_signature = job.signature;
            }
            const bool succeeded = process_job(job);
            if (!job.session_cookie.empty()) {
                SecureZeroMemory(job.session_cookie.data(), job.session_cookie.size());
                job.session_cookie.clear();
            }
            {
                std::lock_guard<std::mutex> lk(mu);
                if (succeeded) {
                    last_signature = job.signature;
                    last_failed_signature.clear();
                } else {
                    last_failed_signature = job.signature;
                    last_failed_at = std::chrono::steady_clock::now();
                }
                job_running = false;
                running_signature.clear();
            }
        }
    }
};

SyncManager::SyncManager() : impl_(std::make_unique<Impl>()) {}
SyncManager::~SyncManager() { shutdown(); }

void SyncManager::shutdown() {
    if (impl_) impl_->stop_and_join();
}

void SyncManager::enqueue_sync(const std::string& game_dir,
                               const std::string& web_base_url,
                               const std::string& session_cookie,
                               const nlohmann::json& subscriptions_json,
                               ProgressCallback on_progress) {
    if (!impl_ || !game::is_safe_game_dir(game_dir, false) ||
        web_base_url.empty() || !is_safe_cookie_value(session_cookie)) {
        return;
    }
    if (!subscriptions_json.is_array()) return;

    std::vector<SubscriptionItem> valid;
    std::string sig = game_dir + "|";
    for (const auto& elem : subscriptions_json) {
        SubscriptionItem item;
        if (parse_and_validate_item(elem, item)) {
            sig += std::to_string(item.id) + ":" + item.file_sha256 + ";";
            valid.push_back(std::move(item));
            if (valid.size() >= 100) break;
        }
    }

    {
        std::lock_guard<std::mutex> lk(impl_->mu);
        if (impl_->stop) return;

        if (sig == impl_->last_signature) return;
        if (impl_->job_running && sig == impl_->running_signature) return;
        if (impl_->has_pending && sig == impl_->pending_job.signature) return;

        if (sig == impl_->last_failed_signature &&
            (std::chrono::steady_clock::now() - impl_->last_failed_at) < std::chrono::seconds(10)) {
            return;
        }
        if (!impl_->pending_job.session_cookie.empty()) {
            SecureZeroMemory(impl_->pending_job.session_cookie.data(), impl_->pending_job.session_cookie.size());
            impl_->pending_job.session_cookie.clear();
        }
        impl_->pending_job = SyncJob{sig, game_dir, web_base_url, session_cookie, std::move(valid),
                                     std::move(on_progress)};
        impl_->has_pending = true;
    }
    impl_->cv.notify_one();
}

}
