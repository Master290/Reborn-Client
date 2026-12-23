#include "verifier.hpp"
#include "updater.hpp"
#include "utf.hpp"
#include <bcrypt.h>
#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <mutex>
#include <thread>

namespace verifier {

namespace {

constexpr WORD kManifestResourceId = 2000;
constexpr size_t kChunkBytes = 4 * 1024 * 1024;
constexpr size_t kMaxReturnedIssues = 500;

bool parse_hex_sha256(std::string_view hex, std::array<uint8_t, 32>& out) {
    if (hex.size() != 64) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < 32; ++i) {
        int hi = nibble(hex[i * 2]);
        int lo = nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

bool is_highlight_file(const ManifestEntry& e) {
    if (e.category == Category::Reborn) return true;
    return e.rel_path == "csgo.exe" ||
           e.rel_path == "bin/steam_api.dll" ||
           e.rel_path == "bin/tier0.dll" ||
           e.rel_path == "csgo/steam.inf" ||
           e.rel_path == "csgo/pak01_dir.vpk";
}

struct CngThreadContext {
    BCRYPT_ALG_HANDLE alg = nullptr;
    DWORD hash_obj_len = 0;
    std::vector<uint8_t> hash_obj;
    std::vector<uint8_t> io_buf;

    bool init() {
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
            return false;
        }
        DWORD cb_data = 0;
        if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hash_obj_len), sizeof(hash_obj_len), &cb_data, 0) < 0) {
            BCryptCloseAlgorithmProvider(alg, 0);
            alg = nullptr;
            return false;
        }
        hash_obj.resize(hash_obj_len);
        io_buf.resize(kChunkBytes);
        return true;
    }

    ~CngThreadContext() {
        if (alg) {
            BCryptCloseAlgorithmProvider(alg, 0);
            alg = nullptr;
        }
    }

    bool hash_file(
        const std::wstring& full_path,
        std::array<uint8_t, 32>& out_hash,
        uint64_t& out_size,
        uint64_t expected_size_hint,
        bool check_size_first,
        std::atomic<uint64_t>* bytes_counter,
        uint64_t& out_bytes_counted,
        const std::atomic<bool>* cancel_flag,
        FileStatus& out_status,
        DWORD& out_win32_err
    ) {
        out_win32_err = 0;
        out_size = 0;
        out_bytes_counted = 0;

        HANDLE fh = CreateFileW(
            full_path.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
            nullptr
        );
        if (fh == INVALID_HANDLE_VALUE) {
            out_win32_err = GetLastError();
            if (out_win32_err == ERROR_FILE_NOT_FOUND || out_win32_err == ERROR_PATH_NOT_FOUND) {
                out_status = FileStatus::Missing;
            } else {
                out_status = FileStatus::ReadError;
            }
            return false;
        }

        LARGE_INTEGER li{};
        if (!GetFileSizeEx(fh, &li)) {
            out_win32_err = GetLastError();
            CloseHandle(fh);
            out_status = FileStatus::ReadError;
            return false;
        }
        out_size = static_cast<uint64_t>(li.QuadPart);

        if (check_size_first && out_size != expected_size_hint) {
            CloseHandle(fh);
            if (bytes_counter) {
                bytes_counter->fetch_add(expected_size_hint, std::memory_order_relaxed);
                out_bytes_counted += expected_size_hint;
            }
            out_status = FileStatus::SizeMismatch;
            return false;
        }

        BCRYPT_HASH_HANDLE h = nullptr;
        if (BCryptCreateHash(alg, &h, hash_obj.data(), static_cast<ULONG>(hash_obj.size()), nullptr, 0, 0) < 0) {
            CloseHandle(fh);
            out_status = FileStatus::ReadError;
            return false;
        }

        bool ok = true;
        for (;;) {
            if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) {
                ok = false;
                break;
            }
            DWORD bytes_read = 0;
            if (!ReadFile(fh, io_buf.data(), static_cast<DWORD>(io_buf.size()), &bytes_read, nullptr)) {
                out_win32_err = GetLastError();
                out_status = FileStatus::ReadError;
                ok = false;
                break;
            }
            if (bytes_read == 0) break;
            if (BCryptHashData(h, io_buf.data(), bytes_read, 0) < 0) {
                out_status = FileStatus::ReadError;
                ok = false;
                break;
            }
            if (bytes_counter) {
                bytes_counter->fetch_add(bytes_read, std::memory_order_relaxed);
                out_bytes_counted += bytes_read;
            }
        }

        if (ok) {
            if (BCryptFinishHash(h, out_hash.data(), static_cast<ULONG>(out_hash.size()), 0) < 0) {
                out_status = FileStatus::ReadError;
                ok = false;
            } else {
                out_status = FileStatus::Ok;
            }
        }

        BCryptDestroyHash(h);
        CloseHandle(fh);
        return ok;
    }
};

}

const char* category_name(Category c) {
    switch (c) {
    case Category::Reborn:  return "reborn";
    case Category::Bin:     return "bin";
    case Category::Content: return "content";
    }
    return "content";
}

std::string hex_prefix(const std::array<uint8_t, 32>& digest, size_t hex_chars) {
    static constexpr char kHex[] = "0123456789abcdef";
    size_t n = std::min<size_t>(hex_chars, 64);
    std::string out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        uint8_t b = digest[i / 2];
        out.push_back(kHex[(i % 2 == 0) ? (b >> 4) : (b & 0x0F)]);
    }
    return out;
}

nlohmann::json Progress::to_json() const {
    return {
        {"done_files", done_files},
        {"total_files", total_files},
        {"bytes_done", bytes_done},
        {"bytes_total", bytes_total},
        {"speed_mbps", speed_mbps},
        {"failed", failed},
        {"current_file", current_file},
    };
}

nlohmann::json FileCheck::to_json() const {
    return {
        {"rel_path", rel_path},
        {"category", category_name(category)},
        {"ok", ok()},
        {"status", static_cast<int>(status)},
        {"expected_size", expected_size},
        {"size_bytes", actual_size},
        {"expected_hash", expected_hash_short},
        {"actual_hash", actual_hash_short},
        {"note", note},
    };
}

nlohmann::json Report::to_json() const {
    nlohmann::json j_issues = nlohmann::json::array();
    for (const auto& f : issues) j_issues.push_back(f.to_json());
    nlohmann::json j_highlights = nlohmann::json::array();
    for (const auto& f : highlights) j_highlights.push_back(f.to_json());
    return {
        {"cancelled", cancelled},
        {"build_label", build_label},
        {"total", total},
        {"passed", passed},
        {"failed", failed},
        {"missing", missing},
        {"corrupted", corrupted},
        {"reborn_total", reborn_total},
        {"reborn_passed", reborn_passed},
        {"bin_total", bin_total},
        {"bin_passed", bin_passed},
        {"content_total", content_total},
        {"content_passed", content_passed},
        {"bytes_verified", bytes_verified},
        {"bytes_total", bytes_total},
        {"elapsed_ms", elapsed_ms},
        {"avg_mbps", avg_mbps},
        {"truncated_issues", truncated_issues},
        {"issues", j_issues},
        {"highlights", j_highlights},
    };
}

std::vector<ManifestEntry> parse_manifest(std::string_view tsv) {
    std::vector<ManifestEntry> out;
    out.reserve(2500);
    size_t pos = 0;
    while (pos < tsv.size()) {
        size_t eol = tsv.find('\n', pos);
        if (eol == std::string_view::npos) eol = tsv.size();
        std::string_view line = tsv.substr(pos, eol - pos);
        pos = (eol < tsv.size()) ? (eol + 1) : tsv.size();
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.remove_suffix(1);
        if (line.empty() || line.front() == '#') continue;

        size_t t1 = line.find('\t');
        if (t1 == std::string_view::npos) continue;
        size_t t2 = line.find('\t', t1 + 1);
        if (t2 == std::string_view::npos) continue;
        size_t t3 = line.find('\t', t2 + 1);
        if (t3 == std::string_view::npos) continue;

        std::string_view cat_s  = line.substr(0, t1);
        std::string_view sz_s   = line.substr(t1 + 1, t2 - t1 - 1);
        std::string_view hash_s = line.substr(t2 + 1, t3 - t2 - 1);
        std::string_view path_s = line.substr(t3 + 1);
        if (!updater::is_safe_game_rel_path(path_s)) continue;

        ManifestEntry e;
        if (cat_s == "reborn") e.category = Category::Reborn;
        else if (cat_s == "bin") e.category = Category::Bin;
        else e.category = Category::Content;

        if (sz_s.empty()) continue;
        bool all_digits = true;
        for (unsigned char ch : sz_s) {
            if (ch < '0' || ch > '9') { all_digits = false; break; }
        }
        if (!all_digits) continue;
        uint64_t sz = 0;
        auto [ptr, ec] = std::from_chars(sz_s.data(), sz_s.data() + sz_s.size(), sz);
        if (ec != std::errc{} || ptr != sz_s.data() + sz_s.size()) continue;
        e.expected_size = sz;
        if (!parse_hex_sha256(hash_s, e.expected_sha256)) continue;
        e.rel_path = std::string(path_s);
        out.push_back(std::move(e));
    }
    return out;
}

std::vector<ManifestEntry> load_embedded_manifest() {
    HMODULE hmod = GetModuleHandleW(nullptr);
    HRSRC hr = FindResourceW(hmod, MAKEINTRESOURCEW(kManifestResourceId), RT_RCDATA);
    if (!hr) return {};
    HGLOBAL hg = LoadResource(hmod, hr);
    if (!hg) return {};
    const char* ptr = static_cast<const char*>(LockResource(hg));
    DWORD sz = SizeofResource(hmod, hr);
    if (!ptr || sz == 0) return {};
    return parse_manifest(std::string_view(ptr, sz));
}

bool sha256_file_cng(
    const std::wstring& full_path,
    std::array<uint8_t, 32>& out_hash,
    uint64_t& out_size,
    std::atomic<uint64_t>* bytes_counter,
    const std::atomic<bool>* cancel_flag,
    DWORD& out_win32_err
) {
    CngThreadContext ctx;
    if (!ctx.init()) {
        out_win32_err = ERROR_INTERNAL_ERROR;
        return false;
    }
    FileStatus st = FileStatus::Ok;
    uint64_t bytes_counted = 0;
    return ctx.hash_file(full_path, out_hash, out_size, 0, false, bytes_counter, bytes_counted, cancel_flag, st, out_win32_err);
}

Report verify_directory(
    const std::string& game_dir,
    const std::vector<ManifestEntry>& manifest,
    const std::atomic<bool>* cancel_flag,
    std::function<void(const Progress&)> on_progress,
    unsigned int thread_count
) {
    Report rep;
    rep.total = manifest.size();
    for (const auto& e : manifest) {
        rep.bytes_total += e.expected_size;
        if (e.category == Category::Reborn) rep.reborn_total++;
        else if (e.category == Category::Bin) rep.bin_total++;
        else rep.content_total++;
    }
    if (manifest.empty()) return rep;

    std::wstring root_w = utf::to_wide(game_dir);
    if (!root_w.empty() && root_w.back() != L'\\' && root_w.back() != L'/') {
        root_w.push_back(L'\\');
    }

    auto t_start = std::chrono::steady_clock::now();

    std::atomic<size_t> next_idx{0};
    std::atomic<size_t> done_files{0};
    std::atomic<size_t> failed_files{0};
    std::atomic<uint64_t> bytes_done{0};

    std::mutex cur_mu;
    std::string latest_file;

    std::vector<FileCheck> results(manifest.size());

    unsigned int n_threads = std::max(1u, std::min(thread_count, static_cast<unsigned int>(manifest.size())));
    std::atomic<bool> workers_done{false};

    auto worker_fn = [&]() {
        CngThreadContext ctx;
        bool cng_ok = ctx.init();
        for (;;) {
            if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) break;
            size_t i = next_idx.fetch_add(1, std::memory_order_relaxed);
            if (i >= manifest.size()) break;

            const auto& e = manifest[i];
            {
                std::lock_guard<std::mutex> lk(cur_mu);
                latest_file = e.rel_path;
            }

            std::wstring rel_w = utf::to_wide(e.rel_path);
            for (wchar_t& ch : rel_w) {
                if (ch == L'/') ch = L'\\';
            }
            std::wstring full_w = root_w + rel_w;

            FileCheck fc;
            fc.rel_path = e.rel_path;
            fc.category = e.category;
            fc.expected_size = e.expected_size;
            fc.expected_hash_short = hex_prefix(e.expected_sha256, 12);

            if (!cng_ok) {
                fc.status = FileStatus::ReadError;
                fc.note = "read_error";
                bytes_done.fetch_add(e.expected_size, std::memory_order_relaxed);
            } else {
                std::array<uint8_t, 32> digest{};
                uint64_t actual_sz = 0;
                uint64_t bytes_counted = 0;
                FileStatus st = FileStatus::Ok;
                DWORD werr = 0;

                bool hashed = ctx.hash_file(
                    full_w, digest, actual_sz, e.expected_size, true,
                    &bytes_done, bytes_counted, cancel_flag, st, werr
                );
                if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) break;

                fc.actual_size = actual_sz;
                if (!hashed) {
                    fc.status = st;
                    if (st == FileStatus::Missing) {
                        if (e.expected_size > bytes_counted) {
                            bytes_done.fetch_add(e.expected_size - bytes_counted, std::memory_order_relaxed);
                        }
                        fc.note = "missing";
                    } else if (st == FileStatus::SizeMismatch) {
                        fc.note = "corrupted";
                    } else {
                        if (e.expected_size > bytes_counted) {
                            bytes_done.fetch_add(e.expected_size - bytes_counted, std::memory_order_relaxed);
                        }
                        fc.note = "read_error";
                    }
                } else {
                    fc.actual_hash_short = hex_prefix(digest, 12);
                    if (digest == e.expected_sha256) {
                        fc.status = FileStatus::Ok;
                        fc.note = "ok";
                    } else {
                        fc.status = FileStatus::HashMismatch;
                        fc.note = "corrupted";
                    }
                }
            }

            if (!fc.ok()) {
                failed_files.fetch_add(1, std::memory_order_relaxed);
            }
            results[i] = std::move(fc);
            done_files.fetch_add(1, std::memory_order_relaxed);
        }
    };

    std::vector<std::thread> pool;
    pool.reserve(n_threads);
    for (unsigned int t = 0; t < n_threads; ++t) {
        pool.emplace_back(worker_fn);
    }

    if (on_progress) {
        auto last_time = t_start;
        uint64_t last_bytes = 0;
        while (done_files.load(std::memory_order_relaxed) < manifest.size()) {
            if (cancel_flag && cancel_flag->load(std::memory_order_relaxed)) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(80));

            auto now = std::chrono::steady_clock::now();
            uint64_t cur_bytes = bytes_done.load(std::memory_order_relaxed);
            double dt = std::chrono::duration<double>(now - last_time).count();
            double speed = (dt > 0.01) ? (static_cast<double>(cur_bytes - last_bytes) / (1024.0 * 1024.0) / dt) : 0.0;
            last_time = now;
            last_bytes = cur_bytes;

            Progress p;
            p.done_files = done_files.load(std::memory_order_relaxed);
            p.total_files = manifest.size();
            p.bytes_done = std::min(cur_bytes, rep.bytes_total);
            p.bytes_total = rep.bytes_total;
            p.speed_mbps = speed;
            p.failed = failed_files.load(std::memory_order_relaxed);
            {
                std::lock_guard<std::mutex> lk(cur_mu);
                p.current_file = latest_file;
            }
            on_progress(p);
        }
    }

    for (auto& th : pool) {
        if (th.joinable()) th.join();
    }
    workers_done.store(true);

    auto t_end = std::chrono::steady_clock::now();
    rep.elapsed_ms = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(t_end - t_start).count());
    rep.bytes_verified = std::min(bytes_done.load(std::memory_order_relaxed), rep.bytes_total);
    double secs = std::max(0.001, static_cast<double>(rep.elapsed_ms) / 1000.0);
    rep.avg_mbps = (static_cast<double>(rep.bytes_verified) / (1024.0 * 1024.0)) / secs;
    rep.cancelled = (cancel_flag && cancel_flag->load(std::memory_order_relaxed));

    if (!rep.cancelled) {
        for (size_t i = 0; i < manifest.size(); ++i) {
            const auto& fc = results[i];
            if (fc.ok()) {
                rep.passed++;
                if (fc.category == Category::Reborn) rep.reborn_passed++;
                else if (fc.category == Category::Bin) rep.bin_passed++;
                else rep.content_passed++;
            } else {
                rep.failed++;
                if (fc.status == FileStatus::Missing) rep.missing++;
                else rep.corrupted++;
                if (rep.issues.size() < kMaxReturnedIssues) {
                    rep.issues.push_back(fc);
                } else {
                    rep.truncated_issues++;
                }
            }
            if (is_highlight_file(manifest[i])) {
                rep.highlights.push_back(fc);
            }
        }
    }

    return rep;
}

}
