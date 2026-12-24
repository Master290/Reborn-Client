#pragma once

#include "updater_pubkey.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <vector>

namespace game_installer {

inline constexpr uint64_t kMaxGameDistFileBytes = 1024ull * 1024ull * 1024ull;
inline constexpr size_t kMaxGameDistFiles = 8192;
inline constexpr uint64_t kQuickHashThresholdBytes = 1024ull * 1024ull;
inline constexpr uint64_t kQuickHashSliceBytes = 64ull * 1024ull;

struct DistFile {
    std::string category;
    std::string rel_path;
    uint64_t size_bytes = 0;
    std::string sha256;
    std::string quick_sha256;
};

struct DistManifest {
    uint64_t game_build = 0;
    std::string game_version;
    int64_t published_at = 0;
    std::string cdn_base_url;
    std::vector<std::string> cdn_mirrors;
    size_t total_files = 0;
    uint64_t total_bytes = 0;
    std::vector<DistFile> files;
};

struct MirrorProbeSample {
    bool reachable = false;
    double elapsed_ms = 0.0;
};

std::vector<size_t> rank_mirrors(const std::vector<MirrorProbeSample>& samples);

struct InstallProgress {
    bool active = false;
    std::string stage = "idle";
    std::string current_file;
    size_t files_done = 0;
    size_t files_total = 0;
    size_t files_skipped = 0;
    size_t files_downloaded = 0;
    uint64_t bytes_done = 0;
    uint64_t bytes_total = 0;
    double speed_bps = 0.0;
    double peak_bps = 0.0;
    uint64_t game_build = 0;
    uint64_t published_at = 0;
    std::string game_version;
    std::string error;

    nlohmann::json to_json() const;
};

std::string encode_url_rel_path(std::string_view rel_path);

bool verify_game_manifest(
    std::string_view envelope_json,
    DistManifest& out,
    std::string& out_err,
    std::string_view pubkey_xy_hex = updater::kPinnedUpdatePubKeyHex,
    int64_t now_unix_override = 0,
    uint64_t min_published_at = 0,
    uint64_t min_game_build = 0
);

bool hash_file_quick(const std::wstring& full_path, uint64_t expected_size, std::string& out_hex);

void clear_scan_cache_for_dir(const std::string& game_dir);

std::vector<DistFile> scan_pending_files(
    const std::string& game_dir,
    const DistManifest& manifest,
    const std::atomic<bool>* cancel_flag,
    size_t& out_skipped_count,
    std::function<void(size_t scanned, size_t total, const std::string& cur_file)> on_scan_progress = nullptr,
    bool use_scan_cache = true,
    std::function<void(uint64_t bytes_done, uint64_t bytes_total, double speed_bps)> on_scan_bytes = nullptr
);

InstallProgress install_or_repair_game(
    const std::string& web_base_url,
    const std::string& game_dir,
    bool game_currently_running,
    const std::atomic<bool>* cancel_flag,
    std::function<void(const InstallProgress&)> on_progress = nullptr,
    std::string_view pubkey_xy_hex = updater::kPinnedUpdatePubKeyHex,
    unsigned int parallel_workers = 4,
    bool use_scan_cache = true,
    uint64_t min_published_at = 0,
    uint64_t min_game_build = 0
);

}
