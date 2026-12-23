#pragma once

#include <cstdint>
#include <filesystem>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace cloud_sync {

constexpr uint64_t kMaxFileBytes = 256ull * 1024ull;
constexpr uint64_t kQuotaBytes = 10ull * 1024ull * 1024ull;

struct FileEntry {
    std::string rel_path;
    std::string sha256;
    uint64_t size_bytes = 0;
    int64_t mtime = 0;
    uint64_t revision = 0;

    nlohmann::json to_json() const;
};

struct ConflictEntry {
    std::string rel_path;
    uint64_t local_size = 0;
    int64_t local_mtime = 0;
    std::string local_sha256;
    uint64_t remote_size = 0;
    int64_t remote_mtime = 0;
    std::string remote_sha256;

    nlohmann::json to_json() const;
};

enum class SyncMode : uint8_t {
    PreLaunch = 0,
    PostExit,
    Manual,
    ForceUploadLocal,
    ForceDownloadCloud,
    StatusOnly,
};

struct SyncPlan {
    std::vector<std::string> uploads;
    std::vector<std::string> downloads;
    std::vector<ConflictEntry> conflicts;
};

struct SyncResult {
    bool ok = false;

    std::string status = "idle";
    std::string error;
    size_t uploaded_count = 0;
    size_t downloaded_count = 0;
    uint64_t used_bytes = 0;
    uint64_t quota_bytes = kQuotaBytes;
    int64_t last_sync_unix = 0;
    std::string local_cfg_dir;
    std::vector<FileEntry> files;
    std::vector<ConflictEntry> conflicts;

    nlohmann::json to_json() const;
};

bool valid_cloud_path(std::string_view raw, std::string& canonical_out);
std::filesystem::path safe_baseline_path(const std::string& steamid64);

SyncPlan compute_sync_plan(
    const std::unordered_map<std::string, FileEntry>& baseline,
    const std::unordered_map<std::string, FileEntry>& local_files,
    const std::unordered_map<std::string, FileEntry>& remote_files,
    SyncMode mode
);

std::filesystem::path resolve_local_cfg_dir(const std::string& steamid64, const std::string& game_dir);

std::unordered_map<std::string, FileEntry> scan_local_cfg_files(
    const std::filesystem::path& local_cfg_dir,
    const std::filesystem::path& game_cfg_dir
);

SyncResult perform_sync(
    const std::string& web_base_url,
    const std::string& session_cookie,
    const std::string& steamid64,
    const std::string& game_dir,
    SyncMode mode
);

}
