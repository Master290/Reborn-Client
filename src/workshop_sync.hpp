#pragma once

#include <nlohmann/json.hpp>

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace workshop_sync {

struct SubscriptionItem {
    std::uint64_t id{0};
    std::string title;
    std::string map_slug;
    std::string description;
    std::string game_modes;
    std::string tags;
    std::string author_steamid64;
    std::string file_name;
    std::uint64_t file_size_bytes{0};
    std::string file_sha256;
    std::string preview_url;
    std::string download_url;
    std::uint64_t created_ts{0};
    std::uint64_t updated_ts{0};
    std::uint64_t subscribed_ts{0};
};

struct ProgressSnapshot {
    bool active{false};
    std::uint64_t map_id{0};
    std::string map_title;
    std::string map_slug;
    int queue_index{0};
    int queue_total{0};
    std::uint64_t bytes_done{0};
    std::uint64_t bytes_total{0};
    double speed_bps{0.0};
    double peak_bps{0.0};
    std::uint64_t session_bytes_total{0};
    int installed_count{0};
    std::string error_msg;
    std::vector<std::string> recent_completed;

    nlohmann::json to_json() const;
};

bool is_safe_map_slug(const std::string& slug);
bool is_valid_sha256_hex(const std::string& hex);
bool is_safe_preview_url(const std::string& url);
bool parse_and_validate_item(const nlohmann::json& j, SubscriptionItem& out);
bool is_valid_vbsp_prefix(const std::uint8_t* data, std::size_t len);

using ProgressCallback = std::function<void(const ProgressSnapshot&)>;

class SyncManager {
public:
    SyncManager();
    ~SyncManager();

    SyncManager(const SyncManager&) = delete;
    SyncManager& operator=(const SyncManager&) = delete;

    void enqueue_sync(const std::string& game_dir,
                      const std::string& web_base_url,
                      const std::string& session_cookie,
                      const nlohmann::json& subscriptions_json,
                      ProgressCallback on_progress);

    void shutdown();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}
