#pragma once
#include <cstdint>
#include <filesystem>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>

namespace config {

struct UrlOrigin {
    std::string scheme;
    std::string host;
    uint16_t port = 0;

    bool valid() const { return !scheme.empty() && !host.empty() && port != 0; }
    bool operator==(const UrlOrigin& o) const {
        return scheme == o.scheme && host == o.host && port == o.port;
    }
    bool operator!=(const UrlOrigin& o) const { return !(*this == o); }
    std::string serialized() const;
};

inline constexpr const char* kDefaultWebBaseUrl = "https://beta-de.rbrn.cc";
inline constexpr int kCurrentConfigVersion = 2;

struct LauncherConfig {
    int config_version = kCurrentConfigVersion;
    std::string game_dir;
    std::string launch_options = "-novid -console -tickrate 128";
    std::string web_base_url = kDefaultWebBaseUrl;
    std::string lang = "en";
    std::string presence_mode = "online";
    bool auto_login = true;
    bool cloud_sync_enabled = true;
    bool auto_check_updates = true;
    uint64_t installed_game_build = 1;
    uint64_t last_manifest_published_at = 0;
    uint64_t last_game_manifest_published_at = 0;
    std::optional<std::string> last_played;
    uint64_t local_playtime_seconds = 0;

    static LauncherConfig make_default();
    static LauncherConfig load();
    bool save() const;
    nlohmann::json to_json() const;
};

std::filesystem::path app_data_dir();
std::filesystem::path webview_data_dir();
std::optional<UrlOrigin> parse_url_origin(std::string_view url);
bool is_loopback_host(std::string_view host);
std::string sanitize_web_base_url(std::string_view raw);
std::string migrate_web_url(std::string_view url, int loaded_config_version);

}
