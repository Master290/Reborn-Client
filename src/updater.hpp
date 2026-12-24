#pragma once

#include "updater_pubkey.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace updater {

struct UpdateFile {
    std::string file_id;
    std::string rel_path;
    std::string url;
    std::string sha256;
    uint64_t size_bytes = 0;
    bool required = true;
};

struct VerifiedManifest {
    uint64_t launcher_build = 0;
    std::string launcher_version;
    uint64_t game_build = 0;
    std::string game_version;
    int64_t published_at = 0;
    std::string notes_en;
    std::string notes_ru;
    std::string cdn_base_url;
    std::vector<std::string> cdn_mirrors;
    std::optional<UpdateFile> launcher;
    std::vector<UpdateFile> game_files;
};

struct CheckResult {
    bool ok = false;
    bool signature_verified = false;
    bool has_launcher_update = false;
    bool has_game_update = false;
    uint64_t total_download_bytes = 0;
    std::string error;
    VerifiedManifest manifest;
    std::vector<UpdateFile> pending_game_files;

    bool has_any_update() const { return has_launcher_update || has_game_update; }
    nlohmann::json to_json() const;
};

struct Progress {
    bool active = false;
    std::string stage;
    std::string current_file;
    size_t file_index = 0;
    size_t file_total = 0;
    uint64_t bytes_done = 0;
    uint64_t bytes_total = 0;
    double speed_bps = 0.0;
    bool restart_required = false;
    uint64_t applied_game_build = 0;
    std::string error;

    nlohmann::json to_json() const;
};

bool is_valid_sha256_hex(std::string_view hex);
bool is_safe_update_url(std::string_view url);
bool is_safe_game_rel_path(std::string_view rel);
bool is_safe_cdn_base_url(std::string_view url);
std::string build_cdn_update_url(std::string_view cdn_base_url, std::string_view update_url);
bool parse_signed_cdn_mirrors(
    const nlohmann::json& manifest_obj,
    std::string& out_primary,
    std::vector<std::string>& out_mirrors
);

bool verify_p256(
    std::string_view payload,
    std::string_view signature_hex,
    std::string_view pubkey_xy_hex = kPinnedUpdatePubKeyHex
);

bool verify_envelope(
    std::string_view envelope_json,
    uint64_t current_launcher_build,
    uint64_t installed_game_build,
    const std::string& game_dir,
    CheckResult& out,
    std::string_view pubkey_xy_hex = kPinnedUpdatePubKeyHex,
    uint64_t min_published_at = 0,
    int64_t now_unix_override = 0
);

CheckResult check_for_updates(
    const std::string& web_base_url,
    const std::string& game_dir,
    uint64_t installed_game_build,
    uint64_t current_launcher_build = kCurrentLauncherBuild,
    std::string_view pubkey_xy_hex = kPinnedUpdatePubKeyHex,
    uint64_t min_published_at = 0
);

Progress apply_updates(
    const std::string& web_base_url,
    const std::string& game_dir,
    const CheckResult& check,
    bool game_currently_running,
    const std::atomic<bool>* cancel_flag,
    std::function<void(const Progress&)> on_progress
);

void cleanup_old_binary(bool retry = false);

bool relaunch_updated_self();

}
