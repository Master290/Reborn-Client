#pragma once
#include <windows.h>
#include <cstdint>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace game {

struct FileCheckResult {
    std::string rel_path;
    bool ok = false;
    uint64_t size_bytes = 0;
    std::string note;
};

struct VerifyReport {
    size_t total = 0;
    size_t passed = 0;
    size_t failed = 0;
    std::vector<FileCheckResult> files;

    nlohmann::json to_json() const;
};

struct LaunchResult {
    HANDLE process_handle = nullptr;
    DWORD process_id = 0;
    std::string error;
};

struct InstallDriveOption {
    std::string drive_root;
    std::string default_path;
    uint64_t free_bytes = 0;
    uint64_t total_bytes = 0;
};

inline constexpr uint64_t kEstimatedGameInstallBytes = 16352786756ULL;

std::vector<std::string> parse_launch_options(std::string_view raw);
std::vector<std::string> filter_launch_opts(std::string_view raw);
std::wstring quote_win32_arg(const std::wstring& a);
bool is_safe_game_dir(std::string_view dir, bool require_existing_dir = true);
bool has_non_ascii_path(std::string_view dir);
bool is_game_installed(const std::string& game_dir);
bool has_partial_game_install(const std::string& game_dir);
uint64_t get_free_disk_space_bytes(std::string_view dir_or_drive);
std::vector<InstallDriveOption> list_drives();
bool is_safe_overlay_cookie(std::string_view cookie);
std::vector<wchar_t> build_child_env(const std::string& overlay_cookie);
LaunchResult launch_csgo(const std::string& game_dir, const std::string& launch_options,
                         const std::string& overlay_cookie = {},
                         const std::vector<std::string>& extra_args = {},
                         const std::string& web_base_url = {},
                         bool ru = false);
bool stop_game_process(HANDLE proc_handle, DWORD pid);
VerifyReport verify_game_files(const std::string& game_dir);
std::string format_now_date_ru();
void open_folder_in_explorer(const std::string& dir);
bool is_safe_external_url(std::string_view url);
void open_browser(const std::string& url);
std::optional<std::string> pick_folder_dialog(HWND owner, const std::wstring& title);

}
