#include "config.hpp"
#include "game.hpp"
#include "utf.hpp"
#include <windows.h>
#include <shlobj.h>
#include <algorithm>
#include <cctype>
#include <charconv>
#include <fstream>

namespace config {

namespace fs = std::filesystem;

namespace {

std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

}

std::string UrlOrigin::serialized() const {
    if (!valid()) return {};
    const bool is_default = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
    if (is_default) {
        return scheme + "://" + host;
    }
    return scheme + "://" + host + ":" + std::to_string(port);
}

bool is_loopback_host(std::string_view host) {
    const std::string low = to_lower_ascii(host);
    return low == "127.0.0.1" || low == "localhost" || low == "[::1]";
}

std::optional<UrlOrigin> parse_url_origin(std::string_view url) {
    if (url.empty() || url.size() > 4096) return std::nullopt;
    for (unsigned char c : url) {
        if (c <= 0x20 || c == 0x7F) return std::nullopt;
    }
    const size_t sep = url.find("://");
    if (sep == std::string_view::npos || sep == 0) return std::nullopt;

    const std::string scheme = to_lower_ascii(url.substr(0, sep));
    if (scheme != "http" && scheme != "https") return std::nullopt;

    const std::string_view after = url.substr(sep + 3);
    const size_t auth_end = after.find_first_of("/?#");
    const std::string_view authority = (auth_end == std::string_view::npos) ? after : after.substr(0, auth_end);
    if (authority.empty()) return std::nullopt;

    if (authority.find('\\') != std::string_view::npos ||
        authority.find('@') != std::string_view::npos) {
        return std::nullopt;
    }

    std::string host;
    std::string_view port_sv;

    if (authority.front() == '[') {
        const size_t close = authority.find(']');
        if (close == std::string_view::npos || close <= 1) return std::nullopt;
        const std::string_view inner = authority.substr(1, close - 1);
        for (unsigned char c : inner) {
            const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                            (c >= 'A' && c <= 'F') || c == ':';
            if (!ok) return std::nullopt;
        }
        host = to_lower_ascii(authority.substr(0, close + 1));
        const std::string_view rem = authority.substr(close + 1);
        if (!rem.empty()) {
            if (rem.front() != ':' || rem.size() == 1) return std::nullopt;
            port_sv = rem.substr(1);
        }
    } else {
        const size_t colon = authority.find(':');
        std::string_view host_sv = authority;
        if (colon != std::string_view::npos) {
            if (authority.find(':', colon + 1) != std::string_view::npos) return std::nullopt;
            host_sv = authority.substr(0, colon);
            port_sv = authority.substr(colon + 1);
            if (port_sv.empty()) return std::nullopt;
        }
        if (host_sv.empty() || host_sv.size() > 253) return std::nullopt;
        if (host_sv.front() == '.' || host_sv.back() == '.' ||
            host_sv.front() == '-' || host_sv.back() == '-') {
            return std::nullopt;
        }
        bool prev_dot = false;
        for (unsigned char c : host_sv) {
            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                            (c >= '0' && c <= '9') || c == '-' || c == '.';
            if (!ok) return std::nullopt;
            if (c == '.') {
                if (prev_dot) return std::nullopt;
                prev_dot = true;
            } else {
                prev_dot = false;
            }
        }
        host = to_lower_ascii(host_sv);
    }

    uint16_t port = (scheme == "https") ? 443 : 80;
    if (!port_sv.empty()) {
        if (port_sv.size() > 5) return std::nullopt;
        for (unsigned char c : port_sv) {
            if (c < '0' || c > '9') return std::nullopt;
        }
        int parsed = 0;
        auto [ptr, ec] = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), parsed);
        if (ec != std::errc{} || ptr != port_sv.data() + port_sv.size() || parsed < 1 || parsed > 65535) {
            return std::nullopt;
        }
        port = static_cast<uint16_t>(parsed);
    }

    return UrlOrigin{std::move(scheme), std::move(host), port};
}

static std::string detect_default_game_dir() {
    auto has_game = [](const std::string& dir) -> bool {
        if (game::has_non_ascii_path(dir)) return false;
        std::error_code ec;
        return fs::is_regular_file(fs::path(dir) / "CSReborn.exe", ec) ||
               fs::is_regular_file(fs::path(dir) / "csgo.exe", ec);
    };

    wchar_t exe_buf[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exe_buf, MAX_PATH) > 0) {
        std::string exe_dir = utf::to_utf8(fs::path(exe_buf).parent_path().wstring());
        if (has_game(exe_dir)) return exe_dir;
    }

    std::vector<char> letters = {'D', 'C'};
    DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if ((mask & (1u << i)) == 0) continue;
        char c = static_cast<char>('A' + i);
        if (c == 'D' || c == 'C') continue;
        letters.push_back(c);
    }
    for (char c : letters) {
        wchar_t root[4] = {static_cast<wchar_t>(c), L':', L'\\', L'\0'};
        if (GetDriveTypeW(root) != DRIVE_FIXED) continue;
        std::string drive(1, c);
        for (const char* sub : {":\\Games\\CSReborn", ":\\CSReborn", ":\\Games\\Counter-Strike Reborn"}) {
            std::string cand = drive + sub;
            if (has_game(cand)) return cand;
        }
    }
    if (GetDriveTypeW(L"D:\\") == DRIVE_FIXED) {
        return "D:\\Games\\CSReborn";
    }
    return "C:\\Games\\CSReborn";
}

fs::path app_data_dir() {
    PWSTR raw = nullptr;
    fs::path base;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &raw)) && raw) {
        base = fs::path(raw) / L"CSRebornLauncher";
        CoTaskMemFree(raw);
    } else {
        base = fs::temp_directory_path() / L"CSRebornLauncher";
    }
    std::error_code ec;
    fs::create_directories(base, ec);
    return base;
}

fs::path webview_data_dir() {
    auto p = app_data_dir() / L"webview2_profile";
    std::error_code ec;
    fs::create_directories(p, ec);
    return p;
}

std::string sanitize_web_base_url(std::string_view raw) {
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front()))) raw.remove_prefix(1);
    while (!raw.empty() && (std::isspace(static_cast<unsigned char>(raw.back())) || raw.back() == '/')) raw.remove_suffix(1);
    if (raw.empty() || raw.find('?') != std::string_view::npos ||
        raw.find('#') != std::string_view::npos ||
        raw.find('\\') != std::string_view::npos ||
        raw.find("..") != std::string_view::npos) {
        return kDefaultWebBaseUrl;
    }
    auto origin = parse_url_origin(raw);
    if (!origin.has_value()) {
        return kDefaultWebBaseUrl;
    }

    if (origin->scheme == "http" && !is_loopback_host(origin->host)) {
        return kDefaultWebBaseUrl;
    }
    const size_t sep = raw.find("://");
    const std::string_view after = raw.substr(sep + 3);
    const size_t slash = after.find('/');
    if (slash == std::string_view::npos) {
        return origin->serialized();
    }
    std::string_view path = after.substr(slash);
    while (!path.empty() && path.back() == '/') path.remove_suffix(1);
    return origin->serialized() + std::string(path);
}

std::string migrate_web_url(std::string_view url, int loaded_config_version) {
    std::string clean = sanitize_web_base_url(url);
    if (loaded_config_version < kCurrentConfigVersion) {
        auto origin = parse_url_origin(clean);
        if (origin.has_value() && is_loopback_host(origin->host)) {
            return kDefaultWebBaseUrl;
        }
    }
    return clean;
}

LauncherConfig LauncherConfig::make_default() {
    LauncherConfig c;
    c.game_dir = detect_default_game_dir();
    return c;
}

LauncherConfig LauncherConfig::load() {
    LauncherConfig def = make_default();
    fs::path p = app_data_dir() / L"config.json";
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs.is_open()) {
        def.save();
        return def;
    }
    try {
        nlohmann::json j = nlohmann::json::parse(ifs);
        ifs.close();
        LauncherConfig c = def;
        int loaded_ver = 1;
        if (j.contains("config_version") && j["config_version"].is_number_integer()) {
            loaded_ver = j["config_version"].get<int>();
        }
        bool migrated = (loaded_ver < kCurrentConfigVersion);
        c.config_version = std::max(loaded_ver, kCurrentConfigVersion);

        if (j.contains("game_dir") && j["game_dir"].is_string()) {
            std::string gd = j["game_dir"].get<std::string>();
            if (game::is_safe_game_dir(gd, false)) {
                c.game_dir = std::move(gd);
            }
        }

        if (!game::is_game_installed(c.game_dir) && !game::has_partial_game_install(c.game_dir)) {
            if (game::is_game_installed(def.game_dir)) {
                c.game_dir = def.game_dir;
                migrated = true;
            }
        }
        if (j.contains("launch_options") && j["launch_options"].is_string()) {
            c.launch_options = j["launch_options"].get<std::string>();
        }
        if (j.contains("web_base_url") && j["web_base_url"].is_string()) {
            c.web_base_url = migrate_web_url(j["web_base_url"].get<std::string>(), loaded_ver);
        }
        if (j.contains("lang") && j["lang"].is_string()) {
            std::string ln = j["lang"].get<std::string>();
            if (ln == "ru" || ln == "en") c.lang = ln;
        }
        if (j.contains("presence_mode") && j["presence_mode"].is_string()) {
            std::string pm = j["presence_mode"].get<std::string>();
            if (pm == "online" || pm == "away" || pm == "invisible" || pm == "offline") {
                c.presence_mode = pm;
            }
        }
        if (j.contains("auto_login") && j["auto_login"].is_boolean()) {
            c.auto_login = j["auto_login"].get<bool>();
        }
        if (j.contains("cloud_sync_enabled") && j["cloud_sync_enabled"].is_boolean()) {
            c.cloud_sync_enabled = j["cloud_sync_enabled"].get<bool>();
        }
        if (j.contains("auto_check_updates") && j["auto_check_updates"].is_boolean()) {
            c.auto_check_updates = j["auto_check_updates"].get<bool>();
        }
        if (j.contains("installed_game_build") && j["installed_game_build"].is_number_unsigned()) {
            uint64_t gb = j["installed_game_build"].get<uint64_t>();
            if (gb >= 1) c.installed_game_build = gb;
        }
        if (j.contains("last_manifest_published_at") && j["last_manifest_published_at"].is_number_unsigned()) {
            c.last_manifest_published_at = j["last_manifest_published_at"].get<uint64_t>();
        }
        if (j.contains("last_game_manifest_published_at") && j["last_game_manifest_published_at"].is_number_unsigned()) {
            c.last_game_manifest_published_at = j["last_game_manifest_published_at"].get<uint64_t>();
        }
        if (j.contains("last_played") && j["last_played"].is_string()) {
            c.last_played = j["last_played"].get<std::string>();
        }
        if (j.contains("local_playtime_seconds") && j["local_playtime_seconds"].is_number_unsigned()) {

            if (j["local_playtime_seconds"].get<uint64_t>() != 0) {
                migrated = true;
            }
            c.local_playtime_seconds = 0;
        }
        if (migrated) {
            c.save();
        }
        return c;
    } catch (...) {
        return def;
    }
}

nlohmann::json LauncherConfig::to_json() const {
    nlohmann::json j = {
        {"config_version", config_version},
        {"game_dir", game_dir},
        {"launch_options", launch_options},
        {"web_base_url", web_base_url},
        {"lang", lang},
        {"presence_mode", presence_mode},
        {"auto_login", auto_login},
        {"cloud_sync_enabled", cloud_sync_enabled},
        {"auto_check_updates", auto_check_updates},
        {"installed_game_build", installed_game_build},
        {"last_manifest_published_at", last_manifest_published_at},
        {"last_game_manifest_published_at", last_game_manifest_published_at},
        {"local_playtime_seconds", local_playtime_seconds},
    };
    if (last_played.has_value()) {
        j["last_played"] = *last_played;
    } else {
        j["last_played"] = nullptr;
    }
    return j;
}

bool LauncherConfig::save() const {
    const fs::path p = app_data_dir() / L"config.json";
    const fs::path tmp = p.wstring() + L".tmp";
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) return false;
        const std::string data = to_json().dump(2);
        ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
        ofs.flush();
        if (!ofs.good()) {
            ofs.close();
            std::error_code ec;
            fs::remove(tmp, ec);
            return false;
        }
    }
    if (!MoveFileExW(tmp.wstring().c_str(), p.wstring().c_str(), MOVEFILE_REPLACE_EXISTING)) {
        std::error_code ec;
        fs::remove(tmp, ec);
        return false;
    }
    return true;
}

}
