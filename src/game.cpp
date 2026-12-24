#include "game.hpp"
#include "config.hpp"
#include "utf.hpp"
#include <shellapi.h>
#include <shobjidl.h>
#include <winsvc.h>
#include <wrl/client.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <filesystem>
#include <fstream>

namespace game {

namespace fs = std::filesystem;

nlohmann::json VerifyReport::to_json() const {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& f : files) {
        arr.push_back({
            {"rel_path", f.rel_path},
            {"ok", f.ok},
            {"size_bytes", f.size_bytes},
            {"note", f.note},
        });
    }
    return {
        {"total", total},
        {"passed", passed},
        {"failed", failed},
        {"files", arr},
    };
}

std::vector<std::string> parse_launch_options(std::string_view raw) {
    std::vector<std::string> out;
    std::string cur;
    bool in_quotes = false;
    for (char ch : raw) {
        if (ch == '"') {
            in_quotes = !in_quotes;
        } else if (std::isspace(static_cast<unsigned char>(ch)) && !in_quotes) {
            if (!cur.empty()) {
                out.push_back(std::move(cur));
                cur.clear();
            }
        } else {
            cur.push_back(ch);
        }
    }
    if (!cur.empty()) {
        out.push_back(std::move(cur));
    }
    return out;
}

static bool iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

static bool istarts_with(std::string_view s, std::string_view prefix) {
    if (s.size() < prefix.size()) return false;
    return iequals(s.substr(0, prefix.size()), prefix);
}

std::vector<std::string> filter_launch_opts(std::string_view raw) {
    std::string clean_launch_opts;
    clean_launch_opts.reserve(std::min<size_t>(raw.size(), 2048));
    for (unsigned char c : raw) {
        if (clean_launch_opts.size() >= 2048) break;
        if (c == '\r' || c == '\n' || c == '\0' || (c < 0x20 && c != '\t') || c == 0x7F) continue;
        clean_launch_opts.push_back(static_cast<char>(c));
    }

    auto raw_args = parse_launch_options(clean_launch_opts);
    std::vector<std::string> out;
    out.reserve(raw_args.size());
    for (size_t i = 0; i < raw_args.size(); ++i) {
        const std::string& a = raw_args[i];

        if (iequals(a, "-web") || iequals(a, "--web") || iequals(a, "+web") ||
            iequals(a, "-gc") || iequals(a, "--gc") || iequals(a, "+gc")) {
            if (i + 1 < raw_args.size() && !raw_args[i + 1].empty() &&
                raw_args[i + 1][0] != '-' && raw_args[i + 1][0] != '+') {
                ++i;
            }
            continue;
        }
        if (istarts_with(a, "-web=") || istarts_with(a, "--web=") || istarts_with(a, "+web=") ||
            istarts_with(a, "-gc=") || istarts_with(a, "--gc=") || istarts_with(a, "+gc=")) {
            continue;
        }
        out.push_back(a);
    }
    return out;
}

std::wstring quote_win32_arg(const std::wstring& a) {
    if (a.empty()) return L"\"\"";
    if (a.find_first_of(L" \t\n\v\"") == std::wstring::npos) return a;
    std::wstring out;
    out.push_back(L'"');
    for (auto it = a.begin(); ; ++it) {
        size_t num_backslashes = 0;
        while (it != a.end() && *it == L'\\') {
            ++it;
            ++num_backslashes;
        }
        if (it == a.end()) {

            out.append(num_backslashes * 2, L'\\');
            break;
        } else if (*it == L'"') {

            out.append(num_backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
        } else {
            out.append(num_backslashes, L'\\');
            out.push_back(*it);
        }
    }
    out.push_back(L'"');
    return out;
}

bool is_safe_game_dir(std::string_view dir, bool require_existing_dir) {
    if (dir.empty() || dir.size() > 1024) return false;
    for (unsigned char c : dir) {
        if (c < 0x20 || c == 0x7F) return false;
    }

    if (dir.size() < 3 || dir[0] == '\\' || dir[0] == '/') return false;
    const unsigned char drive = static_cast<unsigned char>(dir[0]);
    const bool is_alpha = (drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z');
    if (!is_alpha || dir[1] != ':' || (dir[2] != '\\' && dir[2] != '/')) return false;

    if (dir.find(':', 2) != std::string_view::npos) return false;

    std::wstring wdir = utf::to_wide(dir);
    if (wdir.empty()) return false;
    fs::path p(wdir);
    for (const auto& part : p) {
        if (part == L"..") return false;
    }

    wchar_t root_drive[4] = { static_cast<wchar_t>(towupper(wdir[0])), L':', L'\\', L'\0' };
    if (GetDriveTypeW(root_drive) == DRIVE_REMOTE) return false;

    std::wstring check_path = p.lexically_normal().wstring();
    while (check_path.size() > 3 && (check_path.back() == L'\\' || check_path.back() == L'/')) {
        check_path.pop_back();
    }
    if (check_path.size() <= 3) {
        return false;
    }
    wchar_t win_dir_buf[MAX_PATH]{};
    UINT win_dir_len = GetWindowsDirectoryW(win_dir_buf, MAX_PATH);
    if (win_dir_len > 0 && win_dir_len < MAX_PATH) {
        std::wstring win_dir(win_dir_buf, win_dir_len);
        while (win_dir.size() > 3 && (win_dir.back() == L'\\' || win_dir.back() == L'/')) {
            win_dir.pop_back();
        }
        std::wstring low_chk = check_path;
        std::wstring low_win = win_dir;
        for (auto& ch : low_chk) ch = towlower(ch);
        for (auto& ch : low_win) ch = towlower(ch);
        if (low_chk == low_win ||
            (low_chk.size() > low_win.size() &&
             low_chk.compare(0, low_win.size(), low_win) == 0 &&
             low_chk[low_win.size()] == L'\\')) {
            return false;
        }
    }

    DWORD attr = GetFileAttributesW(check_path.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return false;
    }

    if (require_existing_dir) {
        std::error_code ec;
        if (!fs::is_directory(p, ec) || ec) return false;
    }
    return true;
}

bool has_non_ascii_path(std::string_view dir) {
    for (unsigned char c : dir) {
        if (c >= 0x80) return true;
    }
    return false;
}

bool is_game_installed(const std::string& game_dir) {
    if (!is_safe_game_dir(game_dir, true)) return false;
    const fs::path root = fs::path(utf::to_wide(game_dir));
    std::error_code ec;
    auto has_non_empty = [&](const fs::path& rel) -> bool {
        const fs::path full = root / rel;
        if (!fs::is_regular_file(full, ec) || ec) return false;
        const auto sz = fs::file_size(full, ec);
        return !ec && sz > 0;
    };
    if (!has_non_empty(L"CSReborn.exe") ||
        !has_non_empty(L"csgo.exe") ||
        !(has_non_empty(L"bin\\gameservice.dll") || has_non_empty(L"bin\\csreborn_gc.dll")) ||
        !has_non_empty(L"bin\\engine.dll") ||
        !has_non_empty(L"csgo\\bin\\client.dll") ||
        !has_non_empty(L"csgo\\pak01_dir.vpk") ||
        !has_non_empty(L"csgo\\resource\\flash\\mainmenu.swf")) {
        return false;
    }

    if (has_non_empty(L"csgo\\steam.inf")) {
        std::ifstream ifs(root / L"csgo" / L"steam.inf", std::ios::binary);
        if (ifs.is_open()) {
            std::string inf(1024, '\0');
            ifs.read(inf.data(), static_cast<std::streamsize>(inf.size()));
            inf.resize(static_cast<size_t>(ifs.gcount()));
            const size_t pv = inf.find("PatchVersion=");
            if (pv != std::string::npos) {
                const std::string_view rest(inf.data() + pv + 13, inf.size() - pv - 13);
                if (!rest.starts_with("1.36.3.")) {
                    return false;
                }
            }
        }
    }
    return true;
}

bool has_partial_game_install(const std::string& game_dir) {
    if (!is_safe_game_dir(game_dir, true)) return false;
    const fs::path root = fs::path(utf::to_wide(game_dir));
    std::error_code ec;
    return fs::is_regular_file(root / L"csgo.exe", ec) ||
           fs::is_regular_file(root / L"CSReborn.exe", ec) ||
           fs::is_regular_file(root / L"csgo" / L"pak01_dir.vpk", ec);
}

uint64_t get_free_disk_space_bytes(std::string_view dir_or_drive) {
    if (dir_or_drive.size() < 2) return 0;
    unsigned char d = static_cast<unsigned char>(dir_or_drive[0]);
    if (!((d >= 'A' && d <= 'Z') || (d >= 'a' && d <= 'z')) || dir_or_drive[1] != ':') {
        return 0;
    }
    wchar_t root[4] = { static_cast<wchar_t>(towupper(d)), L':', L'\\', L'\0' };
    ULARGE_INTEGER avail{};
    if (!GetDiskFreeSpaceExW(root, &avail, nullptr, nullptr)) {
        return 0;
    }
    return avail.QuadPart;
}

std::vector<InstallDriveOption> list_drives() {
    std::vector<InstallDriveOption> out;
    DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if ((mask & (1u << i)) == 0) continue;
        wchar_t letter = static_cast<wchar_t>(L'A' + i);
        wchar_t root[4] = { letter, L':', L'\\', L'\0' };
        if (GetDriveTypeW(root) != DRIVE_FIXED) continue;
        ULARGE_INTEGER avail{}, total{};
        if (!GetDiskFreeSpaceExW(root, &avail, &total, nullptr)) continue;
        InstallDriveOption opt;
        char c = static_cast<char>('A' + i);
        opt.drive_root = std::string(1, c) + ":\\";
        opt.default_path = std::string(1, c) + ":\\Games\\CSReborn";
        opt.free_bytes = avail.QuadPart;
        opt.total_bytes = total.QuadPart;
        out.push_back(std::move(opt));
    }
    return out;
}

bool is_safe_overlay_cookie(std::string_view cookie) {
    if (cookie.empty() || cookie.size() > 4096) return false;

    for (unsigned char c : cookie) {
        if (c <= 0x20 || c >= 0x7F || c == ';' || c == ',' || c == '"' || c == '\\') {
            return false;
        }
    }
    return true;
}

std::vector<wchar_t> build_child_env(const std::string& overlay_cookie) {
    std::vector<std::wstring> entries;
    auto wiequals = [](std::wstring_view x, std::wstring_view y) {
        if (x.size() != y.size()) return false;
        for (size_t i = 0; i < x.size(); ++i) {
            if (towlower(x[i]) != towlower(y[i])) return false;
        }
        return true;
    };

    if (LPWCH raw_env = GetEnvironmentStringsW()) {
        const wchar_t* p = raw_env;
        while (*p != L'\0') {
            const size_t len = std::wcslen(p);
            std::wstring_view entry(p, len);
            const size_t eq = entry.find(L'=');
            bool skip = false;
            if (eq != std::wstring_view::npos && eq > 0) {
                std::wstring_view key = entry.substr(0, eq);
                if (wiequals(key, L"SteamNoOverlayUIDrawing") ||
                    wiequals(key, L"CSREBORN_OVERLAY_COOKIE")) {
                    skip = true;
                }
            }
            if (!skip) {
                entries.emplace_back(p, len);
            }
            p += len + 1;
        }
        FreeEnvironmentStringsW(raw_env);
    }

    entries.push_back(L"SteamNoOverlayUIDrawing=1");
    if (is_safe_overlay_cookie(overlay_cookie)) {
        entries.push_back(L"CSREBORN_OVERLAY_COOKIE=" + utf::to_wide(overlay_cookie));
    }

    std::sort(entries.begin(), entries.end(), [](const std::wstring& a, const std::wstring& b) {
        auto key_of = [](const std::wstring& s) -> std::wstring_view {
            size_t start = (!s.empty() && s[0] == L'=') ? 1 : 0;
            size_t eq = s.find(L'=', start);
            return (eq == std::wstring::npos) ? std::wstring_view(s) : std::wstring_view(s.data(), eq);
        };
        auto ka = key_of(a);
        auto kb = key_of(b);
        return CompareStringOrdinal(ka.data(), static_cast<int>(ka.size()),
                                    kb.data(), static_cast<int>(kb.size()), TRUE) == CSTR_LESS_THAN;
    });

    std::vector<wchar_t> block;
    size_t total_chars = 1;
    for (const auto& e : entries) total_chars += e.size() + 1;
    block.reserve(total_chars);
    for (auto& e : entries) {
        block.insert(block.end(), e.begin(), e.end());
        block.push_back(L'\0');
        if (!e.empty()) {
            SecureZeroMemory(e.data(), e.size() * sizeof(wchar_t));
        }
    }
    block.push_back(L'\0');
    return block;
}

LaunchResult launch_csgo(const std::string& game_dir, const std::string& launch_options,
                         const std::string& overlay_cookie,
                         const std::vector<std::string>& extra_args,
                         const std::string& web_base_url,
                         bool ru) {
    if (!is_safe_game_dir(game_dir, true)) {
        return {nullptr, 0, ru
            ? ("Недопустимая папка с игрой (поддерживаются только локальные папки): " + game_dir)
            : ("Invalid game folder (only local disk folders are supported): " + game_dir)};
    }

    fs::path dir = fs::path(utf::to_wide(game_dir));
    fs::path exe = dir / L"CSReborn.exe";
    std::error_code ec;
    if (!fs::is_regular_file(exe, ec)) {
        exe = dir / L"csgo.exe";
    }
    if (!fs::is_regular_file(exe, ec)) {
        return {nullptr, 0, ru
            ? ("Не найден файл запуска игры в папке: " + game_dir + ". Укажите папку с игрой в Настройках.")
            : ("Could not find the game executable in: " + game_dir + ". Set the game folder in Settings.")};
    }
    DWORD exe_attr = GetFileAttributesW(exe.wstring().c_str());
    if (exe_attr != INVALID_FILE_ATTRIBUTES && (exe_attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return {nullptr, 0, ru
            ? "Файл запуска игры недопустим. Выполните проверку целостности файлов."
            : "The game executable could not be verified. Run Verify Integrity of Game Files."};
    }

    fs::path launch_exe = exe;
    const fs::path eac_bootstrapper = dir / L"start_protected_game.exe";
    const fs::path eac_settings = dir / L"EasyAntiCheat" / L"Settings.json";
    if (fs::is_regular_file(eac_bootstrapper, ec) && fs::is_regular_file(eac_settings, ec)) {
        const DWORD b_attr = GetFileAttributesW(eac_bootstrapper.wstring().c_str());
        const DWORD s_attr = GetFileAttributesW(eac_settings.wstring().c_str());
        if (b_attr != INVALID_FILE_ATTRIBUTES && (b_attr & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
            s_attr != INVALID_FILE_ATTRIBUTES && (s_attr & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {

            bool need_eac_service = false;
            SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
            if (scm) {
                SC_HANDLE svc = OpenServiceW(scm, L"EasyAntiCheat_EOS", SERVICE_QUERY_STATUS);
                if (svc) {
                    CloseServiceHandle(svc);
                } else if (GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST) {
                    need_eac_service = true;
                }
                CloseServiceHandle(scm);
            }
            if (need_eac_service) {
                const fs::path eac_setup = dir / L"EasyAntiCheat" / L"EasyAntiCheat_EOS_Setup.exe";
                const DWORD setup_attr = GetFileAttributesW(eac_setup.wstring().c_str());
                if (fs::is_regular_file(eac_setup, ec) &&
                    setup_attr != INVALID_FILE_ATTRIBUTES &&
                    (setup_attr & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                    std::wstring product_id = L"2e0f50b33d1c43c59eda670722195847";
                    try {
                        std::ifstream sfs(eac_settings, std::ios::binary);
                        if (sfs.is_open()) {
                            auto j = nlohmann::json::parse(sfs, nullptr, false);
                            if (j.is_object() && j.contains("productid") && j["productid"].is_string()) {
                                const std::string pid_str = j["productid"].get<std::string>();
                                bool hex_ok = !pid_str.empty() && pid_str.size() <= 64;
                                for (unsigned char c : pid_str) {
                                    if (!std::isxdigit(c)) { hex_ok = false; break; }
                                }
                                if (hex_ok) product_id = utf::to_wide(pid_str);
                            }
                        }
                    } catch (...) {}
                    std::wstring setup_params = L"install " + product_id;
                    SHELLEXECUTEINFOW sei{};
                    sei.cbSize = sizeof(sei);
                    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
                    sei.lpVerb = L"runas";
                    sei.lpFile = eac_setup.c_str();
                    sei.lpParameters = setup_params.c_str();
                    sei.lpDirectory = (dir / L"EasyAntiCheat").c_str();
                    sei.nShow = SW_HIDE;
                    if (ShellExecuteExW(&sei) && sei.hProcess) {
                        WaitForSingleObject(sei.hProcess, 25000);
                        CloseHandle(sei.hProcess);
                    }
                }
            }
            launch_exe = eac_bootstrapper;
        }
    }

    auto args = filter_launch_opts(launch_options);
    for (const auto& ea : extra_args) {
        if (!ea.empty()) args.push_back(ea);
    }
    bool has_game = false;
    for (const auto& a : args) {
        if (iequals(a, "-game")) { has_game = true; }
    }
    if (!has_game) {
        args.push_back("-game");
        args.push_back("csgo");
    }
    const auto web_origin = config::parse_url_origin(web_base_url);
    const bool valid_web_url = web_origin.has_value() &&
        (web_origin->scheme == "https" || config::is_loopback_host(web_origin->host));
    if (valid_web_url) {
        args.push_back("-web");
        args.push_back(web_base_url);
    }

    std::wstring cmdline = quote_win32_arg(launch_exe.wstring());
    for (const auto& a : args) {
        cmdline += L" ";
        cmdline += quote_win32_arg(utf::to_wide(a));
    }

    std::vector<wchar_t> env_block = build_child_env(valid_web_url ? overlay_cookie : std::string{});

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cwd = dir.wstring();
    BOOL ok = CreateProcessW(
        launch_exe.c_str(),
        cmdline.data(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_UNICODE_ENVIRONMENT,
        env_block.empty() ? nullptr : env_block.data(),
        cwd.c_str(),
        &si,
        &pi
    );
    if (!env_block.empty()) {
        SecureZeroMemory(env_block.data(), env_block.size() * sizeof(wchar_t));
    }
    if (!ok) {
        return {nullptr, 0, ru
            ? "Не удалось запустить Counter-Strike: Global Offensive. Проверьте целостность файлов игры."
            : "Could not start Counter-Strike: Global Offensive. Try verifying the game files."};
    }
    CloseHandle(pi.hThread);
    return {pi.hProcess, pi.dwProcessId, {}};
}

bool stop_game_process(HANDLE proc_handle, DWORD pid) {
    if (!proc_handle) return false;
    if (WaitForSingleObject(proc_handle, 0) == WAIT_OBJECT_0) {
        return true;
    }
    if (pid != 0) {
        struct EnumCtx { DWORD target_pid; };
        EnumCtx ctx{pid};
        EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
            auto* c = reinterpret_cast<EnumCtx*>(lp);
            DWORD wpid = 0;
            GetWindowThreadProcessId(hwnd, &wpid);
            if (wpid == c->target_pid) {
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
            return TRUE;
        }, reinterpret_cast<LPARAM>(&ctx));
        if (WaitForSingleObject(proc_handle, 2500) == WAIT_OBJECT_0) {
            return true;
        }
    }
    return TerminateProcess(proc_handle, 0) != FALSE;
}

VerifyReport verify_game_files(const std::string& game_dir) {
    fs::path root = fs::path(utf::to_wide(game_dir));
    struct CheckSpec {
        const char* rel;
        const char* alt_rel;
        uint64_t min_bytes;
    };
    const CheckSpec checks[] = {
        {"csgo.exe", nullptr, 64 * 1024},
        {"csgo/steam.inf", nullptr, 32},
        {"csgo/pak01_dir.vpk", nullptr, 1024},
        {"csgo/bin/client.dll", "csgo/bin/client_panorama.dll", 1024 * 1024},
        {"bin/engine.dll", nullptr, 512 * 1024},
        {"bin/tier0.dll", nullptr, 64 * 1024},
    };

    VerifyReport rep;
    for (const auto& c : checks) {
        std::error_code ec;
        fs::path p = root / utf::to_wide(c.rel);
        std::string shown = c.rel;
        bool exists = fs::is_regular_file(p, ec);
        if (!exists && c.alt_rel) {
            fs::path p2 = root / utf::to_wide(c.alt_rel);
            if (fs::is_regular_file(p2, ec)) {
                p = p2;
                shown = c.alt_rel;
                exists = true;
            }
        }
        FileCheckResult r;
        r.rel_path = shown;
        if (exists) {
            uint64_t sz = fs::file_size(p, ec);
            r.size_bytes = ec ? 0 : sz;
            r.ok = r.size_bytes >= c.min_bytes;
            r.note = r.ok ? "ОК" : "Повреждён (слишком малый размер)";
        } else {
            r.ok = false;
            r.note = "Отсутствует";
        }
        rep.total++;
        if (r.ok) rep.passed++;
        else rep.failed++;
        rep.files.push_back(std::move(r));
    }
    return rep;
}

std::string format_now_date_ru() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);
    return buf;
}

void open_folder_in_explorer(const std::string& dir) {
    if (!is_safe_game_dir(dir, true)) return;
    std::wstring wdir = utf::to_wide(dir);
    ShellExecuteW(nullptr, L"explore", wdir.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

bool is_safe_external_url(std::string_view url) {
    if (url.empty() || url.size() > 2048) return false;
    auto origin = config::parse_url_origin(url);
    if (!origin.has_value()) return false;
    if (origin->scheme == "http" && !config::is_loopback_host(origin->host)) {
        return false;
    }
    for (unsigned char c : url) {
        if (c <= 0x20 || c >= 0x7F ||
            c == '"' || c == '\'' || c == '<' || c == '>' ||
            c == '`' || c == '\\' || c == '|' || c == '^') {
            return false;
        }
    }
    return true;
}

void open_browser(const std::string& url) {
    if (!is_safe_external_url(url)) return;
    std::wstring wurl = utf::to_wide(url);
    ShellExecuteW(nullptr, L"open", wurl.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

std::optional<std::string> pick_folder_dialog(HWND owner, const std::wstring& title) {
    using Microsoft::WRL::ComPtr;
    ComPtr<IFileOpenDialog> dlg;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) {
        return std::nullopt;
    }
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST);
    dlg->SetTitle(title.c_str());
    if (FAILED(dlg->Show(owner))) {
        return std::nullopt;
    }
    ComPtr<IShellItem> item;
    if (FAILED(dlg->GetResult(&item)) || !item) return std::nullopt;
    PWSTR raw = nullptr;
    if (FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &raw)) || !raw) return std::nullopt;
    std::string out = utf::to_utf8(raw);
    CoTaskMemFree(raw);
    return out;
}

}
