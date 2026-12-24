#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <windowsx.h>
#include <bcrypt.h>
#include <dwmapi.h>
#include <objidl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <shobjidl.h>
#include <winhttp.h>
#include <wrl/client.h>

#include <algorithm>
namespace Gdiplus {
using std::max;
using std::min;
}
#include <gdiplus.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "config.hpp"
#include "game.hpp"
#include "updater.hpp"
#include "updater_pubkey.hpp"
#include "utf.hpp"

namespace fs = std::filesystem;

namespace {

constexpr wchar_t kWndClass[] = L"RebornClientMinimalInstallerWnd";
constexpr int kLogicalW = 440;
constexpr int kLogicalH = 336;
constexpr UINT WM_APP_INST_PROGRESS = WM_APP + 1;
constexpr UINT WM_APP_INST_DONE     = WM_APP + 2;
constexpr UINT_PTR kAnimTimerId     = 101;
constexpr DWORD kDwmUseDarkMode     = 20;
constexpr DWORD kDwmWindowCornerPreference = 33;
constexpr DWORD kDwmDoNotRound      = 1;
constexpr DWORD kDwmBorderColor     = 34;

enum class Stage {
    Ready,
    Installing,
    Done,
    Error,
};

enum class HitId {
    None,
    MinBtn,
    CloseBtn,
    BrowseBtn,
    ChkDesktop,
    ChkLaunch,
    PrimaryBtn,
    SecondaryBtn,
    Caption,
};

struct RectF {
    float x = 0, y = 0, w = 0, h = 0;
    bool contains(float px, float py) const {
        return px >= x && px <= (x + w) && py >= y && py <= (y + h);
    }
};

struct InstallSnapshot {
    Stage stage = Stage::Ready;
    std::wstring step_text;
    std::wstring error_text;
    std::string installed_version;
    std::wstring installed_exe_path;
    uint64_t bytes_done = 0;
    uint64_t bytes_total = 0;
    double speed_bps = 0.0;
    bool indeterminate = false;
};

std::wstring default_install_dir() {
    PWSTR raw = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &raw)) && raw) {
        fs::path p = fs::path(raw) / L"RebornClient";
        CoTaskMemFree(raw);
        return p.wstring();
    }
    return L"C:\\Games\\RebornClient";
}

std::wstring get_self_exe_path() {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) return {};
        if (len < buf.size()) {
            buf.resize(len);
            return buf;
        }
        if (buf.size() >= 32768) return {};
        buf.resize(std::min<size_t>(buf.size() * 2, 32768));
    }
}

std::wstring format_mb(uint64_t bytes) {
    wchar_t buf[64]{};
    const double mb = static_cast<double>(bytes) / (1024.0 * 1024.0);
    std::swprintf(buf, 64, L"%.1f MB", mb);
    return buf;
}

std::wstring format_speed(double bps) {
    wchar_t buf[64]{};
    const double mbps = bps / (1024.0 * 1024.0);
    if (mbps >= 0.1) {
        std::swprintf(buf, 64, L"%.1f MB/s", mbps);
    } else {
        const double kbps = bps / 1024.0;
        std::swprintf(buf, 64, L"%.0f KB/s", std::max(0.0, kbps));
    }
    return buf;
}

class StreamSha256 {
public:
    StreamSha256() {
        if (BCryptOpenAlgorithmProvider(&alg_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return;
        DWORD obj_len = 0, cb = 0;
        if (BCryptGetProperty(alg_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len),
                              sizeof(obj_len), &cb, 0) != 0) return;
        obj_.resize(obj_len);
        if (BCryptCreateHash(alg_, &hash_, obj_.data(), obj_len, nullptr, 0, 0) == 0) ok_ = true;
    }
    ~StreamSha256() {
        if (hash_) BCryptDestroyHash(hash_);
        if (alg_) BCryptCloseAlgorithmProvider(alg_, 0);
    }
    bool valid() const { return ok_; }
    bool update(const uint8_t* data, size_t len) {
        if (!ok_) return false;
        if (len == 0) return true;
        return BCryptHashData(hash_, const_cast<PUCHAR>(data), static_cast<ULONG>(len), 0) == 0;
    }
    std::string finish_hex() {
        if (!ok_) return {};
        std::array<uint8_t, 32> d{};
        if (BCryptFinishHash(hash_, d.data(), static_cast<ULONG>(d.size()), 0) != 0) return {};
        static constexpr char kHex[] = "0123456789abcdef";
        std::string s(64, '0');
        for (size_t i = 0; i < 32; ++i) {
            s[i * 2] = kHex[(d[i] >> 4) & 0xF];
            s[i * 2 + 1] = kHex[d[i] & 0xF];
        }
        return s;
    }
private:
    BCRYPT_ALG_HANDLE alg_{nullptr};
    BCRYPT_HASH_HANDLE hash_{nullptr};
    std::vector<uint8_t> obj_;
    bool ok_{false};
};

struct ParsedUrl {
    bool is_https = false;
    std::wstring host;
    INTERNET_PORT port = 0;
    std::wstring path;
};

bool crack_url(const std::string& url, ParsedUrl& out) {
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

bool is_reparse_point_path(const fs::path& p) {
    const DWORD attrs = GetFileAttributesW(p.wstring().c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

bool has_shell_metachar(std::wstring_view s) {
    for (wchar_t c : s) {
        if (c < 0x20 || c == L'"' || c == L'&' || c == L'|' || c == L'<' ||
            c == L'>' || c == L'^' || c == L'%' || c == L'!' || c == L';') {
            return true;
        }
    }
    return false;
}

bool is_loopback_host(const std::wstring& host) {
    return _wcsicmp(host.c_str(), L"localhost") == 0 ||
           host == L"127.0.0.1" || host == L"::1" || host == L"[::1]";
}

bool http_get_text(const std::string& url, size_t max_bytes, std::string& out_body, std::string& out_err) {
    out_body.clear();
    ParsedUrl u{};
    if (!crack_url(url, u) || (!u.is_https && !is_loopback_host(u.host))) {
        out_err = "invalid_url";
        return false;
    }
    HINTERNET sess = WinHttpOpen(L"RebornClientSetup/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                 WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!sess) { out_err = "winhttp_open"; return false; }
    HINTERNET conn = WinHttpConnect(sess, u.host.c_str(), u.port, 0);
    if (!conn) { WinHttpCloseHandle(sess); out_err = "connect_failed"; return false; }
    HINTERNET req = WinHttpOpenRequest(conn, L"GET", u.path.c_str(), nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                       u.is_https ? WINHTTP_FLAG_SECURE : 0);
    if (!req) { WinHttpCloseHandle(conn); WinHttpCloseHandle(sess); out_err = "request_failed"; return false; }
    DWORD no_redir = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &no_redir, sizeof(no_redir));
    WinHttpSetTimeouts(req, 5000, 8000, 10000, 20000);

    bool ok = false;
    if (WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(req, nullptr)) {
        DWORD status = 0, sz = sizeof(status);
        if (WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                WINHTTP_HEADER_NAME_BY_INDEX, &status, &sz, WINHTTP_NO_HEADER_INDEX) &&
            status == 200) {
            bool read_ok = true;
            bool overflow = false;
            for (;;) {
                DWORD avail = 0;
                if (!WinHttpQueryDataAvailable(req, &avail)) { read_ok = false; break; }
                if (avail == 0) break;
                if (out_body.size() + avail > max_bytes) { overflow = true; break; }
                const size_t off = out_body.size();
                out_body.resize(off + avail);
                DWORD rd = 0;
                if (!WinHttpReadData(req, out_body.data() + off, avail, &rd)) { read_ok = false; break; }
                out_body.resize(off + rd);
            }
            if (read_ok && !overflow) ok = true;
            else out_err = overflow ? "response_too_large" : "network_read_failed";
        } else {
            out_err = "http_" + std::to_string(status);
        }
    } else {
        out_err = "network_unreachable";
    }
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conn);
    WinHttpCloseHandle(sess);
    return ok;
}

bool create_shell_shortcut(const fs::path& lnk_path, const fs::path& target_exe,
                           const fs::path& work_dir, const wchar_t* desc) {
    using Microsoft::WRL::ComPtr;
    std::error_code ec;
    fs::create_directories(lnk_path.parent_path(), ec);
    ComPtr<IShellLinkW> link;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link)))) {
        return false;
    }
    link->SetPath(target_exe.wstring().c_str());
    link->SetWorkingDirectory(work_dir.wstring().c_str());
    link->SetDescription(desc);
    link->SetIconLocation(target_exe.wstring().c_str(), 0);
    ComPtr<IPersistFile> pf;
    if (FAILED(link.As(&pf))) return false;
    return SUCCEEDED(pf->Save(lnk_path.wstring().c_str(), TRUE));
}

bool reg_set_str(HKEY root, const wchar_t* subkey, const wchar_t* name, const std::wstring& val) {
    HKEY h = nullptr;
    if (RegCreateKeyExW(root, subkey, 0, nullptr, 0, KEY_WRITE, nullptr, &h, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    const DWORD bytes = static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t));
    const LSTATUS st = RegSetValueExW(h, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(val.c_str()), bytes);
    RegCloseKey(h);
    return st == ERROR_SUCCESS;
}

bool reg_set_dword(HKEY root, const wchar_t* subkey, const wchar_t* name, DWORD val) {
    HKEY h = nullptr;
    if (RegCreateKeyExW(root, subkey, 0, nullptr, 0, KEY_WRITE, nullptr, &h, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    const LSTATUS st = RegSetValueExW(h, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&val), sizeof(val));
    RegCloseKey(h);
    return st == ERROR_SUCCESS;
}

void register_install(const fs::path& install_dir, const fs::path& exe_path,
                                     const fs::path& uninst_path, const std::string& version,
                                     uint64_t exe_size_bytes) {
    const wchar_t* uninst_key = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\RebornClient";
    reg_set_str(HKEY_CURRENT_USER, uninst_key, L"DisplayName", L"Reborn Client");
    reg_set_str(HKEY_CURRENT_USER, uninst_key, L"Publisher", L"CDNX");
    reg_set_str(HKEY_CURRENT_USER, uninst_key, L"DisplayVersion",
                utf::to_wide(version.empty() ? std::string(updater::kCurrentLauncherVersion) : version));
    reg_set_str(HKEY_CURRENT_USER, uninst_key, L"DisplayIcon", exe_path.wstring() + L",0");
    reg_set_str(HKEY_CURRENT_USER, uninst_key, L"InstallLocation", install_dir.wstring());
    reg_set_str(HKEY_CURRENT_USER, uninst_key, L"UninstallString", L"\"" + uninst_path.wstring() + L"\" --uninstall");
    reg_set_dword(HKEY_CURRENT_USER, uninst_key, L"NoModify", 1);
    reg_set_dword(HKEY_CURRENT_USER, uninst_key, L"NoRepair", 1);
    reg_set_dword(HKEY_CURRENT_USER, uninst_key, L"EstimatedSize",
                  static_cast<DWORD>(std::max<uint64_t>(1024, exe_size_bytes / 1024)));

    const wchar_t* proto_root = L"Software\\Classes\\csreborn";
    reg_set_str(HKEY_CURRENT_USER, proto_root, nullptr, L"URL:Reborn Client Protocol");
    reg_set_str(HKEY_CURRENT_USER, proto_root, L"URL Protocol", L"");
    reg_set_str(HKEY_CURRENT_USER, L"Software\\Classes\\csreborn\\Application", L"ApplicationName", L"Reborn Client");
    reg_set_str(HKEY_CURRENT_USER, L"Software\\Classes\\csreborn\\DefaultIcon", nullptr, exe_path.wstring() + L",0");
    reg_set_str(HKEY_CURRENT_USER, L"Software\\Classes\\csreborn\\shell\\open\\command", nullptr,
                L"\"" + exe_path.wstring() + L"\" --uri \"%1\"");
}

int run_uninstall() {
    const int ans = MessageBoxW(
        nullptr,
        L"Uninstall Reborn Client from this computer?\n(Your installed CS:GO game folder will not be deleted.)",
        L"Reborn Client",
        MB_YESNO | MB_ICONQUESTION
    );
    if (ans != IDYES) return 0;

    const fs::path self_p(get_self_exe_path());
    const fs::path dir = self_p.parent_path();
    const bool is_installed_uninst = (_wcsicmp(self_p.filename().wstring().c_str(), L"Uninstall.exe") == 0);
    const std::string dir_utf8 = utf::to_utf8(dir.wstring());
    const bool safe_dir = is_installed_uninst && game::is_safe_game_dir(dir_utf8, true);

    std::error_code ec;

    if (safe_dir) {
        const fs::path main_exe = dir / L"RebornClient.exe";
        if (fs::exists(main_exe, ec) && !is_reparse_point_path(main_exe)) {
            DWORD attrs = GetFileAttributesW(main_exe.wstring().c_str());
            if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY)) {
                SetFileAttributesW(main_exe.wstring().c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
            }
            bool removable = false;
            for (int attempt = 0; attempt < 5; ++attempt) {
                HANDLE h = CreateFileW(main_exe.wstring().c_str(), DELETE, 0, nullptr,
                                       OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (h != INVALID_HANDLE_VALUE) {
                    CloseHandle(h);
                    removable = true;
                    break;
                }
                const DWORD err = GetLastError();
                if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
                    removable = true;
                    break;
                }
                Sleep(150);
            }
            if (!removable) {
                MessageBoxW(
                    nullptr,
                    L"Reborn Client is currently running.\nPlease close Reborn Client from the system tray and run Uninstall.exe again.",
                    L"Reborn Client",
                    MB_OK | MB_ICONWARNING
                );
                return 1;
            }
        }
    }

    PWSTR desktop = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Desktop, 0, nullptr, &desktop)) && desktop) {
        fs::remove(fs::path(desktop) / L"Reborn Client.lnk", ec);
        CoTaskMemFree(desktop);
    }

    PWSTR programs = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Programs, 0, nullptr, &programs)) && programs) {
        const fs::path start_dir = fs::path(programs) / L"Reborn Client";
        if (!is_reparse_point_path(start_dir)) {
            fs::remove(start_dir / L"Reborn Client.lnk", ec);
            fs::remove(start_dir, ec);
        }
        CoTaskMemFree(programs);
    }

    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\RebornClient");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Classes\\csreborn");

    if (safe_dir) {
        for (const wchar_t* known_file : {
                 L"RebornClient.exe",
                 L"RebornClient.exe.old",
                 L"RebornClient.exe.new",
                 L".RebornClient.exe.part",
             }) {
            const fs::path target = dir / known_file;
            if (!is_reparse_point_path(target)) {
                fs::remove(target, ec);
            }
        }

        const std::wstring self_w = self_p.wstring();
        const std::wstring dir_w = dir.wstring();
        if (!has_shell_metachar(self_w) && !has_shell_metachar(dir_w)) {
            wchar_t sys_dir[MAX_PATH]{};
            const UINT sys_len = GetSystemDirectoryW(sys_dir, MAX_PATH);
            if (sys_len > 0 && sys_len < MAX_PATH - 12) {
                const std::wstring cmd_exe = std::wstring(sys_dir, sys_len) + L"\\cmd.exe";
                std::wstring cmdline = L"\"" + cmd_exe +
                    L"\" /C ping 127.0.0.1 -n 2 >NUL & del /F /Q \"" + self_w +
                    L"\" >NUL 2>&1 & rd \"" + dir_w + L"\" >NUL 2>&1";
                STARTUPINFOW si{};
                si.cb = sizeof(si);
                si.dwFlags = STARTF_USESHOWWINDOW;
                si.wShowWindow = SW_HIDE;
                PROCESS_INFORMATION pi{};
                if (CreateProcessW(cmd_exe.c_str(), cmdline.data(), nullptr, nullptr, FALSE,
                                   CREATE_NO_WINDOW, nullptr, sys_dir, &si, &pi)) {
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                } else {
                    MoveFileExW(self_w.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
                }
            }
        } else {
            MoveFileExW(self_w.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        }
    }

    MessageBoxW(
        nullptr,
        L"Reborn Client has been uninstalled.",
        L"Reborn Client",
        MB_OK | MB_ICONINFORMATION
    );
    return 0;
}

void add_rounded_rect(Gdiplus::GraphicsPath& path, float x, float y, float w, float h, float r) {
    const float d = std::min(r * 2.0f, std::min(w, h));
    if (d <= 0.5f) {
        path.AddRectangle(Gdiplus::RectF(x, y, w, h));
        return;
    }
    path.AddArc(x, y, d, d, 180.0f, 90.0f);
    path.AddArc(x + w - d, y, d, d, 270.0f, 90.0f);
    path.AddArc(x + w - d, y + h - d, d, d, 0.0f, 90.0f);
    path.AddArc(x, y + h - d, d, d, 90.0f, 90.0f);
    path.CloseFigure();
}

void fill_rounded_rect(Gdiplus::Graphics& g, float x, float y, float w, float h, float r, Gdiplus::Color col) {
    Gdiplus::GraphicsPath p;
    add_rounded_rect(p, x, y, w, h, r);
    Gdiplus::SolidBrush br(col);
    g.FillPath(&br, &p);
}

void stroke_rounded_rect(Gdiplus::Graphics& g, float x, float y, float w, float h, float r,
                         Gdiplus::Color col, float width) {
    Gdiplus::GraphicsPath p;
    add_rounded_rect(p, x, y, w, h, r);
    Gdiplus::Pen pen(col, width);
    g.DrawPath(&pen, &p);
}

std::unique_ptr<Gdiplus::Bitmap> load_embedded_png(HINSTANCE hinst, WORD res_id) {
    HRSRC hr = FindResourceW(hinst, MAKEINTRESOURCEW(res_id), RT_RCDATA);
    if (!hr) return nullptr;
    HGLOBAL hg = LoadResource(hinst, hr);
    if (!hg) return nullptr;
    const void* ptr = LockResource(hg);
    const DWORD sz = SizeofResource(hinst, hr);
    if (!ptr || sz == 0) return nullptr;
    IStream* stm = SHCreateMemStream(static_cast<const BYTE*>(ptr), sz);
    if (!stm) return nullptr;
    auto bmp = std::unique_ptr<Gdiplus::Bitmap>(Gdiplus::Bitmap::FromStream(stm));
    stm->Release();
    if (bmp && bmp->GetLastStatus() == Gdiplus::Ok) return bmp;
    return nullptr;
}

bool save_bitmap_png(Gdiplus::Bitmap& bmp, const std::wstring& out_path) {
    UINT num = 0, size = 0;
    Gdiplus::GetImageEncodersSize(&num, &size);
    if (size == 0) return false;
    std::vector<uint8_t> buf(size);
    auto* info = reinterpret_cast<Gdiplus::ImageCodecInfo*>(buf.data());
    Gdiplus::GetImageEncoders(num, size, info);
    for (UINT i = 0; i < num; ++i) {
        if (wcscmp(info[i].MimeType, L"image/png") == 0) {
            return bmp.Save(out_path.c_str(), &info[i].Clsid, nullptr) == Gdiplus::Ok;
        }
    }
    return false;
}

class InstallerApp {
public:
    HINSTANCE hinst = nullptr;
    HWND hwnd = nullptr;
    float scale = 1.0f;
    bool chk_desktop = true;
    bool chk_launch = true;
    std::wstring install_dir;
    std::string server_url = config::kDefaultWebBaseUrl;

    std::unique_ptr<Gdiplus::Bitmap> logo_bmp;

    HitId hover_hit = HitId::None;
    HitId pressed_hit = HitId::None;
    float anim_phase = 0.0f;
    bool tracking_mouse = false;

    std::mutex mu;
    InstallSnapshot snap;
    std::atomic<bool> installing{false};
    std::atomic<bool> cancel_flag{false};
    std::thread worker_thread;

    RectF rc_min    {370, 5, 28, 26};
    RectF rc_close  {402, 5, 28, 26};
    RectF rc_browse {325, 151, 74, 28};
    RectF rc_chk1   {36, 198, 340, 24};
    RectF rc_chk2   {36, 226, 340, 24};
    RectF rc_primary{36, 264, 368, 42};
    RectF rc_split_l{36, 264, 234, 42};
    RectF rc_split_r{282, 264, 122, 42};

    ~InstallerApp() {
        cancel_flag.store(true);
        if (worker_thread.joinable()) worker_thread.join();
    }

    void init_defaults() {
        install_dir = default_install_dir();
        logo_bmp = load_embedded_png(hinst, 101);
    }

    Stage current_stage() {
        std::lock_guard<std::mutex> lk(mu);
        return snap.stage;
    }

    HitId hit_test(float lx, float ly) {
        if (rc_min.contains(lx, ly)) return HitId::MinBtn;
        if (rc_close.contains(lx, ly)) return HitId::CloseBtn;

        const Stage st = current_stage();
        if (st == Stage::Ready) {
            if (rc_browse.contains(lx, ly)) return HitId::BrowseBtn;
            if (rc_chk1.contains(lx, ly)) return HitId::ChkDesktop;
            if (rc_chk2.contains(lx, ly)) return HitId::ChkLaunch;
            if (rc_primary.contains(lx, ly)) return HitId::PrimaryBtn;
        } else if (st == Stage::Installing) {
            if (rc_primary.contains(lx, ly)) return HitId::SecondaryBtn;
        } else if (st == Stage::Done || st == Stage::Error) {
            if (rc_split_l.contains(lx, ly)) return HitId::PrimaryBtn;
            if (rc_split_r.contains(lx, ly)) return HitId::SecondaryBtn;
        }
        if (ly <= 48.0f) return HitId::Caption;
        return HitId::None;
    }

    void paint_frame(Gdiplus::Graphics& g, float s) {
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
        g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);
        g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHalf);
        g.ScaleTransform(s, s);

        InstallSnapshot cur;
        {
            std::lock_guard<std::mutex> lk(mu);
            cur = snap;
        }

        const Gdiplus::Color cBgTop     (255,  30,  46,  65);
        const Gdiplus::Color cBgBot     (255,  23,  34,  48);
        const Gdiplus::Color cFrameEdge (255,  42,  71,  94);
        const Gdiplus::Color cFieldBg   (255,  16,  24,  34);
        const Gdiplus::Color cFieldBdr  (255,  42,  71,  94);
        const Gdiplus::Color cWhite     (255, 255, 255, 255);
        const Gdiplus::Color cText      (255, 199, 213, 224);
        const Gdiplus::Color cMuted     (255, 143, 152, 160);
        const Gdiplus::Color cBlue      (255, 102, 192, 244);
        const Gdiplus::Color cBlueHover (255, 130, 206, 250);
        const Gdiplus::Color cTrack     (255,  15,  23,  33);
        const Gdiplus::Color cSecTop    (255,  46,  67,  91);
        const Gdiplus::Color cSecBot    (255,  35,  51,  70);
        const Gdiplus::Color cSecHovTop (255,  58,  84, 113);
        const Gdiplus::Color cSecHovBot (255,  45,  66,  90);
        const Gdiplus::Color cSecBdr    (255,  66,  96, 126);
        const Gdiplus::Color cCloseHov  (255, 173,  56,  56);
        const Gdiplus::Color cErrBg     (255,  52,  24,  28);
        const Gdiplus::Color cErrBorder (255, 148,  58,  64);
        const Gdiplus::Color cErrInk    (255, 245, 158, 162);

        {
            Gdiplus::LinearGradientBrush bgBr(
                Gdiplus::PointF(0.0f, 36.0f),
                Gdiplus::PointF(0.0f, static_cast<float>(kLogicalH)),
                cBgTop, cBgBot);
            g.FillRectangle(&bgBr, 0.0f, 0.0f, static_cast<float>(kLogicalW), static_cast<float>(kLogicalH));
        }

        {
            Gdiplus::LinearGradientBrush hdrBr(
                Gdiplus::PointF(0.0f, 0.0f), Gdiplus::PointF(0.0f, 36.0f),
                Gdiplus::Color(255, 37, 43, 52), Gdiplus::Color(255, 19, 22, 28));
            g.FillRectangle(&hdrBr, 0.0f, 0.0f, static_cast<float>(kLogicalW), 36.0f);
            Gdiplus::Pen topHi(Gdiplus::Color(22, 255, 255, 255), 1.0f);
            g.DrawLine(&topHi, 1.0f, 1.0f, static_cast<float>(kLogicalW) - 1.0f, 1.0f);
            Gdiplus::Pen sepPen(Gdiplus::Color(255, 9, 11, 15), 1.0f);
            g.DrawLine(&sepPen, 0.0f, 36.0f, static_cast<float>(kLogicalW), 36.0f);
            Gdiplus::LinearGradientBrush shBr(
                Gdiplus::PointF(0.0f, 36.5f), Gdiplus::PointF(0.0f, 43.0f),
                Gdiplus::Color(70, 0, 0, 0), Gdiplus::Color(0, 0, 0, 0));
            g.FillRectangle(&shBr, 0.0f, 36.5f, static_cast<float>(kLogicalW), 6.5f);
        }

        Gdiplus::FontFamily ff(L"Segoe UI");
        Gdiplus::FontFamily ff_alt(L"Arial");
        const Gdiplus::FontFamily* fam = (ff.GetLastStatus() == Gdiplus::Ok) ? &ff : &ff_alt;

        Gdiplus::Font fBody    (fam, 12.5f, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
        Gdiplus::Font fBodyBold(fam, 13.0f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
        Gdiplus::Font fBtn     (fam, 13.5f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
        Gdiplus::Font fSmall   (fam, 11.5f, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
        Gdiplus::Font fPill    (fam, 11.5f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);

        Gdiplus::StringFormat sfCenter;
        sfCenter.SetAlignment(Gdiplus::StringAlignmentCenter);
        sfCenter.SetLineAlignment(Gdiplus::StringAlignmentCenter);

        Gdiplus::StringFormat sfLeft;
        sfLeft.SetAlignment(Gdiplus::StringAlignmentNear);
        sfLeft.SetLineAlignment(Gdiplus::StringAlignmentCenter);
        sfLeft.SetTrimming(Gdiplus::StringTrimmingEllipsisPath);
        sfLeft.SetFormatFlags(Gdiplus::StringFormatFlagsNoWrap);

        Gdiplus::StringFormat sfRight;
        sfRight.SetAlignment(Gdiplus::StringAlignmentFar);
        sfRight.SetLineAlignment(Gdiplus::StringAlignmentCenter);

        Gdiplus::SolidBrush brWhite(cWhite);
        Gdiplus::SolidBrush brText(cText);
        Gdiplus::SolidBrush brMuted(cMuted);

        auto draw_green_btn = [&](const RectF& rc, bool hovered, bool pressed, const wchar_t* label) {
            const Gdiplus::Color rimTop = hovered ? Gdiplus::Color(255, 182, 217, 8) : Gdiplus::Color(255, 164, 208, 7);
            const Gdiplus::Color rimBot = hovered ? Gdiplus::Color(255, 128, 160, 6) : Gdiplus::Color(255, 83, 105, 4);
            const Gdiplus::Color inTop  = pressed ? Gdiplus::Color(255, 98, 125, 5)
                                                  : (hovered ? Gdiplus::Color(255, 161, 191, 7) : Gdiplus::Color(255, 121, 153, 5));
            const Gdiplus::Color inBot  = pressed ? Gdiplus::Color(255, 72, 92, 3)
                                                  : (hovered ? Gdiplus::Color(255, 128, 160, 6) : Gdiplus::Color(255, 83, 105, 4));
            Gdiplus::GraphicsPath outerP;
            add_rounded_rect(outerP, rc.x, rc.y, rc.w, rc.h, 2.0f);
            Gdiplus::LinearGradientBrush rimBr(Gdiplus::PointF(rc.x, rc.y), Gdiplus::PointF(rc.x, rc.y + rc.h), rimTop, rimBot);
            g.FillPath(&rimBr, &outerP);

            Gdiplus::GraphicsPath innerP;
            add_rounded_rect(innerP, rc.x + 1.0f, rc.y + 1.0f, rc.w - 2.0f, rc.h - 2.0f, 2.0f);
            Gdiplus::LinearGradientBrush inBr(Gdiplus::PointF(rc.x, rc.y + 1.0f), Gdiplus::PointF(rc.x, rc.y + rc.h - 1.0f), inTop, inBot);
            g.FillPath(&inBr, &innerP);

            Gdiplus::SolidBrush shBr(Gdiplus::Color(95, 0, 0, 0));
            g.DrawString(label, -1, &fBtn, Gdiplus::RectF(rc.x, rc.y + 1.0f, rc.w, rc.h), &sfCenter, &shBr);
            Gdiplus::SolidBrush txtBr(hovered ? cWhite : Gdiplus::Color(255, 210, 232, 133));
            g.DrawString(label, -1, &fBtn, Gdiplus::RectF(rc.x, rc.y, rc.w, rc.h), &sfCenter, &txtBr);
        };

        auto draw_sec_btn = [&](const RectF& rc, bool hovered, const Gdiplus::Font& fnt, const wchar_t* label) {
            Gdiplus::GraphicsPath p;
            add_rounded_rect(p, rc.x, rc.y, rc.w, rc.h, 2.0f);
            Gdiplus::LinearGradientBrush br(
                Gdiplus::PointF(rc.x, rc.y), Gdiplus::PointF(rc.x, rc.y + rc.h),
                hovered ? cSecHovTop : cSecTop, hovered ? cSecHovBot : cSecBot);
            g.FillPath(&br, &p);
            stroke_rounded_rect(g, rc.x, rc.y, rc.w, rc.h, 2.0f, hovered ? cBlue : cSecBdr, 1.0f);
            Gdiplus::SolidBrush tb(hovered ? cWhite : cText);
            g.DrawString(label, -1, &fnt, Gdiplus::RectF(rc.x, rc.y, rc.w, rc.h), &sfCenter, &tb);
        };

        {
            Gdiplus::SolidBrush brTitle(Gdiplus::Color(255, 160, 174, 190));
            g.DrawString(L"Reborn Client Setup", -1, &fSmall,
                         Gdiplus::RectF(14.0f, 0.0f, 220.0f, 36.0f), &sfLeft, &brTitle);
        }
        if (hover_hit == HitId::MinBtn) {
            fill_rounded_rect(g, rc_min.x, rc_min.y, rc_min.w, rc_min.h, 1.0f, Gdiplus::Color(255, 42, 56, 72));
        }
        {
            Gdiplus::Pen p(hover_hit == HitId::MinBtn ? cWhite : cMuted, 1.4f);
            g.DrawLine(&p, rc_min.x + 9.0f, rc_min.y + 13.5f, rc_min.x + 19.0f, rc_min.y + 13.5f);
        }

        if (hover_hit == HitId::CloseBtn) {
            fill_rounded_rect(g, rc_close.x, rc_close.y, rc_close.w, rc_close.h, 1.0f, cCloseHov);
        }
        {
            Gdiplus::Pen p(hover_hit == HitId::CloseBtn ? cWhite : cMuted, 1.4f);
            p.SetStartCap(Gdiplus::LineCapRound);
            p.SetEndCap(Gdiplus::LineCapRound);
            const float cx = rc_close.x + rc_close.w * 0.5f;
            const float cy = rc_close.y + rc_close.h * 0.5f;
            g.DrawLine(&p, cx - 4.2f, cy - 4.2f, cx + 4.2f, cy + 4.2f);
            g.DrawLine(&p, cx + 4.2f, cy - 4.2f, cx - 4.2f, cy + 4.2f);
        }

        if (logo_bmp && logo_bmp->GetWidth() > 0 && logo_bmp->GetHeight() > 0) {
            const float aspect = static_cast<float>(logo_bmp->GetWidth()) / static_cast<float>(logo_bmp->GetHeight());
            const float logo_w = 236.0f;
            const float logo_h = logo_w / aspect;
            const float logo_x = (kLogicalW - logo_w) * 0.5f;
            const float logo_y = 36.0f + ((146.0f - 36.0f) - logo_h) * 0.5f;
            g.DrawImage(logo_bmp.get(), Gdiplus::RectF(logo_x, logo_y, logo_w, logo_h));
        }

        if (cur.stage == Stage::Ready) {

            fill_rounded_rect(g, 36.0f, 146.0f, 368.0f, 38.0f, 1.0f, cFieldBg);
            stroke_rounded_rect(g, 36.0f, 146.0f, 368.0f, 38.0f, 1.0f, cFieldBdr, 1.0f);
            g.DrawString(install_dir.c_str(), -1, &fBody,
                         Gdiplus::RectF(46.0f, 146.0f, 272.0f, 38.0f), &sfLeft, &brText);

            draw_sec_btn(rc_browse, hover_hit == HitId::BrowseBtn, fPill, L"Browse");

            auto draw_chk = [&](const RectF& rc, bool checked, bool hovered, const wchar_t* text) {
                const float bx = rc.x;
                const float by = rc.y + 4.0f;
                const float bs = 16.0f;
                fill_rounded_rect(g, bx, by, bs, bs, 0.0f, cFieldBg);
                stroke_rounded_rect(g, bx, by, bs, bs, 0.0f,
                                    (checked || hovered) ? cBlue : cFieldBdr, 1.0f);
                if (checked) {
                    Gdiplus::Pen p(hovered ? cBlueHover : cBlue, 2.0f);
                    p.SetLineJoin(Gdiplus::LineJoinMiter);
                    Gdiplus::PointF pts[3] = {
                        {bx + 3.2f, by + 8.0f},
                        {bx + 6.6f, by + 11.4f},
                        {bx + 12.6f, by + 4.6f},
                    };
                    g.DrawLines(&p, pts, 3);
                }
                Gdiplus::SolidBrush tb(hovered ? cWhite : cText);
                g.DrawString(text, -1, &fBody,
                             Gdiplus::RectF(bx + 24.0f, rc.y, rc.w - 24.0f, rc.h), &sfLeft, &tb);
            };
            draw_chk(rc_chk1, chk_desktop, hover_hit == HitId::ChkDesktop, L"Desktop shortcut");
            draw_chk(rc_chk2, chk_launch, hover_hit == HitId::ChkLaunch, L"Launch after install");

            draw_green_btn(rc_primary, hover_hit == HitId::PrimaryBtn, pressed_hit == HitId::PrimaryBtn, L"Install");
        } else if (cur.stage == Stage::Installing) {
            g.DrawString(cur.step_text.c_str(), -1, &fBodyBold,
                         Gdiplus::RectF(36.0f, 158.0f, 280.0f, 22.0f), &sfLeft, &brWhite);

            float frac = 0.0f;
            if (!cur.indeterminate && cur.bytes_total > 0) {
                frac = std::clamp(static_cast<float>(cur.bytes_done) / static_cast<float>(cur.bytes_total), 0.0f, 1.0f);
                wchar_t pct_buf[16]{};
                std::swprintf(pct_buf, 16, L"%d%%", static_cast<int>(std::round(frac * 100.0f)));
                Gdiplus::SolidBrush brBlue(cBlue);
                g.DrawString(pct_buf, -1, &fBodyBold,
                             Gdiplus::RectF(330.0f, 158.0f, 74.0f, 22.0f), &sfRight, &brBlue);
            }

            const float px = 36.0f, py = 192.0f, pw = 368.0f, ph = 8.0f;
            fill_rounded_rect(g, px, py, pw, ph, 0.0f, cTrack);
            stroke_rounded_rect(g, px, py, pw, ph, 0.0f, cFieldBdr, 1.0f);
            if (cur.indeterminate) {
                const float seg_w = 96.0f;
                const float pos = std::fmod(anim_phase, 1.0f) * (pw + seg_w) - seg_w;
                const float sx = std::max(px + 1.0f, px + pos);
                const float ex = std::min(px + pw - 1.0f, px + pos + seg_w);
                if (ex > sx + 2.0f) {
                    fill_rounded_rect(g, sx, py + 1.0f, ex - sx, ph - 2.0f, 0.0f, cBlue);
                }
            } else if (frac > 0.005f) {
                fill_rounded_rect(g, px + 1.0f, py + 1.0f, std::max(4.0f, (pw - 2.0f) * frac), ph - 2.0f, 0.0f, cBlue);
            }

            if (!cur.indeterminate && cur.bytes_total > 0) {
                std::wstring sz_str = format_mb(cur.bytes_done) + L" / " + format_mb(cur.bytes_total);
                g.DrawString(sz_str.c_str(), -1, &fSmall,
                             Gdiplus::RectF(36.0f, 208.0f, 200.0f, 18.0f), &sfLeft, &brMuted);
                if (cur.speed_bps > 1024.0) {
                    std::wstring spd_str = format_speed(cur.speed_bps);
                    g.DrawString(spd_str.c_str(), -1, &fSmall,
                                 Gdiplus::RectF(240.0f, 208.0f, 164.0f, 18.0f), &sfRight, &brMuted);
                }
            }

            draw_sec_btn(rc_primary, hover_hit == HitId::SecondaryBtn, fBtn, L"Cancel");
        } else if (cur.stage == Stage::Done) {
            fill_rounded_rect(g, 36.0f, 152.0f, 368.0f, 88.0f, 1.0f, cFieldBg);
            stroke_rounded_rect(g, 36.0f, 152.0f, 368.0f, 88.0f, 1.0f, cFieldBdr, 1.0f);
            Gdiplus::SolidBrush brOk(Gdiplus::Color(255, 164, 208, 7));
            g.DrawString(L"Installation complete",
                         -1, &fBodyBold, Gdiplus::RectF(50.0f, 166.0f, 340.0f, 22.0f), &sfLeft, &brOk);
            std::wstring sub = cur.installed_version.empty()
                ? L"Reborn Client is ready to launch."
                : (L"Reborn Client v" + utf::to_wide(cur.installed_version) + L" is ready to launch.");
            g.DrawString(sub.c_str(), -1, &fBody,
                         Gdiplus::RectF(50.0f, 192.0f, 340.0f, 20.0f), &sfLeft, &brText);
            g.DrawString(install_dir.c_str(), -1, &fSmall,
                         Gdiplus::RectF(50.0f, 214.0f, 340.0f, 18.0f), &sfLeft, &brMuted);

            draw_green_btn(rc_split_l, hover_hit == HitId::PrimaryBtn, pressed_hit == HitId::PrimaryBtn, L"Launch");
            draw_sec_btn(rc_split_r, hover_hit == HitId::SecondaryBtn, fBtn, L"Close");
        } else if (cur.stage == Stage::Error) {
            fill_rounded_rect(g, 36.0f, 148.0f, 368.0f, 94.0f, 1.0f, cErrBg);
            stroke_rounded_rect(g, 36.0f, 148.0f, 368.0f, 94.0f, 1.0f, cErrBorder, 1.0f);
            Gdiplus::SolidBrush brErr(cErrInk);
            g.DrawString(L"Installation failed",
                         -1, &fBodyBold, Gdiplus::RectF(50.0f, 160.0f, 340.0f, 22.0f), &sfLeft, &brErr);
            Gdiplus::StringFormat sfWrap;
            sfWrap.SetAlignment(Gdiplus::StringAlignmentNear);
            sfWrap.SetLineAlignment(Gdiplus::StringAlignmentNear);
            g.DrawString(cur.error_text.c_str(), -1, &fBody,
                         Gdiplus::RectF(50.0f, 186.0f, 340.0f, 48.0f), &sfWrap, &brText);

            draw_green_btn(rc_split_l, hover_hit == HitId::PrimaryBtn, pressed_hit == HitId::PrimaryBtn, L"Retry");
            draw_sec_btn(rc_split_r, hover_hit == HitId::SecondaryBtn, fBtn, L"Close");
        }

        Gdiplus::Pen framePen(cFrameEdge, 1.0f);
        g.DrawRectangle(&framePen, 0.5f, 0.5f, static_cast<float>(kLogicalW) - 1.0f,
                        static_cast<float>(kLogicalH) - 1.0f);
    }

    void update_snap(const InstallSnapshot& next, bool done = false) {
        {
            std::lock_guard<std::mutex> lk(mu);
            snap = next;
        }
        if (hwnd && IsWindow(hwnd)) {
            PostMessageW(hwnd, done ? WM_APP_INST_DONE : WM_APP_INST_PROGRESS, 0, 0);
        }
    }

    void launch_installed_client() {
        std::wstring exe_p;
        {
            std::lock_guard<std::mutex> lk(mu);
            exe_p = snap.installed_exe_path;
        }
        if (exe_p.empty()) return;
        const fs::path p(exe_p);
        if (is_reparse_point_path(p) || !fs::exists(p)) return;
        std::wstring cmdline = L"\"" + p.wstring() + L"\"";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (CreateProcessW(p.wstring().c_str(), cmdline.data(), nullptr, nullptr, FALSE,
                           0, nullptr, p.parent_path().wstring().c_str(), &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }

    void start_install() {
        if (installing.exchange(true)) return;
        if (worker_thread.joinable()) worker_thread.join();
        cancel_flag.store(false);

        const std::wstring target_dir_w = install_dir;
        const std::string base_url = server_url;
        const bool mk_desktop = chk_desktop;

        InstallSnapshot s0;
        s0.stage = Stage::Installing;
        s0.indeterminate = true;
        s0.step_text = L"Connecting";
        update_snap(s0);

        worker_thread = std::thread([this, target_dir_w, base_url, mk_desktop]() {
            auto fail = [&](const std::wstring& er) {
                InstallSnapshot s;
                s.stage = Stage::Error;
                s.error_text = er;
                installing.store(false);
                update_snap(s, true);
            };

            const std::string dir_utf8 = utf::to_utf8(target_dir_w);
            if (!game::is_safe_game_dir(dir_utf8, false)) {
                fail(L"Please choose a local disk folder.");
                return;
            }

            std::string body, err;
            if (!http_get_text(base_url + "/api/updates/manifest", 512 * 1024, body, err)) {
                fail(L"Could not connect to server. Check your internet.");
                return;
            }
            if (cancel_flag.load()) {
                InstallSnapshot s;
                s.stage = Stage::Ready;
                installing.store(false);
                update_snap(s, true);
                return;
            }

            updater::CheckResult chk;
            if (!updater::verify_envelope(
                    body, updater::kCurrentLauncherBuild, 0, dir_utf8, chk, updater::kPinnedUpdatePubKeyHex, 0) ||
                !chk.signature_verified || !chk.manifest.launcher.has_value()) {
                fail(L"File verification failed.");
                return;
            }

            const auto& lf = *chk.manifest.launcher;
            const std::string ver = chk.manifest.launcher_version;

            const fs::path dir(target_dir_w);
            std::error_code ec;
            fs::create_directories(dir, ec);
            if (ec || !game::is_safe_game_dir(dir_utf8, true)) {
                fail(L"Failed to create install folder: " + target_dir_w);
                return;
            }

            const fs::path final_exe = dir / L"RebornClient.exe";
            const fs::path part_exe  = dir / L".RebornClient.exe.part";
            if (is_reparse_point_path(final_exe) || is_reparse_point_path(part_exe)) {
                fail(L"Install folder contains an unsupported link.");
                return;
            }
            fs::remove(part_exe, ec);

            std::vector<std::string> candidate_urls;
            for (const auto& mirror : chk.manifest.cdn_mirrors) {
                const std::string cdn_url = updater::build_cdn_update_url(mirror, lf.url);
                if (!cdn_url.empty()) candidate_urls.push_back(cdn_url);
            }
            candidate_urls.push_back(base_url + lf.url);

            bool dl_ok = false;
            std::string dl_err;

            for (const auto& dl_url : candidate_urls) {
                fs::remove(part_exe, ec);
                ParsedUrl u{};
                if (!crack_url(dl_url, u) || (!u.is_https && !is_loopback_host(u.host))) {
                    dl_err = "invalid_url";
                    continue;
                }

                HINTERNET sess = WinHttpOpen(L"RebornClientSetup/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                             WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
                HINTERNET conn = sess ? WinHttpConnect(sess, u.host.c_str(), u.port, 0) : nullptr;
                HINTERNET req  = conn ? WinHttpOpenRequest(conn, L"GET", u.path.c_str(), nullptr,
                                                           WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                                           u.is_https ? WINHTTP_FLAG_SECURE : 0) : nullptr;
                if (!req) {
                    if (conn) WinHttpCloseHandle(conn);
                    if (sess) WinHttpCloseHandle(sess);
                    dl_err = "connect_failed";
                    continue;
                }
                DWORD no_redir = WINHTTP_DISABLE_REDIRECTS;
                WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &no_redir, sizeof(no_redir));
                WinHttpSetTimeouts(req, 5000, 8000, 10000, 60000);

                dl_err.clear();
                StreamSha256 hasher;
                std::ofstream ofs(part_exe, std::ios::binary | std::ios::trunc);
                uint64_t received = 0;
                auto t_start = std::chrono::steady_clock::now();
                auto t_last_ui = t_start;

                if (ofs && hasher.valid() &&
                    WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
                    WinHttpReceiveResponse(req, nullptr)) {
                    DWORD status = 0, st_sz = sizeof(status);
                    if (WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                            WINHTTP_HEADER_NAME_BY_INDEX, &status, &st_sz, WINHTTP_NO_HEADER_INDEX) &&
                        status == 200) {
                        std::vector<uint8_t> buf(65536);
                        bool failed_io = false;
                        for (;;) {
                            DWORD avail = 0;
                            if (!WinHttpQueryDataAvailable(req, &avail)) {
                                dl_err = "query_failed";
                                failed_io = true;
                                break;
                            }
                            if (avail == 0) break;
                            if (cancel_flag.load()) { dl_err = "cancelled"; failed_io = true; break; }
                            while (avail > 0) {
                                DWORD to_rd = static_cast<DWORD>(std::min<size_t>(avail, buf.size()));
                                DWORD rd = 0;
                                if (!WinHttpReadData(req, buf.data(), to_rd, &rd)) {
                                    dl_err = "read_failed";
                                    failed_io = true;
                                    break;
                                }
                                if (rd == 0) break;
                                received += rd;
                                if (received > lf.size_bytes) {
                                    dl_err = "size_exceeded";
                                    failed_io = true;
                                    break;
                                }
                                ofs.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(rd));
                                if (!ofs || !hasher.update(buf.data(), rd)) {
                                    dl_err = "disk_or_hash_error";
                                    failed_io = true;
                                    break;
                                }
                                avail -= rd;

                                auto now = std::chrono::steady_clock::now();
                                if (std::chrono::duration_cast<std::chrono::milliseconds>(now - t_last_ui).count() >= 50 ||
                                    received == lf.size_bytes) {
                                    t_last_ui = now;
                                    const double secs = std::max(0.05, std::chrono::duration<double>(now - t_start).count());
                                    InstallSnapshot sp;
                                    sp.stage = Stage::Installing;
                                    sp.indeterminate = false;
                                    sp.step_text = L"Downloading";
                                    sp.bytes_done = received;
                                    sp.bytes_total = lf.size_bytes;
                                    sp.speed_bps = static_cast<double>(received) / secs;
                                    update_snap(sp);
                                }
                            }
                            if (failed_io) break;
                        }
                        ofs.flush();
                        ofs.close();
                        if (!failed_io) {
                            if (received != lf.size_bytes) {
                                dl_err = "size_mismatch";
                            } else if (hasher.finish_hex() != lf.sha256) {
                                dl_err = "sha256_mismatch";
                            } else {
                                dl_ok = true;
                            }
                        }
                    } else {
                        dl_err = "http_" + std::to_string(status);
                    }
                } else {
                    dl_err = "network_error";
                }

                if (ofs.is_open()) ofs.close();
                WinHttpCloseHandle(req);
                WinHttpCloseHandle(conn);
                WinHttpCloseHandle(sess);

                if (dl_ok || dl_err == "cancelled") break;
            }

            if (dl_err == "cancelled") {
                fs::remove(part_exe, ec);
                InstallSnapshot s;
                s.stage = Stage::Ready;
                installing.store(false);
                update_snap(s, true);
                return;
            }
            if (!dl_ok) {
                fs::remove(part_exe, ec);
                fail(L"Download failed. Please try again.");
                return;
            }

            {
                std::ifstream pe(part_exe, std::ios::binary);
                char magic[2]{};
                pe.read(magic, 2);
                if (!pe || magic[0] != 'M' || magic[1] != 'Z' || lf.size_bytes < 64 * 1024) {
                    pe.close();
                    fs::remove(part_exe, ec);
                    fail(L"Downloaded file is corrupted.");
                    return;
                }
            }

            {
                InstallSnapshot sp;
                sp.stage = Stage::Installing;
                sp.indeterminate = false;
                sp.step_text = L"Installing";
                sp.bytes_done = lf.size_bytes;
                sp.bytes_total = lf.size_bytes;
                update_snap(sp);
            }

            bool moved = false;
            for (int attempt = 0; attempt < 10; ++attempt) {
                if (is_reparse_point_path(final_exe) || is_reparse_point_path(part_exe)) break;
                DWORD attrs = GetFileAttributesW(final_exe.wstring().c_str());
                if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY)) {
                    SetFileAttributesW(final_exe.wstring().c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
                }
                if (MoveFileExW(part_exe.wstring().c_str(), final_exe.wstring().c_str(), MOVEFILE_REPLACE_EXISTING)) {
                    moved = true;
                    break;
                }
                Sleep(static_cast<DWORD>(150 + attempt * 150));
            }
            if (!moved) {
                fs::remove(part_exe, ec);
                fail(L"Close Reborn Client from the system tray and try again.");
                return;
            }

            const fs::path uninst_exe = dir / L"Uninstall.exe";
            const fs::path self_exe(get_self_exe_path());
            if (!self_exe.empty() && self_exe != uninst_exe && !is_reparse_point_path(uninst_exe)) {
                CopyFileW(self_exe.wstring().c_str(), uninst_exe.wstring().c_str(), FALSE);
            }

            CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
            PWSTR programs = nullptr;
            if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Programs, 0, nullptr, &programs)) && programs) {
                create_shell_shortcut(fs::path(programs) / L"Reborn Client" / L"Reborn Client.lnk",
                                      final_exe, dir, L"Reborn Client");
                CoTaskMemFree(programs);
            }
            if (mk_desktop) {
                PWSTR desktop = nullptr;
                if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Desktop, 0, nullptr, &desktop)) && desktop) {
                    create_shell_shortcut(fs::path(desktop) / L"Reborn Client.lnk",
                                          final_exe, dir, L"Reborn Client");
                    CoTaskMemFree(desktop);
                }
            }
            CoUninitialize();

            register_install(dir, final_exe, uninst_exe, ver, lf.size_bytes);

            {
                auto cfg = config::LauncherConfig::load();
                if (chk.manifest.published_at > 0) {
                    const uint64_t pub = static_cast<uint64_t>(chk.manifest.published_at);
                    if (pub > cfg.last_manifest_published_at) {
                        cfg.last_manifest_published_at = pub;
                        cfg.save();
                    }
                }
            }

            InstallSnapshot done_s;
            done_s.stage = Stage::Done;
            done_s.installed_version = ver;
            done_s.installed_exe_path = final_exe.wstring();
            done_s.bytes_done = lf.size_bytes;
            done_s.bytes_total = lf.size_bytes;
            installing.store(false);
            update_snap(done_s, true);
        });
    }

    void on_click(HitId h) {
        switch (h) {
        case HitId::MinBtn:
            ShowWindow(hwnd, SW_MINIMIZE);
            break;
        case HitId::CloseBtn:
            if (installing.load()) {
                cancel_flag.store(true);
            }
            DestroyWindow(hwnd);
            break;
        case HitId::BrowseBtn: {
            auto picked = game::pick_folder_dialog(hwnd, L"Choose Reborn Client install folder");
            if (picked.has_value() && game::is_safe_game_dir(*picked, false)) {
                fs::path p = fs::path(utf::to_wide(*picked));
                if (p.filename().wstring() != L"RebornClient") {
                    p /= L"RebornClient";
                }
                install_dir = p.wstring();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            break;
        }
        case HitId::ChkDesktop:
            chk_desktop = !chk_desktop;
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case HitId::ChkLaunch:
            chk_launch = !chk_launch;
            InvalidateRect(hwnd, nullptr, FALSE);
            break;
        case HitId::PrimaryBtn: {
            const Stage st = current_stage();
            if (st == Stage::Ready || st == Stage::Error) {
                start_install();
            } else if (st == Stage::Done) {
                launch_installed_client();
                DestroyWindow(hwnd);
            }
            break;
        }
        case HitId::SecondaryBtn: {
            const Stage st = current_stage();
            if (st == Stage::Installing) {
                cancel_flag.store(true);
            } else {
                DestroyWindow(hwnd);
            }
            break;
        }
        default:
            break;
        }
    }

    static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        InstallerApp* app = reinterpret_cast<InstallerApp*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        switch (msg) {
        case WM_NCCREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return TRUE;
        }
        case WM_ERASEBKGND:
            return 1;

        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            if (app) {
                RECT rc{};
                GetClientRect(hwnd, &rc);
                const int w = std::max(1, static_cast<int>(rc.right - rc.left));
                const int h = std::max(1, static_cast<int>(rc.bottom - rc.top));
                Gdiplus::Bitmap back(w, h, PixelFormat32bppPARGB);
                {
                    Gdiplus::Graphics g(&back);
                    app->paint_frame(g, app->scale);
                }
                Gdiplus::Graphics screen(hdc);
                screen.DrawImage(&back, 0, 0);
            }
            EndPaint(hwnd, &ps);
            return 0;
        }

        case WM_NCHITTEST: {
            if (app) {
                POINT pt{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
                ScreenToClient(hwnd, &pt);
                const float lx = static_cast<float>(pt.x) / app->scale;
                const float ly = static_cast<float>(pt.y) / app->scale;
                if (app->hit_test(lx, ly) == HitId::Caption) {
                    return HTCAPTION;
                }
            }
            return HTCLIENT;
        }

        case WM_MOUSEMOVE: {
            if (app) {
                if (!app->tracking_mouse) {
                    TRACKMOUSEEVENT tme{};
                    tme.cbSize = sizeof(tme);
                    tme.dwFlags = TME_LEAVE;
                    tme.hwndTrack = hwnd;
                    TrackMouseEvent(&tme);
                    app->tracking_mouse = true;
                }
                const float lx = static_cast<float>(GET_X_LPARAM(lp)) / app->scale;
                const float ly = static_cast<float>(GET_Y_LPARAM(lp)) / app->scale;
                const HitId h = app->hit_test(lx, ly);
                if (h != app->hover_hit) {
                    app->hover_hit = h;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            }
            return 0;
        }

        case WM_MOUSELEAVE:
            if (app) {
                app->tracking_mouse = false;
                if (app->hover_hit != HitId::None) {
                    app->hover_hit = HitId::None;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            }
            return 0;

        case WM_SETCURSOR:
            if (app && LOWORD(lp) == HTCLIENT) {
                const bool hand = (app->hover_hit != HitId::None && app->hover_hit != HitId::Caption);
                SetCursor(LoadCursorW(nullptr, hand ? IDC_HAND : IDC_ARROW));
                return TRUE;
            }
            break;

        case WM_LBUTTONDOWN:
            if (app) {
                const float lx = static_cast<float>(GET_X_LPARAM(lp)) / app->scale;
                const float ly = static_cast<float>(GET_Y_LPARAM(lp)) / app->scale;
                const HitId h = app->hit_test(lx, ly);
                if (h == HitId::None || h == HitId::Caption) {
                    ReleaseCapture();
                    SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
                    return 0;
                }
                app->pressed_hit = h;
                SetCapture(hwnd);
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;

        case WM_LBUTTONUP:
            if (app) {
                if (GetCapture() == hwnd) ReleaseCapture();
                const float lx = static_cast<float>(GET_X_LPARAM(lp)) / app->scale;
                const float ly = static_cast<float>(GET_Y_LPARAM(lp)) / app->scale;
                const HitId up_h = app->hit_test(lx, ly);
                const HitId was = app->pressed_hit;
                app->pressed_hit = HitId::None;
                InvalidateRect(hwnd, nullptr, FALSE);
                if (was != HitId::None && was == up_h) {
                    app->on_click(was);
                }
            }
            return 0;

        case WM_TIMER:
            if (app && wp == kAnimTimerId) {
                if (app->current_stage() == Stage::Installing) {
                    app->anim_phase += 0.025f;
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            }
            return 0;

        case WM_APP_INST_PROGRESS:
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;

        case WM_APP_INST_DONE:
            if (app) {
                InvalidateRect(hwnd, nullptr, FALSE);
                if (app->current_stage() == Stage::Done && app->chk_launch) {
                    app->launch_installed_client();
                    DestroyWindow(hwnd);
                }
            }
            return 0;

        case WM_DPICHANGED:
            if (app) {
                app->scale = static_cast<float>(HIWORD(wp)) / 96.0f;
                const auto* suggested = reinterpret_cast<const RECT*>(lp);
                if (suggested) {
                    SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                                 static_cast<int>(std::round(kLogicalW * app->scale)),
                                 static_cast<int>(std::round(kLogicalH * app->scale)),
                                 SWP_NOZORDER | SWP_NOACTIVATE);
                }
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;

        case WM_KEYDOWN:
            if (app) {
                if (wp == VK_ESCAPE && app->current_stage() != Stage::Installing) {
                    DestroyWindow(hwnd);
                    return 0;
                }
                if (wp == VK_RETURN && app->current_stage() != Stage::Installing) {
                    app->on_click(HitId::PrimaryBtn);
                    return 0;
                }
            }
            break;

        case WM_DESTROY:
            KillTimer(hwnd, kAnimTimerId);
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
};

}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool do_uninstall = false;
    std::wstring preview_path;
    std::wstring preview_stage = L"ready";
    for (int i = 1; i < argc; ++i) {
        std::wstring a(argv[i]);
        if (a == L"--uninstall") do_uninstall = true;
        else if (a == L"--render-preview" && i + 1 < argc) preview_path = argv[++i];
        else if (a == L"--stage" && i + 1 < argc) preview_stage = argv[++i];
    }
    if (argv) LocalFree(argv);

    if (!do_uninstall && preview_path.empty()) {
        const fs::path self_p(get_self_exe_path());
        if (_wcsicmp(self_p.filename().wstring().c_str(), L"Uninstall.exe") == 0) {
            do_uninstall = true;
        }
    }

    if (do_uninstall) {
        const int rc = run_uninstall();
        CoUninitialize();
        return rc;
    }

    Gdiplus::GdiplusStartupInput gdip_in{};
    ULONG_PTR gdip_tok = 0;
    if (Gdiplus::GdiplusStartup(&gdip_tok, &gdip_in, nullptr) != Gdiplus::Ok) {
        CoUninitialize();
        return 1;
    }

    InstallerApp app;
    app.hinst = hInstance;
    app.init_defaults();

    if (!preview_path.empty()) {
        if (preview_stage == L"installing") {
            app.snap.stage = Stage::Installing;
            app.snap.step_text = L"Downloading";
            app.snap.bytes_done = 1850000;
            app.snap.bytes_total = 3000000;
            app.snap.speed_bps = 14.2 * 1024.0 * 1024.0;
        } else if (preview_stage == L"done") {
            app.snap.stage = Stage::Done;
            app.snap.installed_version = updater::kCurrentLauncherVersion;
        } else if (preview_stage == L"error") {
            app.snap.stage = Stage::Error;
            app.snap.error_text = L"Could not connect to server. Check your internet.";
        }
        bool saved = false;
        {
            const float s = 2.0f;
            Gdiplus::Bitmap bmp(static_cast<int>(kLogicalW * s), static_cast<int>(kLogicalH * s), PixelFormat32bppPARGB);
            {
                Gdiplus::Graphics g(&bmp);
                app.paint_frame(g, s);
            }
            saved = save_bitmap_png(bmp, preview_path);
        }
        app.logo_bmp.reset();
        Gdiplus::GdiplusShutdown(gdip_tok);
        CoUninitialize();
        return saved ? 0 : 2;
    }

    HICON big_ico = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(1), IMAGE_ICON,
        GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR | LR_SHARED));
    HICON sm_ico = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(1), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR | LR_SHARED));

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = InstallerApp::wnd_proc;
    wc.hInstance = hInstance;
    wc.hIcon = big_ico ? big_ico : LoadIconW(hInstance, MAKEINTRESOURCEW(1));
    wc.hIconSm = sm_ico ? sm_ico : wc.hIcon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = kWndClass;
    RegisterClassExW(&wc);

    HDC hdc = GetDC(nullptr);
    const int dpi = hdc ? GetDeviceCaps(hdc, LOGPIXELSX) : 96;
    if (hdc) ReleaseDC(nullptr, hdc);
    app.scale = static_cast<float>(dpi) / 96.0f;

    const int w = static_cast<int>(std::round(kLogicalW * app.scale));
    const int h = static_cast<int>(std::round(kLogicalH * app.scale));
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    const int x = work.left + ((work.right - work.left) - w) / 2;
    const int y = work.top + ((work.bottom - work.top) - h) / 2;

    app.hwnd = CreateWindowExW(
        WS_EX_APPWINDOW,
        kWndClass,
        L"Reborn Client",
        WS_POPUP | WS_MINIMIZEBOX | WS_SYSMENU,
        x, y, w, h,
        nullptr, nullptr, hInstance, &app
    );
    if (!app.hwnd) {
        app.logo_bmp.reset();
        Gdiplus::GdiplusShutdown(gdip_tok);
        CoUninitialize();
        return 1;
    }

    BOOL dark_mode = TRUE;
    DwmSetWindowAttribute(app.hwnd, kDwmUseDarkMode, &dark_mode, sizeof(dark_mode));
    DwmSetWindowAttribute(app.hwnd, kDwmWindowCornerPreference, &kDwmDoNotRound, sizeof(kDwmDoNotRound));
    COLORREF border_col = RGB(23, 51, 77);
    DwmSetWindowAttribute(app.hwnd, kDwmBorderColor, &border_col, sizeof(border_col));
    const MARGINS margins{1, 1, 1, 1};
    DwmExtendFrameIntoClientArea(app.hwnd, &margins);

    SetTimer(app.hwnd, kAnimTimerId, 30, nullptr);
    ShowWindow(app.hwnd, SW_SHOW);
    UpdateWindow(app.hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    app.logo_bmp.reset();
    Gdiplus::GdiplusShutdown(gdip_tok);
    CoUninitialize();
    return 0;
}
