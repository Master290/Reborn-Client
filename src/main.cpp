#include <windows.h>
#include <windowsx.h>
#include <ole2.h>
#include <shellapi.h>
#include <commctrl.h>
#include <winhttp.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "cloud_sync.hpp"
#include "config.hpp"
#include "game.hpp"
#include "game_installer.hpp"
#include "hwid.hpp"
#include "popup_menu.hpp"
#include "protocol.hpp"
#include "updater.hpp"
#include "utf.hpp"
#include "verifier.hpp"
#include "webview_host.hpp"
#include "workshop_sync.hpp"

namespace {

constexpr UINT WM_APP_TRAY              = WM_APP + 1;
constexpr UINT WM_APP_GAME_EXITED       = WM_APP + 2;
constexpr UINT WM_APP_SELFTEST_STEP     = WM_APP + 3;
constexpr UINT WM_APP_MENU_ACTION       = WM_APP + 4;
constexpr UINT WM_APP_VERIFY_PROGRESS   = WM_APP + 5;
constexpr UINT WM_APP_VERIFY_DONE       = WM_APP + 6;
constexpr UINT WM_APP_SS_UPLOAD_DONE    = WM_APP + 7;
constexpr UINT WM_APP_WORKSHOP_PROGRESS = WM_APP + 8;
constexpr UINT WM_APP_UPDATE_CHECK_DONE = WM_APP + 9;
constexpr UINT WM_APP_UPDATE_PROGRESS   = WM_APP + 10;
constexpr UINT WM_APP_UPDATE_DONE       = WM_APP + 11;
constexpr UINT WM_APP_CLOUD_SYNC_DONE   = WM_APP + 12;
constexpr UINT WM_APP_PROTOCOL_URI      = WM_APP + 13;
constexpr UINT WM_APP_OPEN_LOGIN        = WM_APP + 14;
constexpr UINT WM_APP_INSTALL_PROGRESS  = WM_APP + 15;
constexpr UINT WM_APP_INSTALL_DONE      = WM_APP + 16;
constexpr UINT WM_APP_HWID_CHECK_DONE   = WM_APP + 17;

constexpr UINT kTrayIconId = 1001;
constexpr UINT_PTR kToastTimerId      = 2001;
constexpr UINT_PTR kPollTimerId       = 2002;
constexpr UINT_PTR kBootAuthTimerId   = 2003;
constexpr UINT_PTR kAuthPollTimerId   = 2004;
constexpr UINT_PTR kAutoUpdateTimerId = 2005;
constexpr UINT kAutoUpdatePollIntervalMs = 60000;

constexpr wchar_t kMainClass[]     = L"CSRebornSteam2018MainWnd";
constexpr wchar_t kHostClass[]     = L"CSRebornSteam2018WebHost";
constexpr wchar_t kFriendsClass[]  = L"CSRebornSteam2018FriendsWnd";
constexpr wchar_t kSettingsClass[] = L"CSRebornSteam2018SettingsWnd";
constexpr wchar_t kChatClass[]     = L"CSRebornSteam2018ChatWnd";
constexpr wchar_t kToastClass[]    = L"CSRebornSteam2018ToastWnd";
constexpr wchar_t kLoginClass[]    = L"CSRebornSteam2018LoginWnd";

constexpr double HEADER_HEIGHT_LOGICAL = 102.0;
constexpr double FOOTER_HEIGHT_LOGICAL = 63.0;
constexpr double SIDE_INSET_LOGICAL    = 10.0;

double get_window_scale(HWND hwnd) {
    UINT dpi = hwnd ? GetDpiForWindow(hwnd) : 96;
    if (dpi == 0) dpi = 96;
    return static_cast<double>(dpi) / 96.0;
}

int scaled_px(double logical, double scale) {
    return static_cast<int>(std::lround(logical * scale));
}

void paint_steam_frame(HWND hwnd, bool top_gradient, bool is_maximized) {
    PAINTSTRUCT ps{};
    HDC hdc = BeginPaint(hwnd, &ps);
    if (!hdc) return;

    RECT rc{};
    GetClientRect(hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;

    HBRUSH bg = CreateSolidBrush(RGB(42, 46, 51));
    FillRect(hdc, &rc, bg);
    DeleteObject(bg);

    if (top_gradient && !is_maximized && w > 2 && h > 2) {
        double scale = get_window_scale(hwnd);
        int grad_h = std::min(h - 2, std::max(1, scaled_px(175.0, scale)));
        for (int row = 1; row < 1 + grad_h; ++row) {
            float t = static_cast<float>(row - 1) / static_cast<float>(grad_h);
            BYTE r = static_cast<BYTE>(25 + (42 - 25) * t);
            BYTE g = static_cast<BYTE>(32 + (46 - 32) * t);
            BYTE b = static_cast<BYTE>(46 + (51 - 46) * t);
            HBRUSH sb = CreateSolidBrush(RGB(r, g, b));
            RECT strip{1, row, w - 1, row + 1};
            FillRect(hdc, &strip, sb);
            DeleteObject(sb);
        }
    }

    if (!is_maximized && w > 1 && h > 1) {
        HBRUSH border = CreateSolidBrush(RGB(23, 51, 77));
        FrameRect(hdc, &rc, border);
        DeleteObject(border);
    }

    EndPaint(hwnd, &ps);
}

LRESULT hit_test_resizable_frame(HWND hwnd, LPARAM lparam) {
    if (IsZoomed(hwnd)) return HTCLIENT;
    RECT wr{};
    GetWindowRect(hwnd, &wr);
    int x = GET_X_LPARAM(lparam);
    int y = GET_Y_LPARAM(lparam);
    double s = get_window_scale(hwnd);
    int edge = std::max(4, scaled_px(4.0, s));
    int corner = std::max(10, scaled_px(10.0, s));

    bool on_left   = (x >= wr.left && x < wr.left + edge);
    bool on_right  = (x <= wr.right && x > wr.right - edge);
    bool on_top    = (y >= wr.top && y < wr.top + edge);
    bool on_bottom = (y <= wr.bottom && y > wr.bottom - edge);

    bool c_left   = (x >= wr.left && x < wr.left + corner);
    bool c_right  = (x <= wr.right && x > wr.right - corner);
    bool c_top    = (y >= wr.top && y < wr.top + corner);
    bool c_bottom = (y <= wr.bottom && y > wr.bottom - corner);

    if ((on_top && c_left) || (on_left && c_top))       return HTTOPLEFT;
    if ((on_top && c_right) || (on_right && c_top))     return HTTOPRIGHT;
    if ((on_bottom && c_left) || (on_left && c_bottom)) return HTBOTTOMLEFT;
    if ((on_bottom && c_right) || (on_right && c_bottom)) return HTBOTTOMRIGHT;
    if (on_left)   return HTLEFT;
    if (on_right)  return HTRIGHT;
    if (on_top)    return HTTOP;
    if (on_bottom) return HTBOTTOM;
    return HTCLIENT;
}

void copy_utf8_to_clipboard(HWND owner, const std::string& text) {
    std::wstring w = utf::to_wide(text);
    if (!OpenClipboard(owner)) return;
    EmptyClipboard();
    size_t bytes = (w.size() + 1) * sizeof(wchar_t);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (hg) {
        void* dst = GlobalLock(hg);
        if (dst) {
            std::memcpy(dst, w.c_str(), bytes);
            GlobalUnlock(hg);
            SetClipboardData(CF_UNICODETEXT, hg);
        } else {
            GlobalFree(hg);
        }
    }
    CloseClipboard();
}

std::string read_utf8_from_clipboard(HWND owner) {
    if (!OpenClipboard(owner)) return {};
    std::string out;
    HANDLE hd = GetClipboardData(CF_UNICODETEXT);
    if (hd) {
        if (const wchar_t* src = static_cast<const wchar_t*>(GlobalLock(hd))) {
            out = utf::to_utf8(src);
            GlobalUnlock(hd);
        }
    }
    CloseClipboard();
    return out;
}

std::string js_quote(const std::string& s) {
    return nlohmann::json(s).dump();
}

bool is_safe_cookie_value(std::string_view cookie) {
    return game::is_safe_overlay_cookie(cookie);
}

std::string extract_url_path_lower(std::string_view url) {
    const size_t sep = url.find("://");
    if (sep == std::string_view::npos) return {};
    const std::string_view after = url.substr(sep + 3);
    const size_t slash = after.find('/');
    if (slash == std::string_view::npos) return "/";
    std::string_view path = after.substr(slash);
    const size_t qf = path.find_first_of("?#");
    if (qf != std::string_view::npos) path = path.substr(0, qf);
    std::string out(path);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

bool is_login_nav_url(std::string_view url, std::string_view web_base_url, bool authenticated) {
    auto uo = config::parse_url_origin(url);
    if (!uo.has_value()) return false;
    const std::string path = extract_url_path_lower(url);

    if (uo->host == "steamcommunity.com" &&
        (path == "/openid/login" || path.starts_with("/openid/login/"))) {
        return true;
    }

    if (!authenticated) {
        auto bo = config::parse_url_origin(web_base_url);
        if (bo.has_value() && *uo == *bo) {
            std::string base_path = extract_url_path_lower(web_base_url);
            if (base_path == "/") base_path.clear();
            while (!base_path.empty() && base_path.back() == '/') base_path.pop_back();
            const std::string login_path = base_path + "/auth/login";
            if (path == login_path || path.starts_with(login_path + "/")) {
                return true;
            }
        }
    }
    return false;
}

bool is_reparse_point_path(const std::filesystem::path& p) {
    DWORD attr = GetFileAttributesW(p.wstring().c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

std::string session_bridge_js(const std::string& expected_origin) {
    return std::string(R"JS(
    (function() {
      const EXPECTED_ORIGIN = )JS") + js_quote(expected_origin) + std::string(R"JS(;
      if (window !== window.top) return;
      if (window.location.origin !== EXPECTED_ORIGIN) return;
      if (window.__csrBridgeInstalled) return;
      window.__csrBridgeInstalled = true;

      // Desktop Steam client hides the website's duplicate #global_header cleanly before paint
      function injectDesktopClientStyle() {
        try {
          if (document.getElementById('csr-desktop-client-style')) return true;
          const target = document.head || document.documentElement;
          if (!target) return false;
          const st = document.createElement('style');
          st.id = 'csr-desktop-client-style';
          st.textContent = '#global_header { display: none !important; }';
          target.appendChild(st);
          return true;
        } catch (_) {
          return false;
        }
      }
      if (!injectDesktopClientStyle()) {
        try {
          const obs = new MutationObserver(() => {
            if (injectDesktopClientStyle()) obs.disconnect();
          });
          obs.observe(document, { childList: true, subtree: true });
        } catch (_) {}
      }

      function post(kind, data) {
        try { window.ipc.postMessage(JSON.stringify({ kind, data })); } catch (_) {}
      }
      function syncSession() {
        injectDesktopClientStyle();
        post('url', window.location.href);
        fetch('/api/launcher/me', { credentials: 'include', cache: 'no-store' })
          .then(r => (r.ok || r.status === 401 || r.status === 403) ? r.json().catch(() => null) : null)
          .then(d => { if (d) post('session', d); })
          .catch(() => {});
      }
      window.__csrSyncSession = syncSession;
      window.__csrSyncAchievements = function() {
        fetch('/api/achievements', { credentials: 'include', cache: 'no-store' })
          .then(r => r.ok ? r.json().catch(() => null) : null)
          .then(d => { if (d && d.ok) post('achievements', d); })
          .catch(() => {});
      };
      window.__csrSetPresence = function(status, gameRunning) {
        try {
          var st = String(status || 'online');
          fetch('/api/launcher/presence', {
            method: 'POST',
            credentials: 'include',
            keepalive: true,
            headers: { 'Content-Type': 'application/json', 'X-CSReborn-Client': '1' },
            body: JSON.stringify({ status: st, game_running: !!gameRunning })
          }).then(function() {
            if (st !== 'disconnect') syncSession();
          }).catch(() => {});
        } catch (_) {}
      };
      window.__csrSetLang = function(code, shouldReload) {
        fetch('/lang/' + (code === 'ru' ? 'ru' : 'en'), { credentials: 'include', cache: 'no-store' })
          .finally(() => {
            if (shouldReload) {
              window.location.reload();
            } else {
              syncSession();
            }
          });
      };
      window.__csrFetchChat = function(friendSid) {
        fetch('/api/chat/messages/' + encodeURIComponent(friendSid), { credentials: 'include', cache: 'no-store' })
          .then(r => r.ok ? r.json() : { ok: false, friend_sid: String(friendSid), messages: [] })
          .then(d => { if (d) post('chat_history', d); })
          .catch(() => post('chat_history', { ok: false, friend_sid: String(friendSid), messages: [] }));
      };
      window.__csrSendChat = function(friendSid, body) {
        const text = String(body || '');
        fetch('/api/chat/messages/' + encodeURIComponent(friendSid), {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json', 'X-CSReborn-Client': '1' },
          body: JSON.stringify({ body: text })
        })
          .then(r => r.ok ? r.json() : null)
          .then(d => {
            if (d && d.ok && d.message) {
              post('chat_sent', { friend_sid: String(friendSid), message: d.message });
            } else {
              post('chat_send_failed', { friend_sid: String(friendSid), body: text });
            }
          })
          .catch(() => {
            post('chat_send_failed', { friend_sid: String(friendSid), body: text });
          });
      };
      window.__csrPasteText = function(txt) {
        const el = document.activeElement;
        if (!el) return;
        if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') {
          const s = el.selectionStart || 0;
          const e = el.selectionEnd || 0;
          const v = el.value || '';
          el.value = v.slice(0, s) + txt + v.slice(e);
          el.selectionStart = el.selectionEnd = s + txt.length;
          el.dispatchEvent(new Event('input', { bubbles: true }));
        } else if (el.isContentEditable) {
          document.execCommand('insertText', false, txt);
        }
      };
      window.__csrLogout = function(silent) {
        fetch('/api/launcher/logout', {
          method: 'POST',
          credentials: 'include',
          keepalive: true,
          headers: { 'X-CSReborn-Client': '1' }
        })
          .catch(() => {})
          .finally(() => {
            if (!silent) post('logged_out', null);
            try {
              if (window.location.pathname !== '/store') window.location.href = '/store';
              else setTimeout(syncSession, 250);
            } catch (_) {}
          });
      };
      window.__csrStartBrowserAuth = function() {
        fetch('/api/launcher/auth/start', {
          method: 'POST',
          credentials: 'include',
          headers: { 'X-CSReborn-Client': '1' }
        })
          .then(r => r.ok ? r.json() : null)
          .then(d => {
            if (d && d.ok && d.code && d.user_code && d.poll_secret && d.auth_url) {
              post('browser_auth_started', {
                code: String(d.code),
                user_code: String(d.user_code),
                poll_secret: String(d.poll_secret),
                auth_url: String(d.auth_url)
              });
            } else {
              post('browser_auth_error', (d && d.error) || 'start_failed');
            }
          })
          .catch(() => post('browser_auth_error', 'start_failed'));
      };
      window.__csrPollBrowserAuth = function(code, pollSecret) {
        if (!code || !pollSecret) return;
        fetch('/api/launcher/auth/poll/' + encodeURIComponent(code), {
          method: 'POST',
          credentials: 'include',
          cache: 'no-store',
          headers: {
            'X-CSReborn-Client': '1',
            'X-Launcher-Poll-Secret': String(pollSecret)
          }
        })
          .then(r => r.ok ? r.json() : null)
          .then(d => {
            if (!d) return;
            if (d.status === 'complete') {
              fetch('/api/launcher/me', { credentials: 'include', cache: 'no-store' })
                .then(r => (r.ok || r.status === 401 || r.status === 403) ? r.json().catch(() => null) : null)
                .then(me => {
                  if (me && me.authenticated) post('browser_auth_complete', me);
                  else if (me && me.banned) post('browser_auth_error', 'banned');
                  else post('browser_auth_error', 'steam_verify_failed');
                })
                .catch(() => post('browser_auth_error', 'steam_verify_failed'));
            } else if (d.status === 'failed') {
              post('browser_auth_error', d.error || 'steam_cancelled');
            } else if (d.status === 'expired') {
              post('browser_auth_error', 'expired');
            }
          })
          .catch(() => {});
      };
      document.addEventListener('contextmenu', (e) => {
        e.preventDefault();
        const sel = (window.getSelection && window.getSelection().toString()) || '';
        const t = e.target;
        const isEditable = !!(t && (t.isContentEditable ||
          (t.tagName === 'TEXTAREA' && !t.readOnly && !t.disabled) ||
          (t.tagName === 'INPUT' && !t.readOnly && !t.disabled && !['button','submit','checkbox','radio','file'].includes((t.type || '').toLowerCase()))));
        const a = t && t.closest ? t.closest('a[href]') : null;
        post('web_ctx_menu', {
          x: Math.round(e.clientX),
          y: Math.round(e.clientY),
          has_selection: sel.length > 0,
          selected_text: sel,
          is_editable: isEditable,
          link_url: a ? a.href : '',
          page_url: window.location.href
        });
      }, true);
      document.addEventListener('click', (e) => {
        const a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
        if (a && a.href && /^csreborn:\/\//i.test(a.href)) {
          e.preventDefault();
          post('protocol_uri', a.href);
        }
      }, true);
      document.addEventListener('mousedown', () => post('hide_popup', null), true);
      document.addEventListener('keydown', (e) => { if (e.key === 'Escape') post('hide_popup', null); }, true);
      if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => {
          injectDesktopClientStyle();
          syncSession();
        });
      } else {
        injectDesktopClientStyle();
        syncSession();
      }
      // Note: primary 2-second polling is driven by a native Win32 WM_TIMER so Chromium never throttles it.
    })();
    )JS");
}

struct CliOptions {
    std::optional<std::filesystem::path> custom_profile;
    std::optional<std::string> start_tab;
    std::optional<std::string> start_menu;
    std::optional<std::string> start_chat_sid;
    std::optional<std::string> force_lang;
    std::optional<std::string> protocol_uri;
    bool start_friends = false;
    bool start_settings = false;
    std::string start_settings_pane = "general";
    bool start_login = false;
    bool run_self_test = false;
    bool start_verify = false;
    bool demo_toast = false;
    bool post_update_cleanup = false;
};

CliOptions parse_cli() {
    CliOptions o;
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return o;
    bool has_uri_flag = false;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--profile" && i + 1 < argc) {
            o.custom_profile = std::filesystem::path(argv[++i]);
        } else if (a == L"--tab" && i + 1 < argc) {
            o.start_tab = utf::to_utf8(argv[++i]);
        } else if (a == L"--open-menu" && i + 1 < argc) {
            o.start_menu = utf::to_utf8(argv[++i]);
        } else if (a == L"--open-chat" && i + 1 < argc) {
            o.start_chat_sid = utf::to_utf8(argv[++i]);
        } else if (a == L"--lang" && i + 1 < argc) {
            o.force_lang = utf::to_utf8(argv[++i]);
        } else if (a == L"--uri" && i + 1 < argc) {
            has_uri_flag = true;
            o.protocol_uri = utf::to_utf8(argv[++i]);
        } else if (a == L"--open-friends") {
            o.start_friends = true;
        } else if (a == L"--open-settings") {
            o.start_settings = true;
            if (i + 1 < argc) {
                std::string cand = utf::to_utf8(argv[i + 1]);
                if (cand == "general" || cand == "ingame" || cand == "screenshots" ||
                    cand == "local" || cand == "cloud" || cand == "interface" || cand == "about") {
                    o.start_settings_pane = std::move(cand);
                    ++i;
                }
            }
        } else if (a == L"--login") {
            o.start_login = true;
        } else if (a == L"--self-test") {
            o.run_self_test = true;
        } else if (a == L"--verify") {
            o.start_verify = true;
        } else if (a == L"--demo-toast") {
            o.demo_toast = true;
        } else if (a == L"--post-update-cleanup") {
            o.post_update_cleanup = true;
        } else {
            std::string u = utf::to_utf8(a);
            if (u.size() >= 11 &&
                std::tolower(static_cast<unsigned char>(u[0])) == 'c' &&
                u.find("://") == 8) {
                std::string pref = u.substr(0, 11);
                for (char& ch : pref) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                if (pref == "csreborn://") {
                    o.protocol_uri = std::move(u);
                }
            }
        }
    }
    LocalFree(argv);

    if (has_uri_flag || o.protocol_uri.has_value()) {
        o.custom_profile.reset();
        o.start_tab.reset();
        o.start_menu.reset();
        o.start_chat_sid.reset();
        o.force_lang.reset();
        o.start_friends = false;
        o.start_settings = false;
        o.start_settings_pane = "general";
        o.start_login = false;
        o.run_self_test = false;
        o.start_verify = false;
        o.demo_toast = false;
        o.post_update_cleanup = false;
    }
    return o;
}

class App {
public:
    HINSTANCE hinst = nullptr;
    CliOptions cli;
    config::LauncherConfig cfg;
    wv::WebViewEnv wv_env;

    HWND main_hwnd = nullptr;
    HWND chrome_host_hwnd = nullptr;
    HWND content_host_hwnd = nullptr;
    std::unique_ptr<wv::WebViewPane> chrome_pane;
    std::unique_ptr<wv::WebViewPane> content_pane;

    HWND friends_hwnd = nullptr;
    HWND friends_host_hwnd = nullptr;
    std::unique_ptr<wv::WebViewPane> friends_pane;

    HWND settings_hwnd = nullptr;
    HWND settings_host_hwnd = nullptr;
    std::unique_ptr<wv::WebViewPane> settings_pane;
    std::string settings_pane_tab = "general";

    HWND chat_hwnd = nullptr;
    HWND chat_host_hwnd = nullptr;
    std::unique_ptr<wv::WebViewPane> chat_pane;
    std::string pending_chat_open_sid;
    std::string active_chat_sid;

    struct ToastItem {
        std::string kind;
        std::string steamid64;
        std::string persona_name;
        std::string avatar_url;
        std::string status;
        std::string line1;
        std::string line2;
    };
    HWND toast_hwnd = nullptr;
    HWND toast_host_hwnd = nullptr;
    std::unique_ptr<wv::WebViewPane> toast_pane;
    bool toast_pane_ready = false;
    bool toast_showing = false;
    bool toast_full_rgn_applied = false;
    int toast_last_vis_h = -1;
    std::deque<ToastItem> toast_queue;
    ToastItem current_toast;
    std::chrono::steady_clock::time_point toast_start_time;

    HWND login_hwnd = nullptr;
    HWND login_host_hwnd = nullptr;
    std::unique_ptr<wv::WebViewPane> login_pane;
    std::string pending_browser_auth_code;
    std::string pending_auth_poll_secret;
    std::string pending_auth_user_code;
    bool browser_auth_requested = false;
    bool main_shown = false;
    bool awaiting_initial_auth = false;
    bool pending_force_logout_on_boot = false;
    std::string login_last_error;

    std::string ctx_friend_sid;
    std::string web_ctx_selected_text;
    std::string web_ctx_link_url;
    std::string web_ctx_page_url;

    bool presence_seeded = false;
    std::unordered_map<std::string, std::string> prev_friend_status;
    uint64_t last_seen_msg_id = 0;
    std::optional<nlohmann::json> current_achievements;
    bool achievements_seeded = false;
    std::unordered_set<std::string> seen_achievement_apis;
    int ach_poll_ticks = 0;
    bool has_local_presence_set = false;
    std::chrono::steady_clock::time_point last_local_presence_set{};

    HANDLE single_mutex = nullptr;
    HANDLE shutdown_event = nullptr;

    bool content_visible = false;
    bool startup_applied = false;
    bool tray_added = false;
    std::atomic<bool> shutting_down{false};
    std::atomic<bool> game_running{false};
    std::mutex game_proc_mu;
    HANDLE game_proc_handle = nullptr;
    DWORD game_pid = 0;
    std::atomic<bool> self_test_failed{false};

    struct BgThread {
        std::shared_ptr<std::atomic<bool>> done;
        std::thread th;
    };
    std::mutex bg_threads_mu;
    std::vector<BgThread> bg_threads;

    template <typename Fn>
    void spawn_bg_thread(Fn&& fn) {
        if (shutting_down.load()) return;
        auto done = std::make_shared<std::atomic<bool>>(false);
        std::lock_guard<std::mutex> lk(bg_threads_mu);
        if (shutting_down.load()) return;
        for (auto it = bg_threads.begin(); it != bg_threads.end(); ) {
            if (it->done->load(std::memory_order_acquire)) {
                if (it->th.joinable()) it->th.join();
                it = bg_threads.erase(it);
            } else {
                ++it;
            }
        }
        std::thread th([done, f = std::forward<Fn>(fn)]() mutable {
            f();
            done->store(true, std::memory_order_release);
        });
        bg_threads.push_back(BgThread{std::move(done), std::move(th)});
    }

    void join_all_bg_threads_on_shutdown() {
        shutting_down.store(true);
        update_cancel.store(true);
        install_cancel.store(true);
        if (shutdown_event) {
            SetEvent(shutdown_event);
        }
        std::vector<BgThread> to_join;
        {
            std::lock_guard<std::mutex> lk(bg_threads_mu);
            to_join.swap(bg_threads);
        }
        for (auto& bt : to_join) {
            if (bt.th.joinable()) bt.th.join();
        }
    }

    ~App() {
        join_all_bg_threads_on_shutdown();
        join_verify_thread_on_shutdown();
        workshop_mgr.shutdown();
        if (!pending_launch_cookie.empty()) {
            SecureZeroMemory(pending_launch_cookie.data(), pending_launch_cookie.size());
            pending_launch_cookie.clear();
        }
        if (!pending_hwid_launch_cookie.empty()) {
            SecureZeroMemory(pending_hwid_launch_cookie.data(), pending_hwid_launch_cookie.size());
            pending_hwid_launch_cookie.clear();
        }
        {
            std::lock_guard<std::mutex> lk(game_proc_mu);
            if (game_proc_handle) {
                CloseHandle(game_proc_handle);
                game_proc_handle = nullptr;
            }
            game_pid = 0;
        }
        if (shutdown_event) {
            CloseHandle(shutdown_event);
            shutdown_event = nullptr;
        }
        if (single_mutex) {
            CloseHandle(single_mutex);
            single_mutex = nullptr;
        }
    }

    std::string expected_web_origin() const {
        auto o = config::parse_url_origin(cfg.web_base_url);
        return o.has_value() ? o->serialized() : std::string(config::kDefaultWebBaseUrl);
    }

    std::vector<verifier::ManifestEntry> manifest_cache;
    std::atomic<bool> verify_running{false};
    std::atomic<bool> verify_cancel{false};
    std::thread verify_thread;
    std::mutex verify_mu;
    std::optional<verifier::Progress> latest_verify_progress;
    std::optional<verifier::Report> latest_verify_report;

    bool protocol_registered = false;
    std::string pending_protocol_uri;
    std::mutex protocol_mu;
    std::vector<std::string> incoming_protocol_uris;

    void enqueue_protocol_uri(std::string uri) {
        if (shutting_down.load() || uri.empty() || uri.size() > protocol::kMaxUriBytes) return;
        if (main_hwnd && IsWindow(main_hwnd)) {
            {
                std::lock_guard<std::mutex> lk(protocol_mu);
                incoming_protocol_uris.push_back(std::move(uri));
            }
            PostMessageW(main_hwnd, WM_APP_PROTOCOL_URI, 0, 0);
        } else {
            pending_protocol_uri = std::move(uri);
        }
    }

    static std::string sanitize_protocol_log_line(const std::string& raw) {
        std::string s;
        s.reserve(std::min<std::size_t>(raw.size(), 512));
        for (unsigned char c : raw) {
            if (s.size() >= 512) break;
            if (c < 0x20 || c == 0x7F) {
                s.push_back(' ');
            } else {
                s.push_back(static_cast<char>(c));
            }
        }

        std::string low = s;
        for (char& ch : low) {
            if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
        }
        constexpr std::string_view kConnectPrefix = "csreborn://connect/";
        std::size_t pos = low.find(kConnectPrefix);
        while (pos != std::string::npos) {
            const std::size_t host_start = pos + kConnectPrefix.size();
            const std::size_t slash = s.find('/', host_start);
            if (slash != std::string::npos && slash + 1 < s.size()) {
                const std::size_t pw_start = slash + 1;
                std::size_t pw_end = pw_start;
                while (pw_end < s.size() && s[pw_end] != ' ' && s[pw_end] != '?' &&
                       s[pw_end] != '#' && s[pw_end] != '/') {
                    ++pw_end;
                }
                if (pw_end > pw_start) {
                    s.replace(pw_start, pw_end - pw_start, "<redacted>");
                    low.replace(pw_start, pw_end - pw_start, "<redacted>");
                    pos = low.find(kConnectPrefix, pw_start + 10);
                    continue;
                }
            }
            pos = low.find(kConnectPrefix, host_start);
        }
        return s;
    }

    static void append_protocol_log(const std::string& line) {
        static std::mutex log_mu;
        std::lock_guard<std::mutex> lk(log_mu);
        try {
            const auto app_dir = config::app_data_dir();
            const auto p = app_dir / L"protocol.log";
            if (is_reparse_point_path(app_dir) || is_reparse_point_path(p)) return;
            std::error_code ec;
            if (std::filesystem::exists(p, ec) && std::filesystem::file_size(p, ec) > 32768) {
                std::filesystem::remove(p, ec);
            }
            if (is_reparse_point_path(p)) return;
            std::ofstream ofs(p, std::ios::binary | std::ios::app);
            if (!ofs.is_open()) return;
            SYSTEMTIME st{};
            GetLocalTime(&st);
            char ts[32]{};
            std::snprintf(ts, sizeof(ts), "%04u-%02u-%02u %02u:%02u:%02u ",
                          st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
            ofs << ts << sanitize_protocol_log_line(line) << "\r\n";
        } catch (...) {}
    }

    std::atomic<bool> update_check_running{false};
    std::atomic<bool> update_apply_running{false};
    std::atomic<bool> update_cancel{false};
    std::mutex update_mu;
    std::optional<updater::CheckResult> latest_update_check;
    std::optional<updater::Progress> latest_update_progress;
    bool auto_update_checked = false;
    std::string last_notified_update_key;

    std::atomic<bool> install_running{false};
    std::atomic<bool> install_cancel{false};
    std::mutex install_mu;
    std::optional<game_installer::InstallProgress> latest_install_progress;

    std::atomic<bool> cloud_sync_running{false};
    std::mutex cloud_mu;
    std::optional<cloud_sync::SyncResult> latest_cloud_result;
    bool cloud_launch_after_sync = false;
    bool initial_cloud_queried = false;
    std::vector<std::string> pending_launch_extra_args;
    std::string pending_launch_cookie;

    std::atomic<bool> hwid_bg_check_running{false};
    std::atomic<bool> hwid_launch_pending{false};
    uint64_t hwid_launch_gen = 0;
    std::mutex hwid_mu;
    std::optional<hwid::SubmitResult> latest_bg_hwid_result;
    std::optional<hwid::SubmitResult> latest_launch_hwid_result;
    std::string hwid_submitted_steamid;
    bool hwid_verified_for_session = false;
    std::chrono::steady_clock::time_point last_hwid_attempt{};
    std::string pending_hwid_launch_cookie;
    std::vector<std::string> pending_hwid_launch_extra_args;

    std::optional<nlohmann::json> current_session;

    static App* instance;

    int run(HINSTANCE hInstance) {
        hinst = hInstance;
        instance = this;
        cli = parse_cli();
        shutdown_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);

        if (cli.run_self_test) {
            auto log_path = std::filesystem::temp_directory_path() / L"csreborn_cpp_selftest.log";
            FILE* fp = nullptr;
            _wfreopen_s(&fp, log_path.c_str(), L"w", stderr);
        }

        if (cli.protocol_uri.has_value() && !cli.protocol_uri->empty()) {
            append_protocol_log("cli_uri=" + *cli.protocol_uri);
            auto pre = protocol::parse_uri(*cli.protocol_uri);
            if (!pre.valid()) {
                append_protocol_log("parse_failed=" + pre.error);
            } else if (pre.kind == protocol::CommandKind::Inspect &&
                       protocol::send_inspect_cmd(pre.inspect_token)) {
                append_protocol_log("hot_inspect_direct_ok=" + pre.inspect_token);
                return 0;
            }
        }

        if (!cli.custom_profile.has_value()) {
            std::string fwd = cli.protocol_uri.value_or("");
            single_mutex = popup::lock_single_instance(fwd, cli.post_update_cleanup);
            if (!single_mutex) {
                if (!fwd.empty()) append_protocol_log("forwarded_to_existing_instance");
                return 0;
            }
        }

        updater::cleanup_old_binary(cli.post_update_cleanup);

        if (cli.protocol_uri.has_value() && !cli.protocol_uri->empty()) {
            pending_protocol_uri = *cli.protocol_uri;
        }

        protocol_registered = protocol::register_uri_scheme() || protocol::is_protocol_registered();

        cfg = config::LauncherConfig::load();
        if (cli.force_lang.has_value() && (*cli.force_lang == "en" || *cli.force_lang == "ru")) {
            cfg.lang = *cli.force_lang;
        }
        register_window_classes();

        RECT work{};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
        HDC screen_dc = GetDC(nullptr);
        int init_dpi = screen_dc ? GetDeviceCaps(screen_dc, LOGPIXELSX) : 96;
        if (screen_dc) ReleaseDC(nullptr, screen_dc);
        double init_scale = static_cast<double>(init_dpi) / 96.0;

        int win_w = scaled_px(1240.0, init_scale);
        int win_h = scaled_px(800.0, init_scale);
        int win_x = work.left + std::max(0L, ((work.right - work.left) - win_w) / 2);
        int win_y = work.top + std::max(0L, ((work.bottom - work.top) - win_h) / 2);

        main_hwnd = CreateWindowExW(
            WS_EX_APPWINDOW,
            kMainClass,
            L"Reborn Client",
            WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU | WS_CLIPCHILDREN,
            win_x, win_y, win_w, win_h,
            nullptr, nullptr, hinst, this
        );
        if (!main_hwnd) {
            if (single_mutex) { CloseHandle(single_mutex); single_mutex = nullptr; }
            return 1;
        }
        popup::style_window(main_hwnd);

        chrome_host_hwnd = CreateWindowExW(
            0, kHostClass, nullptr,
            WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
            0, 0, 100, 100,
            main_hwnd, nullptr, hinst, nullptr
        );
        content_host_hwnd = CreateWindowExW(
            0, kHostClass, nullptr,
            WS_CHILD | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
            0, 0, 100, 100,
            main_hwnd, nullptr, hinst, nullptr
        );
        layout_main_children();

        popup::init(main_hwnd, [this](popup::Action act) {
            if (main_hwnd && !shutting_down.load()) {
                PostMessageW(main_hwnd, WM_APP_MENU_ACTION, static_cast<WPARAM>(act), 0);
            }
        });
        add_tray_icon();

        std::filesystem::path profile_dir = cli.custom_profile.value_or(config::webview_data_dir());
        wv_env.init(profile_dir);

        wv::PaneOptions chrome_opts;
        chrome_opts.initial_url = L"http://steamui.localhost/main.html";
        chrome_opts.bg_color = {42, 46, 51};
        chrome_opts.initial_visible = true;
        chrome_opts.enable_steamui_protocol = true;
        chrome_opts.is_web_browser = false;
        chrome_opts.exact_message_source_utf8 = "http://steamui.localhost/main.html";
        chrome_opts.allowed_origin_utf8 = "http://steamui.localhost";
        chrome_opts.on_web_message = [this](std::string msg) { handle_ipc_message("main", msg); };
        chrome_pane = std::make_unique<wv::WebViewPane>(chrome_host_hwnd, std::move(chrome_opts));
        wv_env.attach_pane(chrome_pane.get());

        wv::PaneOptions content_opts;
        content_opts.initial_url = utf::to_wide(cfg.web_base_url + "/store");
        content_opts.bg_color = {27, 40, 56};
        content_opts.initial_visible = true;
        content_opts.enable_steamui_protocol = false;
        content_opts.is_web_browser = true;
        content_opts.allowed_origin_utf8 = cfg.web_base_url;
        content_opts.extra_init_script_utf8 = session_bridge_js(expected_web_origin());
        content_opts.on_web_message = [this](std::string msg) { handle_content_bridge_message(msg); };
        content_opts.on_before_navigate = [this](std::string_view url) -> bool {
            if (is_login_nav_url(url, cfg.web_base_url, session_authenticated())) {
                if (main_hwnd && IsWindow(main_hwnd) && !shutting_down.load()) {
                    PostMessageW(main_hwnd, WM_APP_OPEN_LOGIN, 0, 0);
                }
                return true;
            }
            return false;
        };
        content_opts.on_open_external = [this](std::string url) {
            if (url.size() >= 11) {
                std::string pref = url.substr(0, 11);
                for (char& ch : pref) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                if (pref == "csreborn://") {
                    enqueue_protocol_uri(std::move(url));
                    return;
                }
            }
            game::open_browser(url);
        };
        content_pane = std::make_unique<wv::WebViewPane>(content_host_hwnd, std::move(content_opts));
        wv_env.attach_pane(content_pane.get());

        init_toast_window();

        SetTimer(main_hwnd, kPollTimerId, 2000, nullptr);

        bool bypass_for_cli = !cli.start_login && (
            cli.run_self_test || cli.start_tab.has_value() || cli.start_menu.has_value() ||
            cli.start_friends || cli.start_settings || cli.start_chat_sid.has_value() ||
            cli.start_verify || cli.demo_toast
        );
        if (cli.start_login) {
            awaiting_initial_auth = false;
            open_login_window();
        } else if (bypass_for_cli) {
            awaiting_initial_auth = false;
            enter_main_client();
        } else if (!cfg.auto_login) {
            awaiting_initial_auth = false;
            pending_force_logout_on_boot = true;
            open_login_window();
        } else {
            awaiting_initial_auth = true;
            SetTimer(main_hwnd, kBootAuthTimerId, 3500, nullptr);
        }

        MSG msg{};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        if (single_mutex) {
            CloseHandle(single_mutex);
            single_mutex = nullptr;
        }
        return self_test_failed.load() ? 1 : 0;
    }

    void register_window_classes() {
        HICON app_icon = static_cast<HICON>(LoadImageW(
            hinst, MAKEINTRESOURCEW(1), IMAGE_ICON,
            GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR | LR_SHARED));
        HICON app_icon_sm = static_cast<HICON>(LoadImageW(
            hinst, MAKEINTRESOURCEW(1), IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR | LR_SHARED));
        if (!app_icon) app_icon = LoadIconW(hinst, MAKEINTRESOURCEW(1));
        if (!app_icon_sm) app_icon_sm = app_icon;
        HBRUSH dark_br = CreateSolidBrush(RGB(42, 46, 51));
        HBRUSH web_br  = CreateSolidBrush(RGB(27, 40, 56));
        HCURSOR arrow  = LoadCursorW(nullptr, IDC_ARROW);

        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.hInstance = hinst;
        wc.hCursor = arrow;
        wc.hIcon = app_icon;
        wc.hIconSm = app_icon_sm;
        wc.hbrBackground = dark_br;
        wc.style = CS_HREDRAW | CS_VREDRAW;

        wc.lpfnWndProc = main_wnd_proc;
        wc.lpszClassName = kMainClass;
        RegisterClassExW(&wc);

        wc.lpfnWndProc = friends_wnd_proc;
        wc.lpszClassName = kFriendsClass;
        RegisterClassExW(&wc);

        wc.lpfnWndProc = settings_wnd_proc;
        wc.lpszClassName = kSettingsClass;
        RegisterClassExW(&wc);

        wc.lpfnWndProc = chat_wnd_proc;
        wc.lpszClassName = kChatClass;
        RegisterClassExW(&wc);

        wc.lpfnWndProc = login_wnd_proc;
        wc.lpszClassName = kLoginClass;
        RegisterClassExW(&wc);

        WNDCLASSEXW toast_wc{};
        toast_wc.cbSize = sizeof(toast_wc);
        toast_wc.hInstance = hinst;
        toast_wc.hCursor = arrow;
        toast_wc.hbrBackground = dark_br;
        toast_wc.style = CS_HREDRAW | CS_VREDRAW | CS_DROPSHADOW;
        toast_wc.lpfnWndProc = toast_wnd_proc;
        toast_wc.lpszClassName = kToastClass;
        RegisterClassExW(&toast_wc);

        WNDCLASSEXW host_wc{};
        host_wc.cbSize = sizeof(host_wc);
        host_wc.hInstance = hinst;
        host_wc.hCursor = arrow;
        host_wc.hbrBackground = web_br;
        host_wc.lpfnWndProc = DefWindowProcW;
        host_wc.lpszClassName = kHostClass;
        RegisterClassExW(&host_wc);
    }

    int main_frame_inset() const {
        if (!main_hwnd || IsZoomed(main_hwnd)) return 0;
        return std::max(3, scaled_px(3.0, get_window_scale(main_hwnd)));
    }

    void layout_main_children() {
        if (!main_hwnd) return;
        RECT rc{};
        GetClientRect(main_hwnd, &rc);
        int cw = std::max(1, static_cast<int>(rc.right - rc.left));
        int ch = std::max(1, static_cast<int>(rc.bottom - rc.top));
        double scale = get_window_scale(main_hwnd);
        int inset = main_frame_inset();

        int chrome_w = std::max(1, cw - inset * 2);
        int chrome_h = std::max(1, ch - inset * 2);

        if (chrome_host_hwnd) {
            SetWindowPos(chrome_host_hwnd, nullptr, inset, inset, chrome_w, chrome_h, SWP_NOZORDER | SWP_NOACTIVATE);
            if (chrome_pane) {
                chrome_pane->set_bounds(RECT{0, 0, chrome_w, chrome_h});
            }
        }

        int side_px   = scaled_px(SIDE_INSET_LOGICAL, scale);
        int header_px = scaled_px(HEADER_HEIGHT_LOGICAL, scale);
        int footer_px = scaled_px(FOOTER_HEIGHT_LOGICAL, scale);

        int web_x = inset + side_px;
        int web_y = inset + header_px;
        int web_w = std::max(100, chrome_w - side_px * 2);
        int web_h = std::max(100, chrome_h - header_px - footer_px);

        if (content_host_hwnd) {
            SetWindowPos(content_host_hwnd, HWND_TOP, web_x, web_y, web_w, web_h, SWP_NOACTIVATE);
            if (content_pane) {
                content_pane->set_bounds(RECT{0, 0, web_w, web_h});
            }
        }
    }

    void set_content_visible(bool vis) {
        content_visible = vis;
        if (content_host_hwnd) {
            if (vis) {
                layout_main_children();
                ShowWindow(content_host_hwnd, SW_SHOW);
                SetWindowPos(content_host_hwnd, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
            } else {
                ShowWindow(content_host_hwnd, SW_HIDE);
            }
        }
    }

    void restore_and_focus_main() {
        if (!main_shown) {
            if (login_hwnd && IsWindow(login_hwnd)) {
                if (IsIconic(login_hwnd)) ShowWindow(login_hwnd, SW_RESTORE);
                ShowWindow(login_hwnd, SW_SHOW);
                SetForegroundWindow(login_hwnd);
                return;
            }
            open_login_window();
            return;
        }
        if (!main_hwnd) return;
        if (!IsWindowVisible(main_hwnd)) ShowWindow(main_hwnd, SW_SHOW);
        if (IsIconic(main_hwnd)) ShowWindow(main_hwnd, SW_RESTORE);
        SetForegroundWindow(main_hwnd);
    }

    void stop_browser_auth_poll() {
        browser_auth_requested = false;
        pending_browser_auth_code.clear();
        if (!pending_auth_poll_secret.empty()) {
            SecureZeroMemory(pending_auth_poll_secret.data(), pending_auth_poll_secret.size());
            pending_auth_poll_secret.clear();
        }
        pending_auth_user_code.clear();
        if (main_hwnd && IsWindow(main_hwnd)) {
            KillTimer(main_hwnd, kAuthPollTimerId);
        }
    }

    void enter_main_client() {
        if (shutting_down.load() || !main_hwnd) return;
        KillTimer(main_hwnd, kBootAuthTimerId);
        stop_browser_auth_poll();
        awaiting_initial_auth = false;
        close_login_window();
        main_shown = true;
        ShowWindow(main_hwnd, SW_SHOW);
        UpdateWindow(main_hwnd);
        SetForegroundWindow(main_hwnd);
        layout_main_children();
        push_state_to_chrome();
        if (cfg.auto_check_updates && !auto_update_checked && !cli.run_self_test) {
            SetTimer(main_hwnd, kAutoUpdateTimerId, 2500, nullptr);
        }
        if (!pending_protocol_uri.empty()) {
            std::string uri = std::move(pending_protocol_uri);
            pending_protocol_uri.clear();
            enqueue_protocol_uri(std::move(uri));
        }
    }

    void push_state_to_login(bool working = false, const std::string& error = "") {
        if (!login_pane) return;
        nlohmann::json obj = {
            {"lang", cfg.lang},
            {"autoLogin", cfg.auto_login},
            {"working", working},
            {"userCode", working ? pending_auth_user_code : std::string{}},
            {"error", error},
        };
        login_pane->eval_js("window.__applyLoginState && window.__applyLoginState(" + obj.dump() + ");");
    }

    void open_login_window(const std::string& error = "") {
        if (shutting_down.load()) return;
        login_last_error = error;
        if (login_hwnd && IsWindow(login_hwnd)) {
            if (IsIconic(login_hwnd)) ShowWindow(login_hwnd, SW_RESTORE);
            ShowWindow(login_hwnd, SW_SHOW);
            SetForegroundWindow(login_hwnd);
            push_state_to_login(!pending_browser_auth_code.empty(), login_last_error);
            return;
        }
        RECT work{};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
        double scale = get_window_scale(main_hwnd);
        int w = scaled_px(480.0, scale);
        int h = scaled_px(266.0, scale);
        int x = work.left + std::max(0L, ((work.right - work.left) - w) / 2);
        int y = work.top + std::max(0L, ((work.bottom - work.top) - h) / 2);

        login_hwnd = CreateWindowExW(
            WS_EX_APPWINDOW,
            kLoginClass,
            L"Reborn Client",
            WS_POPUP | WS_MINIMIZEBOX | WS_SYSMENU | WS_CLIPCHILDREN,
            x, y, w, h,
            nullptr, nullptr, hinst, this
        );
        if (!login_hwnd) return;
        popup::style_window(login_hwnd);

        login_host_hwnd = CreateWindowExW(
            0, kHostClass, nullptr,
            WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
            0, 0, 100, 100,
            login_hwnd, nullptr, hinst, nullptr
        );
        layout_login_child();

        wv::PaneOptions opts;
        opts.initial_url = L"http://steamui.localhost/login.html";
        opts.bg_color = {42, 46, 51};
        opts.initial_visible = true;
        opts.enable_steamui_protocol = true;
        opts.is_web_browser = false;
        opts.exact_message_source_utf8 = "http://steamui.localhost/login.html";
        opts.allowed_origin_utf8 = "http://steamui.localhost";
        opts.on_web_message = [this](std::string msg) { handle_ipc_message("login", msg); };
        login_pane = std::make_unique<wv::WebViewPane>(login_host_hwnd, std::move(opts));
        wv_env.attach_pane(login_pane.get());

        ShowWindow(login_hwnd, SW_SHOW);
        UpdateWindow(login_hwnd);
        SetForegroundWindow(login_hwnd);
    }

    void close_login_window() {
        if (login_pane) {
            login_pane->close();
            login_pane.reset();
        }
        if (login_hwnd && IsWindow(login_hwnd)) {
            HWND h = login_hwnd;
            login_hwnd = nullptr;
            login_host_hwnd = nullptr;
            DestroyWindow(h);
        }
    }

    void layout_login_child() {
        if (!login_hwnd || !login_host_hwnd) return;
        RECT rc{};
        GetClientRect(login_hwnd, &rc);
        constexpr int inset = 1;
        int w = std::max(1, static_cast<int>(rc.right - rc.left) - inset * 2);
        int h = std::max(1, static_cast<int>(rc.bottom - rc.top) - inset * 2);
        SetWindowPos(login_host_hwnd, nullptr, inset, inset, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
        if (login_pane) login_pane->set_bounds(RECT{0, 0, w, h});
    }

    void reset_hwid_session_state() {
        hwid_submitted_steamid.clear();
        hwid_verified_for_session = false;
        last_hwid_attempt = {};
    }

    void clear_pending_launch_state() {
        hwid_launch_pending.store(false);
        ++hwid_launch_gen;
        cloud_launch_after_sync = false;
        pending_launch_extra_args.clear();
        if (!pending_launch_cookie.empty()) {
            SecureZeroMemory(pending_launch_cookie.data(), pending_launch_cookie.size());
            pending_launch_cookie.clear();
        }
        pending_hwid_launch_extra_args.clear();
        if (!pending_hwid_launch_cookie.empty()) {
            SecureZeroMemory(pending_hwid_launch_cookie.data(), pending_hwid_launch_cookie.size());
            pending_hwid_launch_cookie.clear();
        }
    }

    void handle_account_banned() {
        const bool was_active = session_authenticated() || main_shown;
        const bool was_awaiting = awaiting_initial_auth;
        clear_pending_launch_state();
        current_session.reset();
        current_achievements.reset();
        achievements_seeded = false;
        seen_achievement_apis.clear();
        presence_seeded = false;
        prev_friend_status.clear();
        reset_hwid_session_state();
        initial_cloud_queried = false;
        if (awaiting_initial_auth) {
            KillTimer(main_hwnd, kBootAuthTimerId);
            awaiting_initial_auth = false;
        }
        stop_browser_auth_poll();
        if (was_active) {
            popup::hide();
            close_toast_window();
            init_toast_window();
            close_chat_window();
            close_friends_window();
            close_settings_window();
            main_shown = false;
            if (main_hwnd && IsWindow(main_hwnd)) {
                ShowWindow(main_hwnd, SW_HIDE);
            }
            if (content_pane) {
                content_pane->eval_js("window.__csrLogout && window.__csrLogout(true);");
            }
            push_state_to_chrome();
        }
        if (was_active || was_awaiting || !login_hwnd || login_last_error != "banned") {
            open_login_window("banned");
        }
    }

    void sign_out_to_login() {
        popup::hide();
        stop_browser_auth_poll();
        clear_pending_launch_state();
        reset_hwid_session_state();
        initial_cloud_queried = false;
        close_toast_window();
        init_toast_window();
        close_chat_window();
        close_friends_window();
        close_settings_window();
        current_session.reset();
        current_achievements.reset();
        achievements_seeded = false;
        seen_achievement_apis.clear();
        presence_seeded = false;
        prev_friend_status.clear();
        main_shown = false;
        awaiting_initial_auth = false;
        if (main_hwnd && IsWindow(main_hwnd)) {
            ShowWindow(main_hwnd, SW_HIDE);
        }
        if (content_pane) {
            content_pane->eval_js("window.__csrLogout && window.__csrLogout(false);");
        }
        open_login_window();
    }

    void add_tray_icon() {
        if (!main_hwnd || tray_added) return;
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = main_hwnd;
        nid.uID = kTrayIconId;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_APP_TRAY;
        nid.hIcon = static_cast<HICON>(LoadImageW(
            hinst, MAKEINTRESOURCEW(1), IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR | LR_SHARED));
        if (!nid.hIcon) nid.hIcon = LoadIconW(hinst, MAKEINTRESOURCEW(1));
        wcscpy_s(nid.szTip, L"Reborn Client");
        if (Shell_NotifyIconW(NIM_ADD, &nid)) {
            tray_added = true;
        }
    }

    void hide_to_tray() {
        popup::hide();
        if (!tray_added) add_tray_icon();
        if (main_hwnd && IsWindow(main_hwnd)) {
            ShowWindow(main_hwnd, SW_HIDE);
        }
    }

    void remove_tray_icon() {
        if (!tray_added || !main_hwnd) return;
        NOTIFYICONDATAW nid{};
        nid.cbSize = sizeof(nid);
        nid.hWnd = main_hwnd;
        nid.uID = kTrayIconId;
        Shell_NotifyIconW(NIM_DELETE, &nid);
        tray_added = false;
    }

    void push_state_to_chrome() {
        if (!chrome_pane) return;
        nlohmann::json obj = {
            {"lang", cfg.lang},
            {"webBase", cfg.web_base_url},
            {"gameDir", cfg.game_dir},
            {"localPlaytimeSeconds", cfg.local_playtime_seconds},
            {"gameRunning", game_running.load()},
            {"gameInstalled", game::is_game_installed(cfg.game_dir)},
            {"presenceMode", cfg.presence_mode},
            {"cloudSyncEnabled", cfg.cloud_sync_enabled},
            {"cloudSyncing", cloud_sync_running.load()},
            {"launcherBuild", updater::kCurrentLauncherBuild},
            {"launcherVersion", updater::kCurrentLauncherVersion},
            {"installedGameBuild", cfg.installed_game_build},
            {"protocolRegistered", protocol_registered},
        };
        if (cfg.last_played.has_value()) obj["lastPlayed"] = *cfg.last_played;
        else obj["lastPlayed"] = nullptr;

        if (current_session.has_value() && current_session->is_object()) {
            const auto& s = *current_session;
            if (s.contains("authenticated")) obj["authenticated"] = s["authenticated"];
            if (s.contains("user")) obj["user"] = s["user"];
            if (s.contains("friends")) obj["friends"] = s["friends"];
            if (s.contains("incoming_friend_requests")) obj["incomingFriendRequests"] = s["incoming_friend_requests"];
            if (s.contains("unread_messages") && s["unread_messages"].is_array()) {
                obj["unreadMessagesCount"] = s["unread_messages"].size();
                if (!s["unread_messages"].empty() && s["unread_messages"].back().is_object()) {
                    obj["latestUnreadSender"] = s["unread_messages"].back().value("sender_sid", "");
                } else {
                    obj["latestUnreadSender"] = "";
                }
            }
            if (s.contains("metrics")) obj["metrics"] = s["metrics"];
            if (s.contains("news")) obj["news"] = s["news"];
        }
        chrome_pane->eval_js("window.__applyState && window.__applyState(" + obj.dump() + ");");
        std::optional<workshop_sync::ProgressSnapshot> ws_snap;
        {
            std::lock_guard<std::mutex> lk(ws_prog_mu);
            ws_snap = latest_ws_progress;
        }
        if (ws_snap.has_value()) {
            chrome_pane->eval_js(
                "window.__applyWorkshopProgress && window.__applyWorkshopProgress(" +
                ws_snap->to_json().dump() + ");"
            );
        }
        if (current_achievements.has_value()) {
            chrome_pane->eval_js(
                "window.__applyAchievements && window.__applyAchievements(" +
                current_achievements->dump() + ");"
            );
        }
        push_update_state();
        push_install_state();
        push_cloud_state();
    }

    void push_state_to_friends() {
        if (!friends_pane) return;
        nlohmann::json obj = {
            {"lang", cfg.lang},
            {"web_base_url", cfg.web_base_url},
            {"game_running", game_running.load()},
            {"presence_mode", cfg.presence_mode},
        };
        if (current_session.has_value() && current_session->is_object()) {
            const auto& s = *current_session;
            for (const char* k : {"authenticated", "user", "friends", "incoming_friend_requests", "unread_by_friend"}) {
                if (s.contains(k)) obj[k] = s[k];
            }
        }
        friends_pane->eval_js("window.__applyFriendsState && window.__applyFriendsState(" + obj.dump() + ");");
    }

    void push_state_to_chat(const std::string& open_sid = "") {
        if (!chat_pane) return;
        nlohmann::json obj = {
            {"lang", cfg.lang},
            {"webBase", cfg.web_base_url},
            {"gameRunning", game_running.load()},
            {"presenceMode", cfg.presence_mode},
        };
        if (!open_sid.empty() && protocol::is_valid_steamid64_str(open_sid)) obj["openSid"] = open_sid;
        if (current_session.has_value() && current_session->is_object()) {
            const auto& s = *current_session;
            if (s.contains("user")) obj["user"] = s["user"];
            if (s.contains("friends")) obj["friends"] = s["friends"];
        }
        chat_pane->eval_js("window.__applyChatContext && window.__applyChatContext(" + obj.dump() + ");");
    }

    void apply_language(const std::string& new_lang, bool sync_web) {
        std::string norm = (new_lang == "ru") ? "ru" : "en";
        cfg.lang = norm;
        cfg.save();
        save_overlay_config_json(nlohmann::json::object());
        push_state_to_chrome();
        push_state_to_friends();
        push_state_to_chat();
        push_config_to_settings();
        if (login_hwnd && IsWindow(login_hwnd)) {
            push_state_to_login(!pending_browser_auth_code.empty(), login_last_error);
        }
        if (sync_web && content_pane) {
            content_pane->eval_js(
                "window.__csrSetLang && window.__csrSetLang(" + js_quote(norm) + ", " +
                (content_visible ? "true" : "false") + ");"
            );
        }
    }

    static void merge_allowed_overlay_fields(nlohmann::json& dst, const nlohmann::json& src) {
        if (!src.is_object()) return;
        if (src.contains("fps_corner") && src["fps_corner"].is_number_integer()) {
            int c = src["fps_corner"].get<int>();
            dst["fps_corner"] = std::clamp(c, 0, 4);
        }
        for (const char* bk : {
                 "fps_high_contrast", "toast_online", "toast_ingame", "toast_message",
                 "toast_invite", "toast_screenshot", "toast_achievement",
                 "sound_shutter", "sound_toast", "lang_ru",
             }) {
            if (src.contains(bk) && src[bk].is_boolean()) {
                dst[bk] = src[bk].get<bool>();
            }
        }
        if (src.contains("notes_pin_alpha") && src["notes_pin_alpha"].is_number()) {
            double a = src["notes_pin_alpha"].get<double>();
            if (std::isfinite(a)) {
                dst["notes_pin_alpha"] = std::clamp(a, 0.15, 1.0);
            }
        }
    }

    nlohmann::json read_overlay_config_json() const {
        nlohmann::json def = {
            {"fps_corner", 1},
            {"fps_high_contrast", false},
            {"toast_online", true},
            {"toast_ingame", true},
            {"toast_message", true},
            {"toast_invite", true},
            {"toast_screenshot", true},
            {"toast_achievement", true},
            {"sound_shutter", true},
            {"sound_toast", true},
            {"lang_ru", cfg.lang == "ru"},
            {"notes_pin_alpha", 0.72},
        };
        std::filesystem::path p = config::app_data_dir() / L"overlay_config.json";
        if (is_reparse_point_path(p)) return def;
        std::ifstream ifs(p);
        if (!ifs) return def;
        try {
            nlohmann::json parsed;
            ifs >> parsed;
            merge_allowed_overlay_fields(def, parsed);
        } catch (...) {}
        return def;
    }

    void save_overlay_config_json(const nlohmann::json& ov) const {
        nlohmann::json merged = read_overlay_config_json();
        merge_allowed_overlay_fields(merged, ov);
        merged["lang_ru"] = (cfg.lang == "ru");
        std::filesystem::path p = config::app_data_dir() / L"overlay_config.json";
        if (is_reparse_point_path(p.parent_path()) || is_reparse_point_path(p)) return;
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
        std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
        if (ofs) ofs << merged.dump(2) << "\n";
    }

    nlohmann::json list_local_screenshots_json() const {
        namespace fs = std::filesystem;
        fs::path dir = config::app_data_dir() / L"screenshots";
        std::error_code ec;
        fs::create_directories(dir, ec);

        std::unordered_map<std::string, nlohmann::json> meta;
        {
            std::ifstream ifs(dir / L"screenshots.json");
            if (ifs) {
                try {
                    nlohmann::json arr;
                    ifs >> arr;
                    if (arr.is_array()) {
                        for (const auto& item : arr) {
                            if (item.is_object() && item.contains("filename") && item["filename"].is_string()) {
                                meta[item["filename"].get<std::string>()] = item;
                            }
                        }
                    }
                } catch (...) {}
            }
        }

        std::vector<nlohmann::json> found;
        if (!is_reparse_point_path(dir)) {
            for (const auto& entry : fs::directory_iterator(dir, ec)) {
                if (ec) break;
                std::error_code fec;
                if (!entry.is_regular_file(fec) || fec) continue;
                if (is_reparse_point_path(entry.path())) continue;
                std::string fn = utf::to_utf8(entry.path().filename().wstring());
                if (!wv::valid_screenshot_name(fn)) continue;
                if (auto it = meta.find(fn); it != meta.end()) {
                    found.push_back(it->second);
                } else {
                    found.push_back({
                        {"filename", fn},
                        {"timestamp", ""},
                        {"caption", ""},
                        {"uploaded_url", ""},
                        {"width", 0},
                        {"height", 0},
                    });
                }
            }
        }
        std::sort(found.begin(), found.end(), [](const nlohmann::json& a, const nlohmann::json& b) {
            return a.value("filename", "") > b.value("filename", "");
        });
        nlohmann::json arr = nlohmann::json::array();
        for (auto& x : found) arr.push_back(std::move(x));
        return arr;
    }

    void push_screenshots_to_settings() {
        if (!settings_pane) return;
        std::string js = "window.__applyScreenshots && window.__applyScreenshots(" +
                         list_local_screenshots_json().dump() + ");";
        settings_pane->eval_js(js);
    }

    std::mutex ss_upload_mu;
    std::atomic<bool> ss_upload_in_flight{false};
    std::optional<nlohmann::json> latest_ss_upload_result;

    workshop_sync::SyncManager workshop_mgr;
    std::mutex ws_prog_mu;
    std::optional<workshop_sync::ProgressSnapshot> latest_ws_progress;

    void trigger_workshop_sync(const nlohmann::json& session_data) {
        if (shutting_down.load()) return;
        if (!session_data.is_object() || !session_data.value("authenticated", false)) return;
        if (!session_data.contains("workshop_subscriptions") ||
            !session_data["workshop_subscriptions"].is_array()) {
            return;
        }
        if (!content_pane || !content_pane->is_ready()) return;
        nlohmann::json subs = session_data["workshop_subscriptions"];
        std::string gdir = cfg.game_dir;
        std::string web_url = cfg.web_base_url;
        HWND notify_hwnd = main_hwnd;
        content_pane->get_cookie_value(web_url, "csr_session",
            [this, gdir, web_url, subs, notify_hwnd](std::string cookie_val) {
                if (shutting_down.load() || !is_safe_cookie_value(cookie_val)) {
                    if (!cookie_val.empty()) {
                        SecureZeroMemory(cookie_val.data(), cookie_val.size());
                    }
                    return;
                }
                workshop_mgr.enqueue_sync(gdir, web_url, cookie_val, subs,
                    [this, notify_hwnd](const workshop_sync::ProgressSnapshot& snap) {
                        if (shutting_down.load()) return;
                        {
                            std::lock_guard<std::mutex> lk(ws_prog_mu);
                            latest_ws_progress = snap;
                        }
                        if (notify_hwnd && IsWindow(notify_hwnd)) {
                            PostMessageW(notify_hwnd, WM_APP_WORKSHOP_PROGRESS, 0, 0);
                        }
                    });
                SecureZeroMemory(cookie_val.data(), cookie_val.size());
            });
    }

    void start_upload_screenshot(const std::string& filename, const std::string& caption) {
        auto sid = session_steamid();
        if (!sid.has_value() || !wv::valid_screenshot_name(filename)) {
            if (settings_pane) {
                settings_pane->eval_js("window.__onScreenshotUploadResult && window.__onScreenshotUploadResult({ok:false,error:'unauthorized'});");
            }
            return;
        }

        if (ss_upload_in_flight.exchange(true)) {
            return;
        }
        if (content_pane && content_pane->is_ready()) {
            content_pane->get_cookie_value(cfg.web_base_url, "csr_session",
                [this, filename, caption](std::string cookie_val) {
                    if (shutting_down.load()) {
                        ss_upload_in_flight.store(false);
                        return;
                    }
                    post_screenshot(filename, caption, cookie_val);
                });
            return;
        }
        ss_upload_in_flight.store(false);
        if (settings_pane) {
            settings_pane->eval_js("window.__onScreenshotUploadResult && window.__onScreenshotUploadResult({ok:false,error:'unauthorized'});");
        }
    }

    void post_screenshot(const std::string& filename,
                                          const std::string& caption,
                                          const std::string& session_cookie) {
        if (shutting_down.load() || !is_safe_cookie_value(session_cookie) ||
            !wv::valid_screenshot_name(filename)) {
            ss_upload_in_flight.store(false);
            if (!shutting_down.load() && settings_pane) {
                settings_pane->eval_js("window.__onScreenshotUploadResult && window.__onScreenshotUploadResult({ok:false,error:'unauthorized'});");
            }
            return;
        }

        constexpr std::size_t kMaxCaptionBytes = 256;
        std::string capped_caption = caption;
        if (capped_caption.size() > kMaxCaptionBytes) {
            std::size_t cut = kMaxCaptionBytes;
            while (cut > 0 && (static_cast<unsigned char>(capped_caption[cut]) & 0xC0) == 0x80) {
                --cut;
            }
            capped_caption.resize(cut);
        }
        std::string web_url = cfg.web_base_url;
        HWND notify_hwnd = main_hwnd;
        spawn_bg_thread([this, web_url, filename, caption = std::move(capped_caption), session_cookie = std::string(session_cookie), notify_hwnd]() mutable {
            namespace fs = std::filesystem;
            fs::path dir = config::app_data_dir() / L"screenshots";
            fs::path fpath = dir / utf::to_wide(filename);
            std::vector<BYTE> bytes;
            bool ok = false;
            std::string uploaded_url;
            std::string err_code;
            int retry_after = 0;

            std::error_code ec;
            if (is_reparse_point_path(dir) || is_reparse_point_path(fpath) ||
                !fs::is_regular_file(fpath, ec) || ec) {
                err_code = "file_missing";
            } else {
                const uint64_t fsz = fs::file_size(fpath, ec);
                if (ec || fsz == 0) {
                    err_code = "file_missing";
                } else if (fsz > 5u * 1024u * 1024u) {
                    err_code = "bad_size";
                } else {
                    std::ifstream ifs(fpath, std::ios::binary);
                    if (ifs) {
                        bytes.resize(static_cast<size_t>(fsz));
                        ifs.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(fsz));
                        bytes.resize(static_cast<size_t>(ifs.gcount()));
                    }
                    if (bytes.empty()) {
                        err_code = "file_missing";
                    }
                }
            }

            const auto web_orig = config::parse_url_origin(web_url);
            const bool web_url_secure = web_orig.has_value() &&
                (web_orig->scheme == "https" || config::is_loopback_host(web_orig->host));

            if (err_code.empty() && !bytes.empty() && web_url_secure) {
                std::string full_url = web_url + "/api/launcher/screenshot";
                std::wstring wurl = utf::to_wide(full_url);
                URL_COMPONENTSW uc{};
                uc.dwStructSize = sizeof(uc);
                wchar_t host[256]{};
                wchar_t path[1024]{};
                uc.lpszHostName = host;
                uc.dwHostNameLength = 256;
                uc.lpszUrlPath = path;
                uc.dwUrlPathLength = 1024;
                if (WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc) &&
                    (uc.nScheme == INTERNET_SCHEME_HTTPS || uc.nScheme == INTERNET_SCHEME_HTTP)) {
                    HINTERNET sess = WinHttpOpen(L"RebornClient/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                                 WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
                    if (sess) {
                        HINTERNET conn = WinHttpConnect(sess, std::wstring(uc.lpszHostName, uc.dwHostNameLength).c_str(), uc.nPort, 0);
                        if (conn) {
                            DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
                            HINTERNET req = WinHttpOpenRequest(conn, L"POST",
                                std::wstring(uc.lpszUrlPath, uc.dwUrlPathLength).c_str(),
                                nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
                            if (req) {
                                DWORD no_redir = WINHTTP_DISABLE_REDIRECTS;
                                WinHttpSetOption(req, WINHTTP_OPTION_DISABLE_FEATURE, &no_redir, sizeof(no_redir));
                                WinHttpSetTimeouts(req, 5000, 6000, 15000, 30000);

                                static const char* kHex = "0123456789ABCDEF";
                                std::string enc;
                                enc.reserve(caption.size() * 3);
                                for (unsigned char c : caption) {
                                    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
                                        enc.push_back(static_cast<char>(c));
                                    } else {
                                        enc.push_back('%');
                                        enc.push_back(kHex[(c >> 4) & 0xF]);
                                        enc.push_back(kHex[c & 0xF]);
                                    }
                                }
                                std::string ext_low = filename.substr(filename.rfind('.'));
                                for (char& ch : ext_low) {
                                    if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
                                }
                                const wchar_t* content_type = (ext_low == ".png") ? L"image/png" : L"image/jpeg";
                                std::wstring hdrs =
                                    std::wstring(L"Content-Type: ") + content_type +
                                    L"\r\nX-CSReborn-Client: 1\r\nCookie: csr_session=" + utf::to_wide(session_cookie) +
                                    L"\r\nX-Screenshot-Title: " + utf::to_wide(enc) + L"\r\n";
                                if (WinHttpSendRequest(req, hdrs.c_str(), static_cast<DWORD>(hdrs.size()),
                                                       bytes.data(), static_cast<DWORD>(bytes.size()),
                                                       static_cast<DWORD>(bytes.size()), 0) &&
                                    WinHttpReceiveResponse(req, nullptr)) {
                                    DWORD status = 0, st_sz = sizeof(status);
                                    WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &st_sz, WINHTTP_NO_HEADER_INDEX);
                                    constexpr std::size_t kMaxRespBytes = 32768;
                                    std::string resp;
                                    bool resp_ok = true;
                                    while (resp.size() < kMaxRespBytes) {
                                        DWORD avail = 0;
                                        if (!WinHttpQueryDataAvailable(req, &avail)) {
                                            resp_ok = false;
                                            break;
                                        }
                                        if (avail == 0) break;
                                        const std::size_t remaining = kMaxRespBytes - resp.size();
                                        const DWORD to_read = static_cast<DWORD>(std::min<std::size_t>(avail, remaining));
                                        if (to_read == 0) break;
                                        const std::size_t off = resp.size();
                                        resp.resize(off + to_read);
                                        DWORD rd = 0;
                                        if (!WinHttpReadData(req, resp.data() + off, to_read, &rd)) {
                                            resp.resize(off);
                                            resp_ok = false;
                                            break;
                                        }
                                        if (rd == 0) {
                                            resp.resize(off);
                                            break;
                                        }
                                        resp.resize(off + rd);
                                    }
                                    if (resp_ok) {
                                        try {
                                            auto j = nlohmann::json::parse(resp);
                                            if (status >= 200 && status < 300 && j.value("ok", false)) {
                                                ok = true;
                                                uploaded_url = j.value("url", "");
                                            } else {
                                                err_code = j.value("error", "");
                                                retry_after = j.value("retry_after", 0);
                                            }
                                        } catch (...) {}
                                    }
                                    if (!ok && err_code.empty()) {
                                        if (status == 401 || status == 403) err_code = "unauthorized";
                                        else if (status == 429) err_code = "rate_limited";
                                        else if (status == 413) err_code = "bad_size";
                                        else err_code = "upload_failed";
                                    }
                                }
                                if (!hdrs.empty()) {
                                    SecureZeroMemory(hdrs.data(), hdrs.size() * sizeof(wchar_t));
                                }
                                WinHttpCloseHandle(req);
                            }
                            WinHttpCloseHandle(conn);
                        }
                        WinHttpCloseHandle(sess);
                    }
                }
            }
            if (!session_cookie.empty()) {
                SecureZeroMemory(session_cookie.data(), session_cookie.size());
            }
            if (ok && !uploaded_url.empty()) {

                fs::path meta_p = dir / L"screenshots.json";
                if (!is_reparse_point_path(meta_p)) {
                    nlohmann::json arr = nlohmann::json::array();
                    try {
                        std::ifstream mifs(meta_p);
                        if (mifs) mifs >> arr;
                    } catch (...) {}
                    if (!arr.is_array()) arr = nlohmann::json::array();
                    bool found = false;
                    for (auto& item : arr) {
                        if (item.is_object() && item.value("filename", "") == filename) {
                            item["caption"] = caption;
                            item["uploaded_url"] = uploaded_url;
                            found = true;
                            break;
                        }
                    }
                    if (!found) {
                        arr.push_back({{"filename", filename}, {"caption", caption}, {"uploaded_url", uploaded_url}});
                    }
                    std::ofstream mofs(meta_p, std::ios::binary | std::ios::trunc);
                    if (mofs) mofs << arr.dump(2) << "\n";
                }
            }
            if (!shutting_down.load()) {
                {
                    std::lock_guard<std::mutex> lk(ss_upload_mu);
                    latest_ss_upload_result = nlohmann::json{
                        {"ok", ok},
                        {"url", uploaded_url},
                        {"error", err_code},
                        {"retry_after", retry_after}
                    };
                }
                ss_upload_in_flight.store(false);
                if (notify_hwnd && IsWindow(notify_hwnd)) PostMessageW(notify_hwnd, WM_APP_SS_UPLOAD_DONE, 0, 0);
            } else {
                ss_upload_in_flight.store(false);
            }
        });
    }

    void push_config_to_settings() {
        if (!settings_pane) return;
        nlohmann::json extra = {
            {"protocol_registered", protocol_registered},
            {"launcher_build", updater::kCurrentLauncherBuild},
            {"launcher_version", updater::kCurrentLauncherVersion},
            {"authenticated", session_authenticated()},
        };
        std::string js = "window.__applySettingsConfig && window.__applySettingsConfig(" +
                         cfg.to_json().dump() + ", " + js_quote(settings_pane_tab) + ", " +
                         read_overlay_config_json().dump() + ", " + extra.dump() + ");";
        settings_pane->eval_js(js);
        push_screenshots_to_settings();
        push_update_state();
        push_install_state();
        push_cloud_state();
    }

    bool session_authenticated() const {
        return current_session.has_value() &&
               current_session->is_object() &&
               current_session->value("authenticated", false);
    }

    bool session_is_admin() const {
        if (!current_session.has_value() || !current_session->is_object()) return false;
        auto it = current_session->find("user");
        if (it == current_session->end() || !it->is_object()) return false;
        return it->value("is_admin", false);
    }

    std::optional<std::string> session_steamid() const {
        if (!current_session.has_value() || !current_session->is_object()) return std::nullopt;
        auto it = current_session->find("user");
        if (it == current_session->end() || !it->is_object()) return std::nullopt;
        auto sid = it->find("steamid64");
        if (sid == it->end() || !sid->is_string()) return std::nullopt;
        std::string s = sid->get<std::string>();
        if (!protocol::is_valid_steamid64_str(s)) return std::nullopt;
        return s;
    }

    static std::string sanitize_avatar_url_value(const std::string& raw) {
        if (raw.empty() || raw.size() > 1024) return {};
        if (raw.starts_with("https://")) {
            return game::is_safe_external_url(raw) ? raw : std::string{};
        }
        if (raw.front() == '/' && !raw.starts_with("//") &&
            raw.find("..") == std::string::npos &&
            raw.find('\\') == std::string::npos) {
            for (unsigned char c : raw) {
                if (c <= 0x20 || c >= 0x7F || c == '"' || c == '\'' || c == '<' || c == '>') {
                    return {};
                }
            }
            return raw;
        }
        return {};
    }

    static nlohmann::json sanitize_session_json(const nlohmann::json& raw) {
        if (!raw.is_object()) return nlohmann::json::object();
        nlohmann::json out = raw;
        if (out.contains("user") && out["user"].is_object()) {
            const std::string usid = out["user"].value("steamid64", "");
            if (!usid.empty() && !protocol::is_valid_steamid64_str(usid)) {
                out["user"]["steamid64"] = "";
                out["authenticated"] = false;
            }
            if (out["user"].contains("avatar_url") && out["user"]["avatar_url"].is_string()) {
                out["user"]["avatar_url"] = sanitize_avatar_url_value(out["user"]["avatar_url"].get<std::string>());
            }
        }
        if (out.contains("friends") && out["friends"].is_array()) {
            nlohmann::json clean_friends = nlohmann::json::array();
            for (const auto& f : out["friends"]) {
                if (!f.is_object()) continue;
                const std::string fsid = f.value("steamid64", "");
                if (protocol::is_valid_steamid64_str(fsid)) {
                    nlohmann::json cf = f;
                    if (cf.contains("avatar_url") && cf["avatar_url"].is_string()) {
                        cf["avatar_url"] = sanitize_avatar_url_value(cf["avatar_url"].get<std::string>());
                    }
                    clean_friends.push_back(std::move(cf));
                }
            }
            out["friends"] = std::move(clean_friends);
        }
        if (out.contains("unread_messages") && out["unread_messages"].is_array()) {
            nlohmann::json clean_msgs = nlohmann::json::array();
            for (const auto& m : out["unread_messages"]) {
                if (!m.is_object()) continue;
                const std::string ssid = m.value("sender_sid", "");
                if (protocol::is_valid_steamid64_str(ssid)) {
                    nlohmann::json cm = m;
                    if (cm.contains("sender_avatar") && cm["sender_avatar"].is_string()) {
                        cm["sender_avatar"] = sanitize_avatar_url_value(cm["sender_avatar"].get<std::string>());
                    }
                    clean_msgs.push_back(std::move(cm));
                }
            }
            out["unread_messages"] = std::move(clean_msgs);
        }
        if (out.contains("unread_by_friend") && out["unread_by_friend"].is_object()) {
            nlohmann::json clean_map = nlohmann::json::object();
            for (auto& [k, v] : out["unread_by_friend"].items()) {
                if (protocol::is_valid_steamid64_str(k)) {
                    clean_map[k] = v;
                }
            }
            out["unread_by_friend"] = std::move(clean_map);
        }
        return out;
    }

    int count_online_friends() const {
        if (!current_session.has_value() || !current_session->is_object()) return 0;
        auto it = current_session->find("friends");
        if (it == current_session->end() || !it->is_array()) return 0;
        int n = 0;
        for (const auto& f : *it) {
            if (!f.is_object()) continue;
            std::string st = f.value("online_status", "offline");
            if (st == "ingame" || st == "online" || st == "away") ++n;
        }
        return n;
    }

    void set_presence_mode(const std::string& mode) {
        if (mode != "online" && mode != "away" && mode != "invisible" && mode != "offline") return;
        cfg.presence_mode = mode;
        cfg.save();
        has_local_presence_set = true;
        last_local_presence_set = std::chrono::steady_clock::now();

        std::string eff_status = "offline";
        if (mode == "online") {
            eff_status = game_running.load() ? "ingame" : "online";
        } else if (mode == "away") {
            eff_status = "away";
        }
        if (current_session.has_value() && current_session->is_object()) {
            auto uit = current_session->find("user");
            if (uit != current_session->end() && uit->is_object()) {
                (*uit)["presence_mode"] = mode;
                (*uit)["online_status"] = eff_status;
            }
        }
        if (content_pane) {
            content_pane->eval_js(
                "window.__csrSetPresence && window.__csrSetPresence(" +
                js_quote(mode) + ", " + (game_running.load() ? "true" : "false") + ");"
            );
        }
        push_state_to_chrome();
        push_state_to_friends();
        push_state_to_chat();
    }

    void open_friends_window() {
        popup::hide();
        if (friends_hwnd && IsWindow(friends_hwnd)) {
            if (IsIconic(friends_hwnd)) ShowWindow(friends_hwnd, SW_RESTORE);
            ShowWindow(friends_hwnd, SW_SHOW);
            SetForegroundWindow(friends_hwnd);
            push_state_to_friends();
            return;
        }
        double scale = get_window_scale(main_hwnd);
        int w = scaled_px(310.0, scale);
        int h = scaled_px(540.0, scale);
        RECT mrc{};
        GetWindowRect(main_hwnd, &mrc);
        int x = mrc.left + scaled_px(120.0, scale);
        int y = mrc.top + scaled_px(90.0, scale);

        friends_hwnd = CreateWindowExW(
            0, kFriendsClass, cfg.lang == "ru" ? L"Друзья - Reborn Client" : L"Friends - Reborn Client",
            WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_SYSMENU | WS_CLIPCHILDREN,
            x, y, w, h,
            main_hwnd, nullptr, hinst, this
        );
        if (!friends_hwnd) return;
        popup::style_window(friends_hwnd);

        friends_host_hwnd = CreateWindowExW(
            0, kHostClass, nullptr,
            WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
            0, 0, 100, 100,
            friends_hwnd, nullptr, hinst, nullptr
        );
        layout_friends_child();

        wv::PaneOptions opts;
        opts.initial_url = L"http://steamui.localhost/friends.html";
        opts.bg_color = {42, 46, 51};
        opts.initial_visible = true;
        opts.enable_steamui_protocol = true;
        opts.is_web_browser = false;
        opts.exact_message_source_utf8 = "http://steamui.localhost/friends.html";
        opts.allowed_origin_utf8 = "http://steamui.localhost";
        opts.on_web_message = [this](std::string msg) { handle_ipc_message("friends", msg); };
        friends_pane = std::make_unique<wv::WebViewPane>(friends_host_hwnd, std::move(opts));
        wv_env.attach_pane(friends_pane.get());

        ShowWindow(friends_hwnd, SW_SHOW);
        UpdateWindow(friends_hwnd);
    }

    void close_friends_window() {
        if (friends_pane) {
            friends_pane->close();
            friends_pane.reset();
        }
        if (friends_hwnd && IsWindow(friends_hwnd)) {
            HWND h = friends_hwnd;
            friends_hwnd = nullptr;
            friends_host_hwnd = nullptr;
            DestroyWindow(h);
        }
    }

    void layout_friends_child() {
        if (!friends_hwnd || !friends_host_hwnd) return;
        RECT rc{};
        GetClientRect(friends_hwnd, &rc);
        int inset = std::max(3, scaled_px(3.0, get_window_scale(friends_hwnd)));
        int w = std::max(1, static_cast<int>(rc.right - rc.left) - inset * 2);
        int h = std::max(1, static_cast<int>(rc.bottom - rc.top) - inset * 2);
        SetWindowPos(friends_host_hwnd, nullptr, inset, inset, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
        if (friends_pane) friends_pane->set_bounds(RECT{0, 0, w, h});
    }

    void open_settings_window(const std::string& pane) {
        popup::hide();
        settings_pane_tab = pane.empty() ? "general" : pane;
        if (settings_hwnd && IsWindow(settings_hwnd)) {
            ShowWindow(settings_hwnd, SW_SHOW);
            SetForegroundWindow(settings_hwnd);
            push_config_to_settings();
            return;
        }
        double scale = get_window_scale(main_hwnd);
        int w = scaled_px(710.0, scale);
        int h = scaled_px(500.0, scale);
        RECT mrc{};
        GetWindowRect(main_hwnd, &mrc);
        int x = mrc.left + std::max(0L, ((mrc.right - mrc.left) - w) / 2);
        int y = mrc.top + std::max(0L, ((mrc.bottom - mrc.top) - h) / 2);

        settings_hwnd = CreateWindowExW(
            0, kSettingsClass, cfg.lang == "ru" ? L"Настройки - Reborn Client" : L"Settings - Reborn Client",
            WS_POPUP | WS_SYSMENU | WS_CLIPCHILDREN,
            x, y, w, h,
            main_hwnd, nullptr, hinst, this
        );
        if (!settings_hwnd) return;
        popup::style_window(settings_hwnd);

        settings_host_hwnd = CreateWindowExW(
            0, kHostClass, nullptr,
            WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
            0, 0, 100, 100,
            settings_hwnd, nullptr, hinst, nullptr
        );
        layout_settings_child();

        wv::PaneOptions opts;
        opts.initial_url = L"http://steamui.localhost/dialogs.html";
        opts.bg_color = {42, 46, 51};
        opts.initial_visible = true;
        opts.enable_steamui_protocol = true;
        opts.is_web_browser = false;
        opts.exact_message_source_utf8 = "http://steamui.localhost/dialogs.html";
        opts.allowed_origin_utf8 = "http://steamui.localhost";
        opts.on_web_message = [this](std::string msg) { handle_ipc_message("settings", msg); };
        settings_pane = std::make_unique<wv::WebViewPane>(settings_host_hwnd, std::move(opts));
        wv_env.attach_pane(settings_pane.get());

        ShowWindow(settings_hwnd, SW_SHOW);
        UpdateWindow(settings_hwnd);
    }

    void close_settings_window() {
        if (settings_pane) {
            settings_pane->close();
            settings_pane.reset();
        }
        if (settings_hwnd && IsWindow(settings_hwnd)) {
            HWND h = settings_hwnd;
            settings_hwnd = nullptr;
            settings_host_hwnd = nullptr;
            DestroyWindow(h);
        }
    }

    void layout_settings_child() {
        if (!settings_hwnd || !settings_host_hwnd) return;
        RECT rc{};
        GetClientRect(settings_hwnd, &rc);
        constexpr int inset = 1;
        int w = std::max(1, static_cast<int>(rc.right - rc.left) - inset * 2);
        int h = std::max(1, static_cast<int>(rc.bottom - rc.top) - inset * 2);
        SetWindowPos(settings_host_hwnd, nullptr, inset, inset, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
        if (settings_pane) settings_pane->set_bounds(RECT{0, 0, w, h});
    }

    void open_chat_window(const std::string& friend_sid) {
        if (!protocol::is_valid_steamid64_str(friend_sid)) return;
        popup::hide();
        active_chat_sid = friend_sid;
        if (chat_hwnd && IsWindow(chat_hwnd)) {
            if (IsIconic(chat_hwnd)) ShowWindow(chat_hwnd, SW_RESTORE);
            ShowWindow(chat_hwnd, SW_SHOW);
            SetForegroundWindow(chat_hwnd);
            push_state_to_chat(friend_sid);
            return;
        }
        pending_chat_open_sid = friend_sid;
        double scale = get_window_scale(main_hwnd);
        int w = scaled_px(460.0, scale);
        int h = scaled_px(440.0, scale);
        RECT mrc{};
        GetWindowRect(main_hwnd, &mrc);
        int x = mrc.left + scaled_px(200.0, scale);
        int y = mrc.top + scaled_px(130.0, scale);

        chat_hwnd = CreateWindowExW(
            0, kChatClass, cfg.lang == "ru" ? L"Чат - Reborn Client" : L"Chat - Reborn Client",
            WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_SYSMENU | WS_CLIPCHILDREN,
            x, y, w, h,
            main_hwnd, nullptr, hinst, this
        );
        if (!chat_hwnd) return;
        popup::style_window(chat_hwnd);

        chat_host_hwnd = CreateWindowExW(
            0, kHostClass, nullptr,
            WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
            0, 0, 100, 100,
            chat_hwnd, nullptr, hinst, nullptr
        );
        layout_chat_child();

        wv::PaneOptions opts;
        opts.initial_url = L"http://steamui.localhost/chat.html";
        opts.bg_color = {42, 46, 51};
        opts.initial_visible = true;
        opts.enable_steamui_protocol = true;
        opts.is_web_browser = false;
        opts.exact_message_source_utf8 = "http://steamui.localhost/chat.html";
        opts.allowed_origin_utf8 = "http://steamui.localhost";
        opts.on_web_message = [this](std::string msg) { handle_ipc_message("chat", msg); };
        chat_pane = std::make_unique<wv::WebViewPane>(chat_host_hwnd, std::move(opts));
        wv_env.attach_pane(chat_pane.get());

        ShowWindow(chat_hwnd, SW_SHOW);
        UpdateWindow(chat_hwnd);
    }

    void close_chat_window() {
        active_chat_sid.clear();
        pending_chat_open_sid.clear();
        if (chat_pane) {
            chat_pane->close();
            chat_pane.reset();
        }
        if (chat_hwnd && IsWindow(chat_hwnd)) {
            HWND h = chat_hwnd;
            chat_hwnd = nullptr;
            chat_host_hwnd = nullptr;
            DestroyWindow(h);
        }
    }

    void layout_chat_child() {
        if (!chat_hwnd || !chat_host_hwnd) return;
        RECT rc{};
        GetClientRect(chat_hwnd, &rc);
        int inset = std::max(3, scaled_px(3.0, get_window_scale(chat_hwnd)));
        int w = std::max(1, static_cast<int>(rc.right - rc.left) - inset * 2);
        int h = std::max(1, static_cast<int>(rc.bottom - rc.top) - inset * 2);
        SetWindowPos(chat_host_hwnd, nullptr, inset, inset, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
        if (chat_pane) chat_pane->set_bounds(RECT{0, 0, w, h});
    }

    void init_toast_window() {
        if (toast_hwnd && IsWindow(toast_hwnd)) return;
        double scale = get_window_scale(main_hwnd);
        int w = scaled_px(244.0, scale);
        int h = scaled_px(74.0, scale);

        toast_hwnd = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            kToastClass, nullptr,
            WS_POPUP | WS_CLIPCHILDREN,
            -2000, -2000, w, h,
            nullptr, nullptr, hinst, this
        );
        if (!toast_hwnd) return;
        popup::style_window(toast_hwnd);

        toast_host_hwnd = CreateWindowExW(
            0, kHostClass, nullptr,
            WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
            0, 0, w, h,
            toast_hwnd, nullptr, hinst, nullptr
        );

        wv::PaneOptions opts;
        opts.initial_url = L"http://steamui.localhost/toast.html";
        opts.bg_color = {24, 32, 46};
        opts.initial_visible = true;
        opts.enable_steamui_protocol = true;
        opts.is_web_browser = false;
        opts.exact_message_source_utf8 = "http://steamui.localhost/toast.html";
        opts.allowed_origin_utf8 = "http://steamui.localhost";
        opts.on_web_message = [this](std::string msg) { handle_ipc_message("toast", msg); };
        toast_pane = std::make_unique<wv::WebViewPane>(toast_host_hwnd, std::move(opts));
        wv_env.attach_pane(toast_pane.get());
    }

    void close_toast_window() {
        toast_pane_ready = false;
        toast_showing = false;
        toast_queue.clear();
        if (toast_hwnd && IsWindow(toast_hwnd)) {
            KillTimer(toast_hwnd, kToastTimerId);
        }
        if (toast_pane) {
            toast_pane->close();
            toast_pane.reset();
        }
        if (toast_hwnd && IsWindow(toast_hwnd)) {
            HWND h = toast_hwnd;
            toast_hwnd = nullptr;
            toast_host_hwnd = nullptr;
            DestroyWindow(h);
        }
    }

    bool is_csgo_foreground_window() const {
        HWND fg = GetForegroundWindow();
        if (!fg || !IsWindow(fg)) return false;
        wchar_t cls[64]{};
        int n = GetClassNameW(fg, cls, 64);
        if (n > 0 && _wcsicmp(cls, L"Valve001") == 0) {
            return true;
        }
        if (!game_running.load(std::memory_order_relaxed)) {
            return false;
        }
        DWORD pid = 0;
        GetWindowThreadProcessId(fg, &pid);
        if (pid == 0) return false;
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!h) return false;
        wchar_t path[MAX_PATH * 2]{};
        DWORD plen = static_cast<DWORD>(std::size(path));
        bool is_game = false;
        if (QueryFullProcessImageNameW(h, 0, path, &plen) && plen > 0) {
            std::wstring_view sv(path, plen);
            size_t slash = sv.find_last_of(L"\\/");
            std::wstring base((slash == std::wstring_view::npos) ? sv : sv.substr(slash + 1));
            is_game = (_wcsicmp(base.c_str(), L"csgo.exe") == 0 ||
                       _wcsicmp(base.c_str(), L"CSReborn.exe") == 0);
        }
        CloseHandle(h);
        return is_game;
    }

    static bool is_overlay_social_toast(const ToastItem& t) {
        return t.kind == "message" || t.kind == "online" || t.kind == "ingame" || t.kind == "achievement";
    }

    void suppress_desktop_toast_for_game() {
        toast_queue.erase(
            std::remove_if(toast_queue.begin(), toast_queue.end(), is_overlay_social_toast),
            toast_queue.end()
        );
        toast_showing = false;
        toast_full_rgn_applied = false;
        toast_last_vis_h = -1;
        if (toast_hwnd && IsWindow(toast_hwnd)) {
            KillTimer(toast_hwnd, kToastTimerId);
            ShowWindow(toast_hwnd, SW_HIDE);
        }
    }

    void enqueue_toast(ToastItem item) {
        if (shutting_down.load()) return;

        if (!cli.demo_toast && is_overlay_social_toast(item) && is_csgo_foreground_window()) {
            return;
        }
        if (toast_queue.size() >= 6) toast_queue.pop_front();
        toast_queue.push_back(std::move(item));
        if (!toast_showing && toast_pane_ready) {
            show_next_toast();
        }
    }

    void show_next_toast() {
        if (shutting_down.load() || !toast_hwnd || !toast_pane || !toast_pane_ready) return;
        if (!cli.demo_toast && is_csgo_foreground_window()) {
            suppress_desktop_toast_for_game();
            return;
        }
        if (toast_queue.empty()) {
            toast_showing = false;
            toast_full_rgn_applied = false;
            toast_last_vis_h = -1;
            KillTimer(toast_hwnd, kToastTimerId);
            ShowWindow(toast_hwnd, SW_HIDE);
            return;
        }
        current_toast = std::move(toast_queue.front());
        toast_queue.pop_front();
        toast_showing = true;
        toast_full_rgn_applied = false;
        toast_last_vis_h = 2;
        toast_start_time = std::chrono::steady_clock::now();

        nlohmann::json j = {
            {"kind", current_toast.kind},
            {"steamid64", current_toast.steamid64},
            {"persona_name", current_toast.persona_name},
            {"avatar_url", current_toast.avatar_url},
            {"status", current_toast.status},
            {"line1", current_toast.line1},
            {"line2", current_toast.line2},
        };
        toast_pane->eval_js("window.__showToast && window.__showToast(" + j.dump() + ");");

        double scale = get_window_scale(main_hwnd);
        int w = scaled_px(244.0, scale);
        int h = scaled_px(74.0, scale);
        RECT work{};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);

        int x = work.right - w;

        SetWindowPos(toast_host_hwnd, nullptr, 0, 0, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
        toast_pane->set_bounds(RECT{0, 0, w, h});
        SetWindowPos(toast_hwnd, HWND_TOPMOST, x, work.bottom - 2, w, 2, SWP_NOACTIVATE | SWP_SHOWWINDOW);
        SetTimer(toast_hwnd, kToastTimerId, 16, nullptr);
    }

    void tick_toast_animation() {
        if (!toast_showing || !toast_hwnd) return;
        if (!cli.demo_toast && is_csgo_foreground_window()) {
            suppress_desktop_toast_for_game();
            return;
        }

        constexpr double kSlideIn  = 260.0;
        constexpr double kDisplay  = 5000.0;
        constexpr double kSlideOut = 260.0;

        double ms = std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - toast_start_time
        ).count();

        double scale = get_window_scale(main_hwnd);
        int w = scaled_px(244.0, scale);
        int h = scaled_px(74.0, scale);
        RECT work{};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
        int x = work.right - w;

        if (ms < kSlideIn) {
            double t = std::clamp(ms / kSlideIn, 0.0, 1.0);
            int vis_h = std::max(2, static_cast<int>(std::lround(h * t)));
            if (vis_h != toast_last_vis_h) {
                toast_last_vis_h = vis_h;
                SetWindowPos(toast_hwnd, HWND_TOPMOST, x, work.bottom - vis_h, w, vis_h, SWP_NOACTIVATE);
            }
        } else if (ms < kSlideIn + kDisplay) {
            if (!toast_full_rgn_applied) {
                toast_full_rgn_applied = true;
                toast_last_vis_h = h;
                SetWindowPos(toast_hwnd, HWND_TOPMOST, x, work.bottom - h, w, h, SWP_NOACTIVATE);
            }
        } else if (ms < kSlideIn + kDisplay + kSlideOut) {
            double t = std::clamp((ms - kSlideIn - kDisplay) / kSlideOut, 0.0, 1.0);
            int vis_h = std::max(1, static_cast<int>(std::lround(h * (1.0 - t))));
            if (vis_h != toast_last_vis_h) {
                toast_last_vis_h = vis_h;
                SetWindowPos(toast_hwnd, HWND_TOPMOST, x, work.bottom - vis_h, w, vis_h, SWP_NOACTIVATE);
            }
        } else {
            show_next_toast();
        }
    }

    void dismiss_toast() {
        if (!toast_hwnd) return;
        toast_showing = false;
        toast_full_rgn_applied = false;
        toast_last_vis_h = -1;
        KillTimer(toast_hwnd, kToastTimerId);
        ShowWindow(toast_hwnd, SW_HIDE);
        if (!toast_queue.empty()) {
            show_next_toast();
        }
    }

    std::string resolve_avatar_url(const std::string& raw) const {
        if (raw.empty()) {
            return "/graphics/steam_avatar_default.jpg";
        }
        if (raw.starts_with("https://") && game::is_safe_external_url(raw)) {
            return raw;
        }
        if (raw.front() != '/' || raw.starts_with("//") ||
            raw.find("..") != std::string::npos || raw.find('\\') != std::string::npos) {
            return "/graphics/steam_avatar_default.jpg";
        }
        return cfg.web_base_url + raw;
    }

    void process_presence_and_unread_toasts(const nlohmann::json& sess) {
        if (!sess.is_object() || !sess.value("authenticated", false)) {
            presence_seeded = false;
            prev_friend_status.clear();
            return;
        }
        bool ru = (cfg.lang == "ru");
        bool suppress_toasts = (cfg.presence_mode == "offline") ||
                               (!cli.demo_toast && is_csgo_foreground_window());
        nlohmann::json ov = read_overlay_config_json();
        bool allow_toast_ingame = ov.value("toast_ingame", true);
        bool allow_toast_online = ov.value("toast_online", true);
        bool allow_toast_message = ov.value("toast_message", true);

        if (sess.contains("friends") && sess["friends"].is_array()) {
            std::unordered_map<std::string, std::string> cur_map;
            for (const auto& f : sess["friends"]) {
                if (!f.is_object()) continue;
                std::string sid = f.value("steamid64", "");
                std::string st = f.value("online_status", "offline");
                if (!protocol::is_valid_steamid64_str(sid)) continue;
                cur_map[sid] = st;

                if (presence_seeded && !suppress_toasts) {
                    auto it = prev_friend_status.find(sid);
                    std::string old_st = (it != prev_friend_status.end()) ? it->second : "offline";
                    if (st == "ingame" && old_st != "ingame" && allow_toast_ingame) {
                        ToastItem t;
                        t.kind = "ingame";
                        t.steamid64 = sid;
                        t.persona_name = f.value("persona_name", sid);
                        t.avatar_url = resolve_avatar_url(f.value("avatar_url", ""));
                        t.status = "ingame";
                        t.line1 = ru ? "играет в" : "is now playing";
                        t.line2 = "Counter-Strike: Reborn";
                        enqueue_toast(std::move(t));
                    } else if (st == "online" && old_st == "offline" && allow_toast_online) {
                        ToastItem t;
                        t.kind = "online";
                        t.steamid64 = sid;
                        t.persona_name = f.value("persona_name", sid);
                        t.avatar_url = resolve_avatar_url(f.value("avatar_url", ""));
                        t.status = "online";
                        t.line1 = ru ? "сейчас в сети" : "is now Online";
                        t.line2 = "";
                        enqueue_toast(std::move(t));
                    }
                }
            }
            prev_friend_status = std::move(cur_map);
        }

        if (sess.contains("unread_messages") && sess["unread_messages"].is_array()) {
            uint64_t max_id = last_seen_msg_id;
            for (const auto& m : sess["unread_messages"]) {
                if (!m.is_object()) continue;
                uint64_t id = m.value("id", 0ULL);
                if (id <= last_seen_msg_id) continue;
                if (id > max_id) max_id = id;

                std::string sender_sid = m.value("sender_sid", "");
                if (!protocol::is_valid_steamid64_str(sender_sid)) continue;
                bool chat_open = (chat_hwnd && IsWindow(chat_hwnd));
                bool chat_focused_on_sender = (chat_open && active_chat_sid == sender_sid &&
                                               !IsIconic(chat_hwnd) && GetForegroundWindow() == chat_hwnd);
                if (chat_focused_on_sender) {
                    if (content_pane) {
                        content_pane->eval_js("window.__csrFetchChat && window.__csrFetchChat(" + js_quote(sender_sid) + ");");
                    }
                } else {

                    if (chat_open && chat_pane) {
                        nlohmann::json cm = {
                            {"id", id},
                            {"sender_sid", sender_sid},
                            {"body", m.value("body", "")},
                            {"time", m.value("time", "")},
                        };
                        chat_pane->eval_js(
                            "window.__appendChatMessage && window.__appendChatMessage(" +
                            js_quote(sender_sid) + ", " + cm.dump() + ");"
                        );
                    }
                    if (presence_seeded && !suppress_toasts && allow_toast_message) {
                        ToastItem t;
                        t.kind = "message";
                        t.steamid64 = sender_sid;
                        t.persona_name = m.value("sender_name", sender_sid);
                        t.avatar_url = resolve_avatar_url(m.value("sender_avatar", ""));
                        t.status = m.value("sender_status", "online");
                        t.line1 = ru ? "пишет:" : "says:";
                        t.line2 = m.value("body", "");
                        enqueue_toast(std::move(t));
                    }
                }
            }
            last_seen_msg_id = max_id;
        }
        presence_seeded = true;
    }

    void process_achievements_payload(const nlohmann::json& ach) {
        if (!ach.is_object() || !ach.value("ok", false)) return;
        current_achievements = ach;
        if (chrome_pane) {
            chrome_pane->eval_js(
                "window.__applyAchievements && window.__applyAchievements(" + ach.dump() + ");"
            );
        }

        const bool ru = (cfg.lang == "ru");
        const nlohmann::json ov = read_overlay_config_json();
        const bool allow_toast_ach = ov.value("toast_achievement", true);
        const bool suppress_toasts = (cfg.presence_mode == "offline") ||
                                     (!cli.demo_toast && is_csgo_foreground_window());
        const std::string my_sid = ach.value("steamid64", "");

        if (ach.contains("achievements") && ach["achievements"].is_array()) {
            for (const auto& it : ach["achievements"]) {
                if (!it.is_object() || !it.value("achieved", false)) continue;
                std::string api = it.value("api_name", "");
                if (api.empty()) continue;
                if (seen_achievement_apis.insert(api).second) {
                    if (achievements_seeded && main_shown && allow_toast_ach && !suppress_toasts) {
                        ToastItem t;
                        t.kind = "achievement";
                        t.steamid64 = my_sid;
                        t.persona_name = ru ? "Достижение получено!" : "Achievement Unlocked!";
                        t.avatar_url = resolve_avatar_url(it.value("icon_url", ""));
                        t.status = "online";
                        std::string n_ru = it.value("name_ru", "");
                        std::string n_en = it.value("name_en", api);
                        t.line1 = (ru && !n_ru.empty()) ? n_ru : n_en;
                        t.line2 = "";
                        enqueue_toast(std::move(t));
                    }
                }
            }
            achievements_seeded = true;
        }
    }

    void request_achievements_sync() {
        if (content_pane && content_pane->is_ready() && session_authenticated()) {
            content_pane->eval_js("window.__csrSyncAchievements && window.__csrSyncAchievements();");
        }
    }

    void handle_protocol_uri(const std::string& raw_uri) {
        auto cmd = protocol::parse_uri(raw_uri);
        if (!cmd.valid()) {
            append_protocol_log("handle_invalid=" + cmd.error + " raw=" + raw_uri);
            return;
        }
        if (cmd.kind == protocol::CommandKind::Inspect) {

            if (protocol::send_inspect_cmd(cmd.inspect_token)) {
                append_protocol_log("handle_hot_inspect_ok=" + cmd.inspect_token);
                return;
            }
            if (game_running.load()) {
                append_protocol_log("handle_inspect_wait_pipe=" + cmd.inspect_token);
                bool ru = (cfg.lang == "ru");
                ToastItem t;
                t.kind = "online";
                t.persona_name = "Counter-Strike: Reborn";
                t.avatar_url = "/graphics/csgo_app_icon.jpg";
                t.status = "online";
                t.line1 = ru ? "Открытие осмотра в игре..." : "Inspecting item in game...";
                t.line2 = ru ? "Ожидание готовности CS: Reborn" : "Waiting for CS: Reborn";
                enqueue_toast(std::move(t));
                std::string tok = cmd.inspect_token;
                HANDLE stop_ev = shutdown_event;
                spawn_bg_thread([this, tok, stop_ev]() {
                    for (int i = 0; i < 30; ++i) {
                        if (stop_ev) {
                            if (WaitForSingleObject(stop_ev, 500) == WAIT_OBJECT_0) break;
                        } else {
                            Sleep(500);
                        }
                        if (shutting_down.load() || !game_running.load()) break;
                        if (protocol::send_inspect_cmd(tok)) {
                            append_protocol_log("handle_inspect_retry_pipe_ok=" + tok);
                            break;
                        }
                    }
                });
                return;
            }
            if (!main_shown || !session_authenticated()) {
                pending_protocol_uri = raw_uri;
                if (!awaiting_initial_auth) {
                    restore_and_focus_main();
                }
                return;
            }
            auto extra = cmd.build_inspect_launch_args();
            if (!extra.empty()) {
                restore_and_focus_main();
                const bool ru = (cfg.lang == "ru");
                const int choice = MessageBoxW(
                    main_hwnd,
                    ru ? L"Запустить Counter-Strike: Reborn для осмотра предмета?"
                       : L"Launch Counter-Strike: Reborn to inspect this item?",
                    L"Counter-Strike: Reborn",
                    MB_YESNO | MB_ICONQUESTION
                );
                if (choice != IDYES) {
                    append_protocol_log("inspect_cold_launch_declined=" + cmd.inspect_token);
                    return;
                }
                append_protocol_log("handle_inspect_cold_launch=" + cmd.inspect_token);
                do_launch_game(extra);
            }
            return;
        }
        if (!main_shown || ((cmd.kind == protocol::CommandKind::Launch ||
                             cmd.kind == protocol::CommandKind::Connect) &&
                            !session_authenticated())) {
            pending_protocol_uri = raw_uri;
            if (!awaiting_initial_auth) {
                restore_and_focus_main();
            }
            return;
        }
        restore_and_focus_main();

        switch (cmd.kind) {
        case protocol::CommandKind::Launch: {
            const bool ru = (cfg.lang == "ru");
            const int choice = MessageBoxW(
                main_hwnd,
                ru ? L"Запустить Counter-Strike: Reborn по внешней ссылке?"
                   : L"Launch Counter-Strike: Reborn from external link?",
                L"Counter-Strike: Reborn",
                MB_YESNO | MB_ICONQUESTION
            );
            if (choice != IDYES) {
                append_protocol_log("launch_declined_by_user");
                break;
            }
            do_launch_game({});
            break;
        }
        case protocol::CommandKind::Inspect:
            break;
        case protocol::CommandKind::Connect: {
            auto extra = cmd.build_connect_launch_args();
            if (!extra.empty()) {
                const bool ru = (cfg.lang == "ru");
                const std::string addr = cmd.connect_host + ":" + std::to_string(cmd.connect_port);
                const std::wstring title_w = ru
                    ? L"Подключение к серверу - Reborn Client"
                    : L"Connect to Server - Reborn Client";
                const std::string prompt_utf8 = ru
                    ? ("Подключиться к серверу " + addr + " в Counter-Strike: Reborn?")
                    : ("Connect to server " + addr + " in Counter-Strike: Reborn?");
                const int choice = MessageBoxW(
                    main_hwnd,
                    utf::to_wide(prompt_utf8).c_str(),
                    title_w.c_str(),
                    MB_YESNO | MB_ICONQUESTION
                );
                if (choice != IDYES) {
                    append_protocol_log("connect_declined_by_user=" + addr);
                    break;
                }
                if (game_running.load()) {
                    ToastItem t;
                    t.kind = "online";
                    t.persona_name = "Counter-Strike: Reborn";
                    t.avatar_url = "/graphics/csgo_app_icon.jpg";
                    t.status = "online";
                    t.line1 = ru ? "Игра уже запущена" : "Game is already running";
                    t.line2 = "connect " + addr;
                    enqueue_toast(std::move(t));
                } else {
                    do_launch_game(extra);
                }
            }
            break;
        }
        case protocol::CommandKind::VerifyFiles:
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'downloads');");
            set_content_visible(false);
            do_verify_files();
            break;
        case protocol::CommandKind::CheckUpdates:
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'downloads');");
            set_content_visible(false);
            start_check_updates(true);
            break;
        case protocol::CommandKind::OpenRoute: {
            const auto& r = cmd.route;
            if (r == "store" && chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('store', '/store', 'store');");
            else if (r == "library" && chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'games');");
            else if (r == "downloads" && chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'downloads');");
            else if (r == "community" && chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('community', '/community', 'hub');");
            else if (r == "market" && chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('community', '/market', 'market');");
            else if (r == "workshop" && chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('community', '/workshop', 'workshop');");
            else if (r == "workshop_item" && !cmd.target_id.empty() && chrome_pane) {
                chrome_pane->eval_js("window.__switchTabFromHost('community', " + js_quote("/workshop/item/" + cmd.target_id) + ", 'workshop');");
            } else if (r == "profile" && !cmd.target_id.empty() && chrome_pane) {
                chrome_pane->eval_js("window.__switchTabFromHost('profile', " + js_quote("/profiles/" + cmd.target_id) + ", 'prof');");
            } else if (r == "inventory" && !cmd.target_id.empty() && chrome_pane) {
                chrome_pane->eval_js("window.__switchTabFromHost('profile', " + js_quote("/profiles/" + cmd.target_id + "/inventory") + ", 'inv');");
            } else if (r == "friends") open_friends_window();
            else if (r == "chat" && !cmd.target_id.empty()) open_chat_window(cmd.target_id);
            else if (r == "settings") open_settings_window("general");
            else if (r == "settings_cloud") open_settings_window("cloud");
            else if (r == "settings_about") open_settings_window("about");
            else if (r.starts_with("settings_")) open_settings_window(r.substr(9));
            break;
        }
        case protocol::CommandKind::Invalid:
            break;
        }
    }

    void push_update_state() {
        nlohmann::json obj = {
            {"checking", update_check_running.load()},
            {"applying", update_apply_running.load()},
            {"current_launcher_build", updater::kCurrentLauncherBuild},
            {"current_launcher_version", updater::kCurrentLauncherVersion},
            {"installed_game_build", cfg.installed_game_build},
            {"protocol_registered", protocol_registered},
        };
        {
            std::lock_guard<std::mutex> lk(update_mu);
            if (latest_update_check.has_value()) obj["check"] = latest_update_check->to_json();
            if (latest_update_progress.has_value()) obj["progress"] = latest_update_progress->to_json();
        }
        std::string js = "window.__applyUpdateState && window.__applyUpdateState(" + obj.dump() + ");";
        if (chrome_pane) chrome_pane->eval_js(js);
        if (settings_pane) settings_pane->eval_js(js);
    }

    void start_check_updates(bool user_initiated) {
        if (shutting_down.load() || update_check_running.exchange(true)) return;
        auto_update_checked = true;
        push_update_state();

        std::string web_url = cfg.web_base_url;
        std::string gdir = cfg.game_dir;
        uint64_t gbuild = cfg.installed_game_build;
        uint64_t min_pub = cfg.last_manifest_published_at;
        HWND notify_hwnd = main_hwnd;

        spawn_bg_thread([this, web_url, gdir, gbuild, min_pub, notify_hwnd, user_initiated]() {
            auto res = updater::check_for_updates(
                web_url, gdir, gbuild, updater::kCurrentLauncherBuild,
                updater::kPinnedUpdatePubKeyHex, min_pub
            );
            if (!shutting_down.load()) {
                {
                    std::lock_guard<std::mutex> lk(update_mu);
                    latest_update_check = std::move(res);
                }
                update_check_running.store(false);
                if (notify_hwnd && IsWindow(notify_hwnd)) {
                    PostMessageW(notify_hwnd, WM_APP_UPDATE_CHECK_DONE, user_initiated ? 1 : 0, 0);
                }
            } else {
                update_check_running.store(false);
            }
        });
    }

    void start_apply_updates() {
        if (shutting_down.load() || update_apply_running.load()) return;
        std::optional<updater::CheckResult> check;
        {
            std::lock_guard<std::mutex> lk(update_mu);
            check = latest_update_check;
        }
        if (!check.has_value() || !check->ok || !check->signature_verified || !check->has_any_update()) {
            start_check_updates(true);
            return;
        }
        if (update_apply_running.exchange(true)) return;
        update_cancel.store(false);
        push_update_state();

        std::string web_url = cfg.web_base_url;
        std::string gdir = cfg.game_dir;
        bool running_now = game_running.load();
        HWND notify_hwnd = main_hwnd;

        spawn_bg_thread([this, web_url, gdir, check = *check, running_now, notify_hwnd]() {
            auto final_p = updater::apply_updates(
                web_url, gdir, check, running_now, &update_cancel,
                [this, notify_hwnd](const updater::Progress& p) {
                    if (shutting_down.load()) return;
                    {
                        std::lock_guard<std::mutex> lk(update_mu);
                        latest_update_progress = p;
                    }
                    if (notify_hwnd && IsWindow(notify_hwnd)) {
                        PostMessageW(notify_hwnd, WM_APP_UPDATE_PROGRESS, 0, 0);
                    }
                }
            );
            if (!shutting_down.load()) {
                {
                    std::lock_guard<std::mutex> lk(update_mu);
                    latest_update_progress = final_p;
                }
                update_apply_running.store(false);
                if (notify_hwnd && IsWindow(notify_hwnd)) {
                    PostMessageW(notify_hwnd, WM_APP_UPDATE_DONE, 0, 0);
                }
            } else {
                update_apply_running.store(false);
            }
        });
    }

    void relaunch_after_update() {

        if (single_mutex) {
            CloseHandle(single_mutex);
            single_mutex = nullptr;
        }
        if (updater::relaunch_updated_self()) {
            request_quit();
        } else if (!cli.custom_profile.has_value()) {
            single_mutex = popup::lock_single_instance("");
        }
    }

    void cancel_updates() {
        if (update_apply_running.load()) {
            update_cancel.store(true);
        }
    }

    void push_install_state() {
        nlohmann::json obj = {
            {"installing", install_running.load()},
            {"game_installed", game::is_game_installed(cfg.game_dir)},
            {"game_dir", cfg.game_dir},
        };
        {
            std::lock_guard<std::mutex> lk(install_mu);
            if (latest_install_progress.has_value()) {
                obj["progress"] = latest_install_progress->to_json();
            }
        }
        std::string js = "window.__applyInstallState && window.__applyInstallState(" + obj.dump() + ");";
        if (chrome_pane) chrome_pane->eval_js(js);
        if (settings_pane) settings_pane->eval_js(js);
    }

    void warn_non_ascii_game_dir(HWND owner, const std::string& dir) {
        bool ru = (cfg.lang == "ru");
        std::wstring msg = ru
            ? (L"Путь к папке с игрой содержит русские или нелатинские символы:\n" + utf::to_wide(dir) +
               L"\n\nДвижок CS:GO 2018 (Scaleform) не поддерживает нелатинские пути и выдаёт ошибку «Error loading swf file!».\n"
               L"Выберите папку только из латинских букв, например: D:\\Games\\CSReborn")
            : (L"The game folder path contains non-ASCII characters:\n" + utf::to_wide(dir) +
               L"\n\nCS:GO 2018 Scaleform UI cannot load .swf files from non-ASCII paths and will fail with \"Error loading swf file!\".\n"
               L"Please select a Latin-only folder such as D:\\Games\\CSReborn.");
        MessageBoxW(owner ? owner : main_hwnd, msg.c_str(), L"Counter-Strike: Reborn", MB_OK | MB_ICONWARNING);
    }

    void open_install_dialog() {
        if (shutting_down.load() || install_running.load() || !chrome_pane) return;
        set_content_visible(false);
        nlohmann::json drives_arr = nlohmann::json::array();
        for (const auto& d : game::list_drives()) {
            drives_arr.push_back({
                {"drive_root", d.drive_root},
                {"default_path", d.default_path},
                {"free_bytes", d.free_bytes},
                {"total_bytes", d.total_bytes},
                {"already_installed", game::is_game_installed(d.default_path)},
            });
        }
        nlohmann::json payload = {
            {"currentDir", cfg.game_dir},
            {"currentFreeBytes", game::get_free_disk_space_bytes(cfg.game_dir)},
            {"currentHasNonAscii", game::has_non_ascii_path(cfg.game_dir)},
            {"currentIsSafe", game::is_safe_game_dir(cfg.game_dir, false)},
            {"currentAlreadyInstalled", game::is_game_installed(cfg.game_dir)},
            {"requiredBytes", game::kEstimatedGameInstallBytes},
            {"isInstalled", game::is_game_installed(cfg.game_dir)},
            {"drives", std::move(drives_arr)},
        };
        chrome_pane->eval_js("window.__openInstallDialog && window.__openInstallDialog(" + payload.dump() + ");");
    }

    void start_install_game(bool pick_dir_first, bool use_scan_cache = true) {
        if (shutting_down.load() || install_running.load()) return;
        bool ru = (cfg.lang == "ru");
        if (pick_dir_first) {
            auto picked = game::pick_folder_dialog(
                main_hwnd,
                ru ? L"Выберите папку для установки Counter-Strike: Reborn"
                   : L"Choose install folder for Counter-Strike: Reborn"
            );
            if (!picked.has_value()) return;
            if (!game::is_safe_game_dir(*picked, false)) {
                MessageBoxW(
                    main_hwnd,
                    ru ? L"Выберите локальную папку на диске (сетевые и системные пути запрещены)."
                       : L"Please select a local disk folder (network/UNC paths are not allowed).",
                    L"Counter-Strike: Reborn",
                    MB_OK | MB_ICONWARNING
                );
                return;
            }
            if (game::has_non_ascii_path(*picked)) {
                warn_non_ascii_game_dir(main_hwnd, *picked);
                return;
            }
            cfg.game_dir = *picked;
            cfg.save();
            push_state_to_chrome();
        } else if (game::has_non_ascii_path(cfg.game_dir)) {
            warn_non_ascii_game_dir(main_hwnd, cfg.game_dir);
            return;
        }
        if (install_running.exchange(true)) return;
        install_cancel.store(false);
        {
            std::lock_guard<std::mutex> lk(install_mu);
            game_installer::InstallProgress init_p;
            init_p.active = true;
            init_p.stage = "fetching_manifest";
            latest_install_progress = init_p;
        }
        push_install_state();

        std::string web_url = cfg.web_base_url;
        std::string gdir = cfg.game_dir;
        bool running_now = game_running.load();
        uint64_t min_pub = cfg.last_game_manifest_published_at;
        uint64_t min_build = cfg.installed_game_build;
        HWND notify_hwnd = main_hwnd;

        spawn_bg_thread([this, web_url, gdir, running_now, min_pub, min_build, notify_hwnd, use_scan_cache]() {
            auto final_p = game_installer::install_or_repair_game(
                web_url, gdir, running_now, &install_cancel,
                [this, notify_hwnd](const game_installer::InstallProgress& p) {
                    if (shutting_down.load()) return;
                    {
                        std::lock_guard<std::mutex> lk(install_mu);
                        latest_install_progress = p;
                    }
                    if (notify_hwnd && IsWindow(notify_hwnd)) {
                        PostMessageW(notify_hwnd, WM_APP_INSTALL_PROGRESS, 0, 0);
                    }
                },
                updater::kPinnedUpdatePubKeyHex,
                4,
                use_scan_cache,
                min_pub,
                min_build
            );
            if (!shutting_down.load()) {
                {
                    std::lock_guard<std::mutex> lk(install_mu);
                    latest_install_progress = final_p;
                }
                install_running.store(false);
                if (notify_hwnd && IsWindow(notify_hwnd)) {
                    PostMessageW(notify_hwnd, WM_APP_INSTALL_DONE, 0, 0);
                }
            } else {
                install_running.store(false);
            }
        });
    }

    void cancel_install_game() {
        if (install_running.load()) {
            install_cancel.store(true);
        }
    }

    void push_cloud_state() {
        nlohmann::json obj = {
            {"enabled", cfg.cloud_sync_enabled},
            {"syncing", cloud_sync_running.load()},
            {"authenticated", session_authenticated()},
            {"quota_bytes", cloud_sync::kQuotaBytes},
        };
        {
            std::lock_guard<std::mutex> lk(cloud_mu);
            if (latest_cloud_result.has_value()) {
                obj["result"] = latest_cloud_result->to_json();
            }
        }
        std::string js = "window.__applyCloudState && window.__applyCloudState(" + obj.dump() + ");";
        if (chrome_pane) chrome_pane->eval_js(js);
        if (settings_pane) settings_pane->eval_js(js);
    }

    void start_cloud_sync(cloud_sync::SyncMode mode, bool launch_after = false) {
        if (shutting_down.load()) return;
        if (!cfg.cloud_sync_enabled && mode != cloud_sync::SyncMode::StatusOnly) {
            if (launch_after) {
                launch_game_now_with_pending();
            } else {
                push_cloud_state();
            }
            return;
        }
        auto sid = session_steamid();
        if (!sid.has_value() || !content_pane || !content_pane->is_ready()) {
            if (launch_after) {
                launch_game_now_with_pending();
            } else {
                push_cloud_state();
            }
            return;
        }
        if (cloud_sync_running.exchange(true)) {
            return;
        }
        cloud_launch_after_sync = launch_after;
        push_cloud_state();

        std::string web_url = cfg.web_base_url;
        std::string gdir = cfg.game_dir;
        std::string sid_str = *sid;
        HWND notify_hwnd = main_hwnd;

        content_pane->get_cookie_value(web_url, "csr_session",
            [this, web_url, gdir, sid_str, mode, notify_hwnd](std::string cookie_val) {
                if (shutting_down.load()) {
                    if (!cookie_val.empty()) {
                        SecureZeroMemory(cookie_val.data(), cookie_val.size());
                    }
                    cloud_sync_running.store(false);
                    return;
                }
                if (cloud_launch_after_sync && is_safe_cookie_value(cookie_val)) {
                    pending_launch_cookie = cookie_val;
                }
                spawn_bg_thread([this, web_url, cookie_val = std::move(cookie_val), sid_str, gdir, mode, notify_hwnd]() mutable {
                    auto res = cloud_sync::perform_sync(web_url, cookie_val, sid_str, gdir, mode);
                    if (!cookie_val.empty()) {
                        SecureZeroMemory(cookie_val.data(), cookie_val.size());
                    }
                    if (!shutting_down.load()) {
                        {
                            std::lock_guard<std::mutex> lk(cloud_mu);
                            latest_cloud_result = std::move(res);
                        }
                        cloud_sync_running.store(false);
                        if (notify_hwnd && IsWindow(notify_hwnd)) {
                            PostMessageW(notify_hwnd, WM_APP_CLOUD_SYNC_DONE, static_cast<WPARAM>(mode), 0);
                        }
                    } else {
                        cloud_sync_running.store(false);
                    }
                });
            });
    }

    void start_hwid_session_check(bool force_now) {
        if (shutting_down.load() || cli.run_self_test) return;
        auto sid = session_steamid();
        if (!sid.has_value() || !content_pane || !content_pane->is_ready()) return;

        const auto now = std::chrono::steady_clock::now();
        if (!force_now) {
            if (hwid_submitted_steamid == *sid && hwid_verified_for_session) return;
            if (hwid_submitted_steamid == *sid &&
                last_hwid_attempt != std::chrono::steady_clock::time_point{} &&
                (now - last_hwid_attempt) < std::chrono::seconds(60)) {
                return;
            }
        }
        if (hwid_bg_check_running.exchange(true)) return;
        hwid_submitted_steamid = *sid;
        last_hwid_attempt = now;

        std::string web_url = cfg.web_base_url;
        HWND notify_hwnd = main_hwnd;
        content_pane->get_cookie_value(web_url, "csr_session",
            [this, web_url, notify_hwnd](std::string cookie_val) {
                if (shutting_down.load() || !is_safe_cookie_value(cookie_val)) {
                    if (!cookie_val.empty()) {
                        SecureZeroMemory(cookie_val.data(), cookie_val.size());
                    }
                    hwid_bg_check_running.store(false);
                    return;
                }
                spawn_bg_thread([this, web_url, cookie_val = std::move(cookie_val), notify_hwnd]() mutable {
                    const auto fp = hwid::collect_v2();
                    auto res = hwid::submit_hwid_v2(web_url, cookie_val, fp);
                    SecureZeroMemory(cookie_val.data(), cookie_val.size());
                    if (!shutting_down.load()) {
                        {
                            std::lock_guard<std::mutex> lk(hwid_mu);
                            latest_bg_hwid_result = std::move(res);
                        }
                        hwid_bg_check_running.store(false);
                        if (notify_hwnd && IsWindow(notify_hwnd)) {
                            PostMessageW(notify_hwnd, WM_APP_HWID_CHECK_DONE, 0, 0);
                        }
                    } else {
                        hwid_bg_check_running.store(false);
                    }
                });
            });
    }

    void start_prelaunch_hwid_check(std::string cookie, std::vector<std::string> extra_args) {
        if (shutting_down.load() || game_running.load()) {
            if (!cookie.empty()) SecureZeroMemory(cookie.data(), cookie.size());
            return;
        }
        if (!session_authenticated() || !is_safe_cookie_value(cookie)) {
            if (!cookie.empty()) SecureZeroMemory(cookie.data(), cookie.size());
            open_login_window();
            return;
        }
        if (hwid_launch_pending.exchange(true)) {
            SecureZeroMemory(cookie.data(), cookie.size());
            return;
        }
        pending_hwid_launch_cookie = cookie;
        pending_hwid_launch_extra_args = std::move(extra_args);
        const uint64_t launch_gen = ++hwid_launch_gen;
        last_hwid_attempt = std::chrono::steady_clock::now();

        std::string web_url = cfg.web_base_url;
        HWND notify_hwnd = main_hwnd;
        spawn_bg_thread([this, web_url, cookie = std::move(cookie), notify_hwnd, launch_gen]() mutable {
            const auto fp = hwid::collect_v2();
            auto res = hwid::submit_hwid_v2(web_url, cookie, fp);
            SecureZeroMemory(cookie.data(), cookie.size());
            if (!shutting_down.load()) {
                {
                    std::lock_guard<std::mutex> lk(hwid_mu);
                    latest_launch_hwid_result = std::move(res);
                }
                if (notify_hwnd && IsWindow(notify_hwnd)) {
                    PostMessageW(notify_hwnd, WM_APP_HWID_CHECK_DONE, 1, static_cast<LPARAM>(launch_gen));
                } else {
                    hwid_launch_pending.store(false);
                }
            } else {
                hwid_launch_pending.store(false);
            }
        });
    }

    void launch_game_now_with_pending() {
        auto extra = std::move(pending_launch_extra_args);
        pending_launch_extra_args.clear();
        std::string cookie = std::move(pending_launch_cookie);
        pending_launch_cookie.clear();
        if (!session_authenticated()) {
            if (!cookie.empty()) SecureZeroMemory(cookie.data(), cookie.size());
            open_login_window();
            return;
        }
        if (!cookie.empty()) {
            start_prelaunch_hwid_check(std::move(cookie), std::move(extra));
            return;
        }
        if (content_pane && content_pane->is_ready()) {
            content_pane->get_cookie_value(cfg.web_base_url, "csr_session",
                [this, extra = std::move(extra)](std::string cookie_val) mutable {
                    if (shutting_down.load()) {
                        if (!cookie_val.empty()) {
                            SecureZeroMemory(cookie_val.data(), cookie_val.size());
                        }
                        return;
                    }
                    start_prelaunch_hwid_check(std::move(cookie_val), std::move(extra));
                });
            return;
        }
        open_login_window();
    }

    void do_launch_game(const std::vector<std::string>& extra_args = {}) {
        if (game_running.load()) {
            bool ru = (cfg.lang == "ru");
            MessageBoxW(
                main_hwnd,
                ru ? L"Не удалось запустить игру (приложение уже запущено)."
                   : L"Failed to start game (app already running).",
                L"Counter-Strike: Reborn",
                MB_OK | MB_ICONINFORMATION
            );
            return;
        }
        if (hwid_launch_pending.load()) {
            return;
        }
        if (!session_authenticated()) {
            open_login_window();
            return;
        }
        if (install_running.load()) {
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'downloads');");
            set_content_visible(false);
            return;
        }
        if (game::has_non_ascii_path(cfg.game_dir)) {
            warn_non_ascii_game_dir(main_hwnd, cfg.game_dir);
            open_settings_window("local");
            return;
        }
        if (!game::is_game_installed(cfg.game_dir)) {
            bool ru = (cfg.lang == "ru");
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'downloads');");
            set_content_visible(false);
            if (main_shown) {
                ToastItem t;
                t.kind = "online";
                t.persona_name = "Counter-Strike: Reborn";
                t.avatar_url = "/graphics/csgo_app_icon.jpg";
                t.status = "online";
                t.line1 = ru ? "Повреждены или отсутствуют файлы игры" : "Missing or damaged game files";
                t.line2 = ru ? "Запускаем автоматическое восстановление..." : "Starting automatic repair...";
                enqueue_toast(std::move(t));
            }
            start_install_game(false);
            return;
        }
        if (cloud_sync_running.load()) {

            pending_launch_extra_args = extra_args;
            cloud_launch_after_sync = true;
            append_protocol_log("launch_queued_after_cloud_sync");
            return;
        }
        pending_launch_extra_args = extra_args;
        pending_launch_cookie.clear();
        if (cfg.cloud_sync_enabled && session_authenticated() && content_pane && content_pane->is_ready()) {
            start_cloud_sync(cloud_sync::SyncMode::PreLaunch, true);
            return;
        }
        launch_game_now_with_pending();
    }

    void do_launch_game_with_cookie(const std::string& overlay_cookie,
                                    const std::vector<std::string>& extra_args = {}) {
        if (game_running.load()) return;
        std::string safe_cookie = game::is_safe_overlay_cookie(overlay_cookie) ? overlay_cookie : std::string{};
        auto res = game::launch_csgo(cfg.game_dir, cfg.launch_options, safe_cookie, extra_args, cfg.web_base_url, cfg.lang == "ru");
        if (!safe_cookie.empty()) {
            SecureZeroMemory(safe_cookie.data(), safe_cookie.size());
        }
        if (!res.process_handle) {
            MessageBoxW(main_hwnd, utf::to_wide(res.error).c_str(),
                        L"Counter-Strike: Reborn", MB_OK | MB_ICONERROR);
            return;
        }
        {
            std::lock_guard<std::mutex> lk(game_proc_mu);
            if (game_proc_handle) {
                CloseHandle(game_proc_handle);
                game_proc_handle = nullptr;
            }
            HANDLE dup = nullptr;
            if (DuplicateHandle(GetCurrentProcess(), res.process_handle, GetCurrentProcess(), &dup,
                                SYNCHRONIZE | PROCESS_TERMINATE, FALSE, 0)) {
                game_proc_handle = dup;
            }
            game_pid = res.process_id;
        }
        game_running.store(true);
        cfg.last_played = game::format_now_date_ru();
        cfg.save();
        if (cfg.presence_mode == "online" || cfg.presence_mode == "away") {
            if (current_session.has_value() && current_session->is_object()) {
                auto uit = current_session->find("user");
                if (uit != current_session->end() && uit->is_object()) {
                    (*uit)["online_status"] = "ingame";
                }
            }
            if (content_pane) {
                content_pane->eval_js("window.__csrSetPresence && window.__csrSetPresence('ingame', true);");
            }
        }
        push_state_to_chrome();
        push_state_to_friends();
        push_state_to_chat();

        HWND target = main_hwnd;
        HANDLE proc = res.process_handle;
        HANDLE stop_ev = shutdown_event;
        spawn_bg_thread([this, target, proc, stop_ev]() {
            auto started = std::chrono::steady_clock::now();
            bool exited_normally = false;
            if (stop_ev) {
                HANDLE handles[2] = {proc, stop_ev};
                DWORD w = WaitForMultipleObjects(2, handles, FALSE, INFINITE);
                exited_normally = (w == WAIT_OBJECT_0);
            } else {
                WaitForSingleObject(proc, INFINITE);
                exited_normally = true;
            }
            CloseHandle(proc);
            if (exited_normally && !shutting_down.load()) {
                auto secs = static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::steady_clock::now() - started
                    ).count()
                );
                if (IsWindow(target)) {
                    PostMessageW(target, WM_APP_GAME_EXITED, static_cast<WPARAM>(secs), 0);
                }
            }
        });
    }

    void do_stop_game() {
        if (!game_running.load()) return;
        bool ru = (cfg.lang == "ru");
        int choice = MessageBoxW(
            main_hwnd,
            ru ? L"Остановить Counter-Strike: Global Offensive?"
               : L"Stop Counter-Strike: Global Offensive?",
            L"Counter-Strike: Reborn",
            MB_YESNO | MB_ICONQUESTION
        );
        if (choice != IDYES) return;

        HANDLE stop_dup = nullptr;
        DWORD pid = 0;
        {
            std::lock_guard<std::mutex> lk(game_proc_mu);
            pid = game_pid;
            if (game_proc_handle) {
                DuplicateHandle(GetCurrentProcess(), game_proc_handle, GetCurrentProcess(), &stop_dup,
                                SYNCHRONIZE | PROCESS_TERMINATE, FALSE, 0);
            }
        }
        if (!stop_dup) return;
        spawn_bg_thread([stop_dup, pid]() {
            game::stop_game_process(stop_dup, pid);
            CloseHandle(stop_dup);
        });
    }

    void do_verify_files() {

        start_install_game(false, false);
    }

    void cancel_verify_files() {
        cancel_install_game();
        if (verify_running.load()) {
            verify_cancel.store(true);
        }
    }

    void join_verify_thread_on_shutdown() {
        verify_cancel.store(true);
        if (verify_thread.joinable()) {
            verify_thread.join();
        }
    }

    void handle_menu_action(popup::Action act) {
        auto sid = session_steamid();
        auto nav_profile_or_login = [&](const char* suffix, const char* subkey) {
            if (!sid.has_value()) {
                open_login_window();
                return;
            }
            restore_and_focus_main();
            if (chrome_pane) {
                std::string p = "/profiles/" + *sid + suffix;
                chrome_pane->eval_js("window.__switchTabFromHost('profile', " + js_quote(p) + ", " + js_quote(subkey) + ");");
            }
        };

        switch (act) {
        case popup::Action::OpenSettings:
            open_settings_window("general");
            break;
        case popup::Action::OpenCloudSettings:
            open_settings_window("cloud");
            break;
        case popup::Action::OpenProperties:
            open_settings_window("local");
            break;
        case popup::Action::CheckUpdates:
            restore_and_focus_main();
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'downloads');");
            set_content_visible(false);
            start_check_updates(true);
            break;
        case popup::Action::CheckFiles:
            restore_and_focus_main();
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'downloads');");
            set_content_visible(false);
            do_verify_files();
            break;
        case popup::Action::LaunchGame:
            do_launch_game();
            break;
        case popup::Action::StopGame:
            do_stop_game();
            break;
        case popup::Action::OpenGameFolder:
            game::open_folder_in_explorer(cfg.game_dir);
            break;
        case popup::Action::OpenFriends:
            open_friends_window();
            break;
        case popup::Action::OpenScreenshots:
            open_settings_window("screenshots");
            break;
        case popup::Action::NavLibrary:
            restore_and_focus_main();
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'games');");
            break;
        case popup::Action::NavDownloads:
            restore_and_focus_main();
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'downloads');");
            break;
        case popup::Action::NavStore:
            restore_and_focus_main();
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('store', '/store', 'store');");
            break;
        case popup::Action::NavCommunity:
            restore_and_focus_main();
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('community', '/community', 'hub');");
            break;
        case popup::Action::NavDiscussions:
            restore_and_focus_main();
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('community', '/community?cat=discussion', 'hub');");
            break;
        case popup::Action::NavMarket:
            restore_and_focus_main();
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('community', '/market', 'market');");
            break;
        case popup::Action::NavWorkshop:
            restore_and_focus_main();
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('community', '/workshop', 'workshop');");
            break;
        case popup::Action::NavProfile:
            nav_profile_or_login("", "prof");
            break;
        case popup::Action::NavProfileEdit:
            if (!session_authenticated()) {
                open_login_window();
            } else {
                restore_and_focus_main();
                if (chrome_pane) {
                    chrome_pane->eval_js("window.__switchTabFromHost('profile', '/profiles/edit', 'prof');");
                }
            }
            break;
        case popup::Action::NavFriendsWeb:
            nav_profile_or_login("/friends", "fr");
            break;
        case popup::Action::NavInventory:
            nav_profile_or_login("/inventory", "inv");
            break;
        case popup::Action::NavBadges:
            nav_profile_or_login("/badges", "prof");
            break;
        case popup::Action::NavWallet:
            restore_and_focus_main();
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('store', '/wallet', 'wallet');");
            break;
        case popup::Action::NavAdmin:
            restore_and_focus_main();
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('community', '/admin', 'hub');");
            break;
        case popup::Action::SetStatusOnline:
            set_presence_mode("online");
            break;
        case popup::Action::SetStatusAway:
            set_presence_mode("away");
            break;
        case popup::Action::SetStatusInvisible:
            set_presence_mode("invisible");
            break;
        case popup::Action::SetStatusOffline:
            set_presence_mode("offline");
            break;
        case popup::Action::SetSiteLangRu:
            apply_language("ru", true);
            break;
        case popup::Action::SetSiteLangEn:
            apply_language("en", true);
            break;
        case popup::Action::LogoutAccount:
            sign_out_to_login();
            break;
        case popup::Action::ReloadWeb:
            if (content_pane) content_pane->eval_js("window.location.reload();");
            break;
        case popup::Action::OpenExternalBrowser:
            game::open_browser(cfg.web_base_url);
            break;
        case popup::Action::ShowAbout:
            open_settings_window("about");
            break;
        case popup::Action::Quit:
            request_quit();
            break;
        case popup::Action::FriendSendMessage:
            if (!ctx_friend_sid.empty()) {
                open_chat_window(ctx_friend_sid);
            }
            break;
        case popup::Action::FriendViewProfile:
            if (!ctx_friend_sid.empty()) {
                std::string p = "/profiles/" + ctx_friend_sid;
                if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('profile', " + js_quote(p) + ", 'prof');");
                restore_and_focus_main();
            }
            break;
        case popup::Action::WebCut:
            if (!web_ctx_selected_text.empty()) copy_utf8_to_clipboard(main_hwnd, web_ctx_selected_text);
            if (content_pane) content_pane->eval_js("document.execCommand('cut');");
            break;
        case popup::Action::WebCopy:
            if (!web_ctx_selected_text.empty()) copy_utf8_to_clipboard(main_hwnd, web_ctx_selected_text);
            else if (content_pane) content_pane->eval_js("document.execCommand('copy');");
            break;
        case popup::Action::WebPaste: {
            std::string clip = read_utf8_from_clipboard(main_hwnd);
            constexpr std::size_t kMaxPasteBytes = 65536;
            if (clip.size() > kMaxPasteBytes) {
                std::size_t cut = kMaxPasteBytes;
                while (cut > 0 && (static_cast<unsigned char>(clip[cut]) & 0xC0) == 0x80) --cut;
                clip.resize(cut);
            }
            if (!clip.empty() && content_pane) {
                content_pane->eval_js("window.__csrPasteText && window.__csrPasteText(" + js_quote(clip) + ");");
            }
            break;
        }
        case popup::Action::WebCopyLink:
            if (!web_ctx_link_url.empty()) copy_utf8_to_clipboard(main_hwnd, web_ctx_link_url);
            break;
        case popup::Action::WebBack:
            if (content_pane) content_pane->eval_js("window.history.back();");
            break;
        case popup::Action::WebForward:
            if (content_pane) content_pane->eval_js("window.history.forward();");
            break;
        case popup::Action::WebReload:
            if (content_pane) content_pane->eval_js("window.location.reload();");
            break;
        case popup::Action::WebCopyPageUrl:
            if (!web_ctx_page_url.empty()) copy_utf8_to_clipboard(main_hwnd, web_ctx_page_url);
            break;
        }
    }

    void handle_content_bridge_message(const std::string& raw) {
        try {
            auto j = nlohmann::json::parse(raw);
            if (!j.is_object()) return;
            std::string kind = j.value("kind", "");
            if (kind == "session" && j.contains("data")) {
                nlohmann::json sanitized = sanitize_session_json(j["data"]);
                bool authed = sanitized.is_object() && sanitized.value("authenticated", false);
                bool is_banned = sanitized.is_object() && sanitized.value("banned", false);
                if (is_banned && !authed) {
                    handle_account_banned();
                    return;
                }
                if (pending_force_logout_on_boot) {
                    pending_force_logout_on_boot = false;
                    if (authed && content_pane) {
                        content_pane->eval_js("window.__csrLogout && window.__csrLogout(true);");
                        return;
                    }
                }
                current_session = std::move(sanitized);
                if (authed && current_session->contains("user") && (*current_session)["user"].is_object()) {
                    auto& u = (*current_session)["user"];
                    bool recent_local = has_local_presence_set &&
                        (std::chrono::steady_clock::now() - last_local_presence_set) < std::chrono::seconds(2);
                    if (!recent_local) {
                        std::string pm = u.value("presence_mode", "");
                        if (pm == "online" || pm == "away" || pm == "invisible" || pm == "offline") {
                            if (cfg.presence_mode != pm) {
                                cfg.presence_mode = pm;
                                cfg.save();
                            }
                        }
                    } else {

                        u["presence_mode"] = cfg.presence_mode;
                        if (cfg.presence_mode == "invisible" || cfg.presence_mode == "offline") {
                            u["online_status"] = "offline";
                        } else if (cfg.presence_mode == "away") {
                            u["online_status"] = "away";
                        } else {
                            u["online_status"] = game_running.load() ? "ingame" : "online";
                        }
                    }
                }
                if (awaiting_initial_auth) {
                    KillTimer(main_hwnd, kBootAuthTimerId);
                    awaiting_initial_auth = false;
                    if (authed) {
                        enter_main_client();
                    } else if (current_session->value("banned", false)) {
                        open_login_window("banned");
                    } else {
                        open_login_window();
                    }
                }
                if (main_shown) {
                    process_presence_and_unread_toasts(*current_session);
                }
                if (authed) {
                    start_hwid_session_check(false);
                    trigger_workshop_sync(*current_session);
                    if (!initial_cloud_queried) {
                        initial_cloud_queried = true;
                        start_cloud_sync(cloud_sync::SyncMode::StatusOnly, false);
                    }
                    if (!current_achievements.has_value()) {
                        request_achievements_sync();
                    }
                }
                push_state_to_chrome();
                push_state_to_friends();
                push_state_to_chat();
            } else if (kind == "achievements" && j.contains("data") && j["data"].is_object()) {
                process_achievements_payload(j["data"]);
            } else if (kind == "logged_out") {
                current_session.reset();
                current_achievements.reset();
                achievements_seeded = false;
                seen_achievement_apis.clear();
                presence_seeded = false;
                prev_friend_status.clear();
                reset_hwid_session_state();
                initial_cloud_queried = false;
                push_state_to_chrome();
            } else if (kind == "browser_auth_started" && j.contains("data") && j["data"].is_object()) {

                if (!browser_auth_requested) {
                    return;
                }
                browser_auth_requested = false;
                std::string code = j["data"].value("code", "");
                std::string user_code = j["data"].value("user_code", "");
                std::string poll_secret = j["data"].value("poll_secret", "");
                std::string auth_url = j["data"].value("auth_url", "");
                auto auth_origin = config::parse_url_origin(auth_url);
                auto expected_origin = config::parse_url_origin(expected_web_origin());
                const std::string auth_path = extract_url_path_lower(auth_url);
                std::string base_path = extract_url_path_lower(cfg.web_base_url);
                if (base_path == "/") base_path.clear();
                while (!base_path.empty() && base_path.back() == '/') base_path.pop_back();
                const bool valid_auth_path = auth_path.starts_with(base_path + "/auth/");
                if (!code.empty() && !user_code.empty() && !poll_secret.empty() &&
                    valid_auth_path && game::is_safe_external_url(auth_url) &&
                    auth_origin.has_value() && expected_origin.has_value() &&
                    *auth_origin == *expected_origin) {
                    pending_browser_auth_code = std::move(code);
                    pending_auth_user_code = std::move(user_code);
                    pending_auth_poll_secret = std::move(poll_secret);
                    game::open_browser(auth_url);
                    if (main_hwnd) {
                        SetTimer(main_hwnd, kAuthPollTimerId, 1000, nullptr);
                    }
                    push_state_to_login(true, "");
                } else {
                    stop_browser_auth_poll();
                    open_login_window("start_failed");
                }
            } else if (kind == "browser_auth_complete" && j.contains("data") && j["data"].is_object()) {
                stop_browser_auth_poll();
                current_session = sanitize_session_json(j["data"]);
                if (current_session->contains("user") && (*current_session)["user"].is_object()) {
                    std::string pm = (*current_session)["user"].value("presence_mode", "");
                    if (pm == "online" || pm == "away" || pm == "invisible" || pm == "offline") {
                        if (cfg.presence_mode != pm) {
                            cfg.presence_mode = pm;
                            cfg.save();
                        }
                    }
                }
                presence_seeded = false;
                prev_friend_status.clear();
                reset_hwid_session_state();
                process_presence_and_unread_toasts(*current_session);
                trigger_workshop_sync(*current_session);
                current_achievements.reset();
                achievements_seeded = false;
                seen_achievement_apis.clear();
                enter_main_client();
                request_achievements_sync();
                start_hwid_session_check(true);
                if (content_pane) {
                    content_pane->eval_js("window.__csrSetLang && window.__csrSetLang(" + js_quote(cfg.lang) + ", false);");
                    content_pane->navigate(cfg.web_base_url + "/store");
                }
            } else if (kind == "browser_auth_error") {
                stop_browser_auth_poll();
                std::string err = j.contains("data") && j["data"].is_string()
                    ? j["data"].get<std::string>()
                    : std::string("steam_verify_failed");
                open_login_window(err);
            } else if (kind == "url" && j.contains("data") && j["data"].is_string()) {
                std::string url = j["data"].get<std::string>();
                if (chrome_pane) {
                    chrome_pane->eval_js("window.__onWebUrlChanged && window.__onWebUrlChanged(" + js_quote(url) + ");");
                }
            } else if (kind == "chat_history" && j.contains("data") && j["data"].is_object()) {
                std::string fsid = j["data"].value("friend_sid", "");
                if (chat_pane && protocol::is_valid_steamid64_str(fsid)) {
                    nlohmann::json clean_hist = j["data"];
                    if (clean_hist.contains("messages") && clean_hist["messages"].is_array()) {
                        nlohmann::json clean_arr = nlohmann::json::array();
                        for (const auto& m : clean_hist["messages"]) {
                            if (m.is_object() && protocol::is_valid_steamid64_str(m.value("sender_sid", ""))) {
                                clean_arr.push_back(m);
                            }
                        }
                        clean_hist["messages"] = std::move(clean_arr);
                    }
                    chat_pane->eval_js("window.__applyChatHistory && window.__applyChatHistory(" + clean_hist.dump() + ");");
                }
            } else if (kind == "chat_sent" && j.contains("data") && j["data"].is_object()) {
                std::string fsid = j["data"].value("friend_sid", "");
                if (chat_pane && protocol::is_valid_steamid64_str(fsid) && j["data"].contains("message") &&
                    j["data"]["message"].is_object()) {
                    const std::string ssid = j["data"]["message"].value("sender_sid", "");
                    if (ssid.empty() || protocol::is_valid_steamid64_str(ssid)) {
                        chat_pane->eval_js(
                            "window.__appendChatMessage && window.__appendChatMessage(" +
                            js_quote(fsid) + ", " + j["data"]["message"].dump() + ");"
                        );
                    }
                }
            } else if (kind == "chat_send_failed" && j.contains("data") && j["data"].is_object()) {
                std::string fsid = j["data"].value("friend_sid", "");
                std::string body = j["data"].value("body", "");
                if (chat_pane && protocol::is_valid_steamid64_str(fsid)) {
                    chat_pane->eval_js(
                        "window.__onChatSendFailed && window.__onChatSendFailed(" +
                        js_quote(fsid) + ", " + js_quote(body) + ");"
                    );
                }
            } else if (kind == "web_ctx_menu" && j.contains("data") && j["data"].is_object()) {
                const auto& d = j["data"];
                web_ctx_selected_text = d.value("selected_text", "");
                web_ctx_link_url = d.value("link_url", "");
                web_ctx_page_url = d.value("page_url", "");
                double scale = get_window_scale(main_hwnd);
                int x = scaled_px(d.value("x", 0.0), scale);
                int y = scaled_px(d.value("y", 0.0), scale);
                popup::show_web_context(
                    main_hwnd,
                    content_host_hwnd,
                    x, y, scale,
                    cfg.lang == "ru",
                    d.value("has_selection", false),
                    d.value("is_editable", false),
                    !web_ctx_link_url.empty()
                );
            } else if (kind == "hide_popup") {
                popup::hide();
            } else if (kind == "protocol_uri" && j.contains("data") && j["data"].is_string()) {
                enqueue_protocol_uri(j["data"].get<std::string>());
            }
        } catch (...) {}
    }

    void handle_ipc_message(const std::string& pane_id, const std::string& raw) {
        nlohmann::json msg;
        try {
            msg = nlohmann::json::parse(raw);
        } catch (...) {
            return;
        }
        if (!msg.is_object()) return;

        if (msg.contains("window") && msg["window"].is_string() &&
            msg["window"].get<std::string>() != pane_id) {
            return;
        }
        const std::string& win = pane_id;
        std::string act = msg.value("action", "");
        const auto& payload = msg.contains("payload") ? msg["payload"] : nlohmann::json(nullptr);

        if (win == "main") {
            if (act == "ready") {
                push_state_to_chrome();
                if (content_pane) {
                    content_pane->eval_js("window.__csrSetLang && window.__csrSetLang(" + js_quote(cfg.lang) + ", false);");
                    content_pane->eval_js("window.__csrSyncSession && window.__csrSyncSession();");
                }
                if (!startup_applied) {
                    startup_applied = true;
                    apply_startup_flags();
                }
            } else if (act == "drag") {
                popup::hide();
                ReleaseCapture();
                SendMessageW(main_hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
            } else if (act == "minimize") {
                popup::hide();
                ShowWindow(main_hwnd, SW_MINIMIZE);
            } else if (act == "toggle_maximize") {
                popup::hide();
                bool next_max = !IsZoomed(main_hwnd);
                ShowWindow(main_hwnd, next_max ? SW_MAXIMIZE : SW_RESTORE);
                if (chrome_pane) {
                    chrome_pane->eval_js(std::string("window.__setMaximized && window.__setMaximized(") + (next_max ? "true" : "false") + ");");
                }
                layout_main_children();
            } else if (act == "close_to_tray") {
                hide_to_tray();
            } else if (act == "quit") {
                request_quit();
            } else if (act == "show_library") {
                set_content_visible(false);
            } else if (act == "open_login") {
                popup::hide();
                open_login_window();
            } else if (act == "navigate_web") {
                if (payload.is_string()) {
                    std::string url = payload.get<std::string>();
                    if (is_login_nav_url(url, cfg.web_base_url, session_authenticated())) {
                        popup::hide();
                        open_login_window();
                        return;
                    }
                    auto target_o = config::parse_url_origin(url);
                    auto allowed_o = config::parse_url_origin(cfg.web_base_url);
                    if (target_o.has_value() && allowed_o.has_value() && *target_o == *allowed_o) {
                        if (content_pane) content_pane->navigate(url);
                        set_content_visible(true);
                    }
                }
            } else if (act == "web_back") {
                if (content_visible && content_pane) content_pane->eval_js("window.history.back();");
            } else if (act == "web_forward") {
                if (content_visible && content_pane) content_pane->eval_js("window.history.forward();");
            } else if (act == "web_reload") {
                if (content_pane) {
                    if (content_visible) content_pane->eval_js("window.location.reload();");
                    else content_pane->eval_js("window.__csrSyncSession && window.__csrSyncSession();");
                }
            } else if (act == "refresh_session") {
                if (content_pane) content_pane->eval_js("window.__csrSyncSession && window.__csrSyncSession();");
            } else if (act == "launch_game") {
                if (install_running.load()) {
                    if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'downloads');");
                } else if (!game::is_game_installed(cfg.game_dir)) {
                    if (game::has_partial_game_install(cfg.game_dir)) {
                        if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'downloads');");
                        start_install_game(false);
                    } else {
                        open_install_dialog();
                    }
                } else {
                    do_launch_game({});
                }
            } else if (act == "stop_game") {
                do_stop_game();
            } else if (act == "install_game") {
                if (game::is_game_installed(cfg.game_dir) || game::has_partial_game_install(cfg.game_dir)) {
                    start_install_game(false);
                } else {
                    open_install_dialog();
                }
            } else if (act == "install_game_pick_dir" || act == "open_install_dialog") {
                open_install_dialog();
            } else if (act == "install_dialog_browse") {
                bool ru = (cfg.lang == "ru");
                auto picked = game::pick_folder_dialog(
                    main_hwnd,
                    ru ? L"Выберите папку для установки Counter-Strike: Global Offensive"
                       : L"Choose install folder for Counter-Strike: Global Offensive"
                );
                if (picked.has_value() && chrome_pane) {
                    nlohmann::json info = {
                        {"path", *picked},
                        {"freeBytes", game::get_free_disk_space_bytes(*picked)},
                        {"hasNonAscii", game::has_non_ascii_path(*picked)},
                        {"isSafe", game::is_safe_game_dir(*picked, false)},
                        {"alreadyInstalled", game::is_game_installed(*picked)},
                    };
                    chrome_pane->eval_js("window.__updateInstallDialogPath && window.__updateInstallDialogPath(" + info.dump() + ");");
                }
            } else if (act == "confirm_install_game" && payload.is_string()) {
                std::string chosen = payload.get<std::string>();
                bool ru = (cfg.lang == "ru");
                if (!game::is_safe_game_dir(chosen, false)) {
                    MessageBoxW(
                        main_hwnd,
                        ru ? L"Выберите локальную папку на диске (сетевые и системные пути запрещены)."
                           : L"Please select a local disk folder (network/UNC paths are not allowed).",
                        L"Counter-Strike: Reborn",
                        MB_OK | MB_ICONWARNING
                    );
                } else if (game::has_non_ascii_path(chosen)) {
                    warn_non_ascii_game_dir(main_hwnd, chosen);
                } else {
                    cfg.game_dir = chosen;
                    cfg.save();
                    push_state_to_chrome();
                    push_install_state();
                    if (game::is_game_installed(chosen)) {

                        if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'games');");
                        set_content_visible(false);
                        start_check_updates(false);
                    } else {
                        if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'downloads');");
                        set_content_visible(false);
                        start_install_game(false);
                    }
                }
            } else if (act == "cancel_install") {
                cancel_install_game();
            } else if (act == "verify_files") {
                do_verify_files();
            } else if (act == "cancel_verify") {
                cancel_verify_files();
            } else if (act == "check_updates") {
                start_check_updates(true);
            } else if (act == "apply_updates") {
                start_apply_updates();
            } else if (act == "cancel_updates") {
                cancel_updates();
            } else if (act == "relaunch_after_update") {
                relaunch_after_update();
            } else if (act == "cloud_sync_now") {
                start_cloud_sync(cloud_sync::SyncMode::Manual, false);
            } else if (act == "cloud_resolve_conflict" && payload.is_string()) {
                std::string choice = payload.get<std::string>();
                if (choice == "upload") {
                    start_cloud_sync(cloud_sync::SyncMode::ForceUploadLocal, cloud_launch_after_sync);
                } else if (choice == "download") {
                    start_cloud_sync(cloud_sync::SyncMode::ForceDownloadCloud, cloud_launch_after_sync);
                } else {
                    cloud_launch_after_sync = false;
                    pending_launch_extra_args.clear();
                    if (!pending_launch_cookie.empty()) {
                        SecureZeroMemory(pending_launch_cookie.data(), pending_launch_cookie.size());
                        pending_launch_cookie.clear();
                    }
                    push_cloud_state();
                }
            } else if (act == "cloud_open_cfg_folder") {
                auto sid = session_steamid().value_or("");
                auto dir = cloud_sync::resolve_local_cfg_dir(sid, cfg.game_dir);
                std::error_code ec;
                std::filesystem::create_directories(dir, ec);
                game::open_folder_in_explorer(utf::to_utf8(dir.wstring()));
            } else if (act == "open_game_folder") {
                game::open_folder_in_explorer(cfg.game_dir);
            } else if (act == "open_friends") {
                open_friends_window();
            } else if (act == "open_chat" && payload.is_string()) {
                std::string sid = payload.get<std::string>();
                if (protocol::is_valid_steamid64_str(sid)) {
                    open_chat_window(sid);
                }
            } else if (act == "open_settings") {
                std::string pane = payload.is_string() ? payload.get<std::string>() : "general";
                open_settings_window(pane);
            } else if (act == "hide_popup") {
                popup::hide();
            } else if (act == "leave_supernav") {
                auto cur = popup::current_name();
                if (cur.has_value() && cur->starts_with("super_") && !popup::is_cursor_inside()) {
                    popup::hide();
                }
            } else if (act == "hover_menubar") {
                if (popup::is_visible()) {
                    auto cur = popup::current_name();
                    if (cur.has_value() &&
                        (*cur == "steam" || *cur == "view" || *cur == "friends" || *cur == "games" || *cur == "help")) {
                        std::string name = payload.is_object() ? payload.value("name", "") : "";
                        if (!name.empty() && name != *cur) {
                            double scale = get_window_scale(main_hwnd);
                            int x = scaled_px(payload.value("x", 10.0), scale);
                            int y = scaled_px(payload.value("y", 24.0), scale);
                            popup::show_client(
                                main_hwnd, chrome_host_hwnd, name, x, y, false, scale,
                                cfg.lang == "ru", session_authenticated(), session_is_admin(), false,
                                count_online_friends(), cfg.presence_mode, game_running.load()
                            );
                        }
                    }
                }
            } else if (act == "hover_supernav") {
                if (payload.is_object()) {
                    std::string name = payload.value("name", "");
                    double scale = get_window_scale(main_hwnd);
                    int x = scaled_px(payload.value("x", 72.0), scale);
                    int y = scaled_px(payload.value("y", 70.0), scale);
                    popup::show_client(
                        main_hwnd, chrome_host_hwnd, name, x, y, false, scale,
                        cfg.lang == "ru", session_authenticated(), session_is_admin(), false,
                        count_online_friends(), cfg.presence_mode, game_running.load()
                    );
                }
            } else if (act == "native_menu") {
                if (payload.is_object()) {
                    std::string name = payload.value("name", "");
                    double scale = get_window_scale(main_hwnd);
                    int x = scaled_px(payload.value("x", 10.0), scale);
                    int y = scaled_px(payload.value("y", 24.0), scale);
                    bool align_right = payload.value("align_right", false);
                    popup::show_client(
                        main_hwnd, chrome_host_hwnd, name, x, y, align_right, scale,
                        cfg.lang == "ru", session_authenticated(), session_is_admin(), true,
                        count_online_friends(), cfg.presence_mode, game_running.load()
                    );
                }
            }
            return;
        }

        if (win == "friends") {
            if (act == "ready") {
                push_state_to_friends();
            } else if (act == "drag") {
                popup::hide();
                if (friends_hwnd) {
                    ReleaseCapture();
                    SendMessageW(friends_hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
                }
            } else if (act == "minimize") {
                popup::hide();
                if (friends_hwnd) ShowWindow(friends_hwnd, SW_MINIMIZE);
            } else if (act == "close") {
                popup::hide();
                close_friends_window();
            } else if (act == "open_login") {
                popup::hide();
                open_login_window();
            } else if (act == "hide_popup") {
                popup::hide();
            } else if (act == "refresh") {
                if (content_pane) content_pane->eval_js("window.__csrSyncSession && window.__csrSyncSession();");
            } else if (act == "open_chat" && payload.is_string()) {
                std::string sid = payload.get<std::string>();
                if (protocol::is_valid_steamid64_str(sid)) {
                    open_chat_window(sid);
                }
            } else if (act == "friend_ctx_menu" && payload.is_object()) {
                std::string fsid = payload.value("sid", "");
                if (protocol::is_valid_steamid64_str(fsid) && friends_hwnd) {
                    ctx_friend_sid = std::move(fsid);
                    double scale = get_window_scale(friends_hwnd);
                    int x = scaled_px(payload.value("x", 0.0), scale);
                    int y = scaled_px(payload.value("y", 0.0), scale);
                    popup::show_friend_context(friends_hwnd, friends_host_hwnd, x, y, scale, cfg.lang == "ru");
                }
            } else if (act == "open_profile" && payload.is_string()) {
                std::string sid = payload.get<std::string>();
                if (protocol::is_valid_steamid64_str(sid)) {
                    std::string p = "/profiles/" + sid;
                    if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('profile', " + js_quote(p) + ", 'prof');");
                    restore_and_focus_main();
                }
            } else if (act == "open_friends_web") {
                auto sid = session_steamid();
                if (!sid.has_value()) {
                    open_login_window();
                } else {
                    std::string p = "/profiles/" + *sid + "/friends";
                    if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('profile', " + js_quote(p) + ", 'fr');");
                    restore_and_focus_main();
                }
            } else if (act == "open_status_menu" && payload.is_object()) {
                if (friends_hwnd) {
                    double scale = get_window_scale(friends_hwnd);
                    int x = scaled_px(payload.value("x", 8.0), scale);
                    int y = scaled_px(payload.value("y", 26.0), scale);
                    popup::show_friends_status(
                        friends_hwnd, friends_host_hwnd, x, y, scale,
                        cfg.lang == "ru", cfg.presence_mode
                    );
                }
            } else if (act == "set_status" && payload.is_string()) {
                set_presence_mode(payload.get<std::string>());
            }
            return;
        }

        if (win == "chat") {
            if (act == "ready") {
                std::string open_sid = pending_chat_open_sid.empty() ? active_chat_sid : pending_chat_open_sid;
                pending_chat_open_sid.clear();
                push_state_to_chat(open_sid);
            } else if (act == "drag") {
                popup::hide();
                if (chat_hwnd) {
                    ReleaseCapture();
                    SendMessageW(chat_hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
                }
            } else if (act == "minimize") {
                if (chat_hwnd) ShowWindow(chat_hwnd, SW_MINIMIZE);
            } else if (act == "close") {
                popup::hide();
                close_chat_window();
            } else if (act == "load_history" && payload.is_string()) {
                std::string sid = payload.get<std::string>();
                if (protocol::is_valid_steamid64_str(sid)) {
                    active_chat_sid = sid;
                    if (content_pane) {
                        content_pane->eval_js("window.__csrFetchChat && window.__csrFetchChat(" + js_quote(active_chat_sid) + ");");
                    }
                }
            } else if (act == "send_message" && payload.is_object()) {
                std::string fsid = payload.value("friend_sid", "");
                std::string body = payload.value("body", "");
                if (content_pane && protocol::is_valid_steamid64_str(fsid) && !body.empty()) {
                    content_pane->eval_js(
                        "window.__csrSendChat && window.__csrSendChat(" + js_quote(fsid) + ", " + js_quote(body) + ");"
                    );
                }
            } else if (act == "open_profile" && payload.is_string()) {
                std::string sid = payload.get<std::string>();
                if (protocol::is_valid_steamid64_str(sid)) {
                    std::string p = "/profiles/" + sid;
                    if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('profile', " + js_quote(p) + ", 'prof');");
                    restore_and_focus_main();
                }
            } else if (act == "peer_menu" && payload.is_object()) {
                std::string fsid = payload.value("sid", "");
                if (protocol::is_valid_steamid64_str(fsid) && chat_hwnd) {
                    ctx_friend_sid = std::move(fsid);
                    double scale = get_window_scale(chat_hwnd);
                    int x = scaled_px(payload.value("x", 0.0), scale);
                    int y = scaled_px(payload.value("y", 0.0), scale);
                    popup::show_friend_context(chat_hwnd, chat_host_hwnd, x, y, scale, cfg.lang == "ru");
                }
            }
            return;
        }

        if (win == "toast") {
            if (act == "ready") {
                toast_pane_ready = true;
                if (!toast_showing && !toast_queue.empty()) {
                    show_next_toast();
                }
            } else if (act == "click") {
                std::string kind = current_toast.kind;
                std::string sid = current_toast.steamid64;
                dismiss_toast();
                if (kind == "achievement") {
                    std::string path = protocol::is_valid_steamid64_str(sid)
                        ? ("/profiles/" + sid + "/stats/CSGO/achievements")
                        : std::string("/stats/CSGO/achievements");
                    if (chrome_pane) {
                        chrome_pane->eval_js(
                            "window.__switchTabFromHost('community', " + js_quote(path) + ", 'hub');"
                        );
                    }
                    restore_and_focus_main();
                } else if (protocol::is_valid_steamid64_str(sid)) {
                    open_chat_window(sid);
                }
            }
            return;
        }

        if (win == "login") {
            if (act == "ready") {
                push_state_to_login(!pending_browser_auth_code.empty(), login_last_error);
            } else if (act == "drag") {
                if (login_hwnd) {
                    ReleaseCapture();
                    SendMessageW(login_hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
                }
            } else if (act == "minimize") {
                if (login_hwnd) ShowWindow(login_hwnd, SW_MINIMIZE);
            } else if (act == "cancel_browser_auth") {
                stop_browser_auth_poll();
                login_last_error.clear();
                push_state_to_login(false, "");
            } else if (act == "cancel") {
                stop_browser_auth_poll();
                if (!main_shown) {
                    request_quit();
                } else {
                    close_login_window();
                }
            } else if (act == "set_auto_login" && payload.is_boolean()) {
                cfg.auto_login = payload.get<bool>();
                cfg.save();
            } else if (act == "start_steam_oauth") {
                if (payload.is_object() && payload.contains("auto_login") && payload["auto_login"].is_boolean()) {
                    cfg.auto_login = payload["auto_login"].get<bool>();
                    cfg.save();
                }
                stop_browser_auth_poll();
                browser_auth_requested = true;
                login_last_error.clear();
                if (content_pane) {
                    content_pane->eval_js("window.__csrStartBrowserAuth && window.__csrStartBrowserAuth();");
                }
            } else if (act == "open_external" && payload.is_string()) {
                std::string url = payload.get<std::string>();
                if (game::is_safe_external_url(url)) {
                    auto target_o = config::parse_url_origin(url);
                    auto site_o = config::parse_url_origin(cfg.web_base_url);
                    bool allowed = (target_o.has_value() && site_o.has_value() && *target_o == *site_o) ||
                                   url == "https://discord.gg/csreborn" ||
                                   url.starts_with("https://discord.gg/") ||
                                   url.starts_with("https://discord.com/");
                    if (allowed) {
                        game::open_browser(url);
                    }
                }
            }
            return;
        }

        if (win == "settings") {
            if (act == "ready") {
                push_config_to_settings();
                push_install_state();
            } else if (act == "drag") {
                if (settings_hwnd) {
                    ReleaseCapture();
                    SendMessageW(settings_hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
                }
            } else if (act == "close") {
                close_settings_window();
            } else if (act == "pick_game_dir") {
                bool ru = (cfg.lang == "ru");
                auto picked = game::pick_folder_dialog(
                    settings_hwnd,
                    ru ? L"Выберите папку с Counter-Strike: Reborn (csgo.exe)"
                       : L"Choose Counter-Strike: Reborn folder (csgo.exe)"
                );
                if (picked.has_value()) {
                    if (game::has_non_ascii_path(*picked)) {
                        warn_non_ascii_game_dir(settings_hwnd, *picked);
                    } else if (game::is_safe_game_dir(*picked, false)) {
                        cfg.game_dir = *picked;
                        cfg.save();
                        push_state_to_chrome();
                        push_install_state();
                        if (settings_pane) {
                            settings_pane->eval_js("window.__setPickedDir && window.__setPickedDir(" + js_quote(*picked) + ");");
                        }
                    }
                }
            } else if (act == "open_game_folder") {
                game::open_folder_in_explorer(cfg.game_dir);
            } else if (act == "verify_files") {
                do_verify_files();
            } else if (act == "cancel_verify" || act == "cancel_install") {
                cancel_verify_files();
            } else if (act == "check_updates") {
                start_check_updates(true);
            } else if (act == "apply_updates") {
                start_apply_updates();
            } else if (act == "cancel_updates") {
                cancel_updates();
            } else if (act == "relaunch_after_update") {
                relaunch_after_update();
            } else if (act == "register_protocol") {
                protocol_registered = protocol::register_uri_scheme() || protocol::is_protocol_registered();
                push_state_to_chrome();
                push_update_state();
            } else if (act == "cloud_sync_now") {
                start_cloud_sync(cloud_sync::SyncMode::Manual, false);
            } else if (act == "cloud_refresh_status") {
                start_cloud_sync(cloud_sync::SyncMode::StatusOnly, false);
            } else if (act == "cloud_open_cfg_folder") {
                auto sid = session_steamid().value_or("");
                auto dir = cloud_sync::resolve_local_cfg_dir(sid, cfg.game_dir);
                std::error_code ec;
                std::filesystem::create_directories(dir, ec);
                game::open_folder_in_explorer(utf::to_utf8(dir.wstring()));
            } else if (act == "cloud_toggle" && payload.is_boolean()) {
                cfg.cloud_sync_enabled = payload.get<bool>();
                cfg.save();
                push_state_to_chrome();
                push_cloud_state();
            } else if (act == "refresh_screenshots") {
                push_screenshots_to_settings();
            } else if (act == "open_screenshots_folder") {
                auto dir = config::app_data_dir() / L"screenshots";
                std::error_code ec;
                std::filesystem::create_directories(dir, ec);
                game::open_folder_in_explorer(utf::to_utf8(dir.wstring()));
            } else if (act == "delete_screenshot" && payload.is_object()) {
                std::string fn = payload.value("filename", "");
                if (wv::valid_screenshot_name(fn)) {
                    const auto sdir = config::app_data_dir() / L"screenshots";
                    const auto target = sdir / utf::to_wide(fn);
                    std::error_code ec;
                    if (!is_reparse_point_path(sdir) && !is_reparse_point_path(target) &&
                        std::filesystem::is_regular_file(target, ec) && !ec) {
                        std::filesystem::remove(target, ec);
                    }
                    push_screenshots_to_settings();
                }
            } else if (act == "upload_screenshot" && payload.is_object()) {
                std::string fn = payload.value("filename", "");
                std::string cap = payload.value("caption", "");
                start_upload_screenshot(fn, cap);
            } else if (act == "save_config" && payload.is_object()) {
                bool ru = (cfg.lang == "ru");
                if (payload.contains("game_dir") && payload["game_dir"].is_string()) {
                    std::string gd = payload["game_dir"].get<std::string>();
                    if (game::has_non_ascii_path(gd)) {
                        warn_non_ascii_game_dir(settings_hwnd, gd);
                        return;
                    }
                    if (!game::is_safe_game_dir(gd, false)) {
                        MessageBoxW(
                            settings_hwnd ? settings_hwnd : main_hwnd,
                            ru ? L"Выберите локальную папку на диске (сетевые и системные пути запрещены)."
                               : L"Please select a local disk folder (network and system paths are not allowed).",
                            L"Counter-Strike: Reborn",
                            MB_OK | MB_ICONWARNING
                        );
                        return;
                    }
                    cfg.game_dir = std::move(gd);
                }
                if (payload.contains("launch_options") && payload["launch_options"].is_string()) {
                    std::string raw_opts = payload["launch_options"].get<std::string>();
                    std::string clean_opts;
                    clean_opts.reserve(std::min<size_t>(raw_opts.size(), 2048));
                    for (unsigned char ch : raw_opts) {
                        if (ch >= 0x20 && ch != 0x7F) {
                            clean_opts.push_back(static_cast<char>(ch));
                            if (clean_opts.size() >= 2048) break;
                        }
                    }
                    cfg.launch_options = std::move(clean_opts);
                }
                std::string prev_web_url = cfg.web_base_url;
                if (payload.contains("web_base_url") && payload["web_base_url"].is_string()) {
                    cfg.web_base_url = config::sanitize_web_base_url(payload["web_base_url"].get<std::string>());
                }
                if (cfg.web_base_url != prev_web_url && content_pane) {
                    current_session.reset();
                    presence_seeded = false;
                    prev_friend_status.clear();
                    reset_hwid_session_state();
                    initial_cloud_queried = false;
                    content_pane->update_allowed_origin(cfg.web_base_url, session_bridge_js(expected_web_origin()));
                    content_pane->navigate(cfg.web_base_url + "/store");
                }
                std::string prev_lang = cfg.lang;
                if (payload.contains("lang") && payload["lang"].is_string()) {
                    std::string ln = payload["lang"].get<std::string>();
                    if (ln == "ru" || ln == "en") cfg.lang = ln;
                }
                if (payload.contains("cloud_sync_enabled") && payload["cloud_sync_enabled"].is_boolean()) {
                    cfg.cloud_sync_enabled = payload["cloud_sync_enabled"].get<bool>();
                }
                if (payload.contains("auto_check_updates") && payload["auto_check_updates"].is_boolean()) {
                    cfg.auto_check_updates = payload["auto_check_updates"].get<bool>();
                }
                if (payload.contains("overlay") && payload["overlay"].is_object()) {
                    save_overlay_config_json(payload["overlay"]);
                } else if (cfg.lang != prev_lang) {
                    save_overlay_config_json(nlohmann::json::object());
                }
                cfg.save();
                apply_language(cfg.lang, cfg.lang != prev_lang);
                close_settings_window();
            }
        }
    }

    void apply_startup_flags() {
        if (cli.start_tab.has_value() && chrome_pane) {
            const auto& t = *cli.start_tab;
            if (t == "store") {
                chrome_pane->eval_js("window.__switchTabFromHost('store', '/store', 'store');");
            } else if (t == "community") {
                chrome_pane->eval_js("window.__switchTabFromHost('community', '/community', 'hub');");
            } else if (t == "downloads") {
                chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'downloads');");
            }
        }
        if (cli.start_friends) open_friends_window();
        if (cli.start_settings) open_settings_window(cli.start_settings_pane);
        if (cli.start_chat_sid.has_value()) {
            open_chat_window(*cli.start_chat_sid);
        }
        if (cli.demo_toast) {
            bool ru = (cfg.lang == "ru");
            ToastItem t;
            t.kind = "ingame";
            t.steamid64 = "76561198000000001";
            t.persona_name = "fuzyaker";
            t.avatar_url = "/graphics/steam_avatar_default.jpg";
            t.status = "ingame";
            t.line1 = ru ? "играет в" : "is now playing";
            t.line2 = "Counter-Strike: Reborn";
            enqueue_toast(std::move(t));
        }
        if (cli.start_verify) {
            if (chrome_pane) chrome_pane->eval_js("window.__switchTabFromHost('library', '', 'downloads');");
            set_content_visible(false);
            do_verify_files();
        }
        if (cli.start_menu.has_value()) {
            double scale = get_window_scale(main_hwnd);
            const auto& m = *cli.start_menu;
            int mx = scaled_px(8.0, scale);
            int my = scaled_px(24.0, scale);
            bool ar = false;
            if (m == "account") {
                mx = scaled_px(1130.0, scale);
                my = scaled_px(34.0, scale);
                ar = true;
            } else if (m == "super_community") {
                mx = scaled_px(370.0, scale);
                my = scaled_px(70.0, scale);
            }
            popup::show_client(
                main_hwnd, chrome_host_hwnd, m, mx, my, ar, scale,
                cfg.lang == "ru", true, true, false,
                count_online_friends(), cfg.presence_mode
            );
        }
        if (cli.run_self_test) {
            HWND target = main_hwnd;
            HANDLE stop_ev = shutdown_event;
            spawn_bg_thread([this, target, stop_ev]() {
                for (int step = 0; step <= 29; ++step) {
                    if (stop_ev) {
                        if (WaitForSingleObject(stop_ev, 220) == WAIT_OBJECT_0) break;
                    } else {
                        std::this_thread::sleep_for(std::chrono::milliseconds(220));
                    }
                    if (shutting_down.load() || !IsWindow(target)) break;
                    PostMessageW(target, WM_APP_SELFTEST_STEP, static_cast<WPARAM>(step), 0);
                }
            });
        }
    }

    void run_self_test_step(int step) {
        double scale = get_window_scale(main_hwnd);
        auto open_and_click = [&](const char* name, size_t idx) {
            popup::show_client(main_hwnd, chrome_host_hwnd, name, 120, 70, false, scale, true, true, true, false);
            bool ok = popup::test_click_item(idx);
            std::fprintf(stderr, "[SELFTEST] step=%d popup=%s idx=%zu clicked=%s\n", step, name, idx, ok ? "true" : "false");
            std::fflush(stderr);
            if (!ok) self_test_failed.store(true);
        };

        switch (step) {
        case 0:  open_and_click("super_store", 1); break;
        case 1:  open_and_click("super_store", 0); break;
        case 2:  open_and_click("super_community", 3); break;
        case 3:  open_and_click("super_community", 2); break;
        case 4:  open_and_click("super_community", 1); break;
        case 5:  open_and_click("super_community", 0); break;
        case 6:  open_and_click("super_profile", 0); break;
        case 7:  open_and_click("super_profile", 1); break;
        case 8:  open_and_click("super_profile", 2); break;
        case 9:  open_and_click("super_profile", 3); break;
        case 10: open_and_click("super_library", 1); break;
        case 11: open_and_click("super_library", 0); break;
        case 12: open_and_click("steam", 0); break;
        case 13:
            std::fprintf(stderr, "[SELFTEST] step=%d close settings #1\n", step);
            close_settings_window();
            break;
        case 14: open_and_click("steam", 2); break;
        case 15: open_and_click("steam", 4); break;
        case 16: open_and_click("view", 5); break;
        case 17: open_and_click("view", 9); break;
        case 18:
            std::fprintf(stderr, "[SELFTEST] step=%d close friends #1\n", step);
            close_friends_window();
            break;
        case 19: open_and_click("friends", 0); break;
        case 20:
            std::fprintf(stderr, "[SELFTEST] step=%d close friends #2\n", step);
            close_friends_window();
            break;
        case 21: open_and_click("games", 2); break;
        case 22: open_and_click("help", 0); break;
        case 23:
            std::fprintf(stderr, "[SELFTEST] step=%d close settings #2\n", step);
            close_settings_window();
            break;
        case 24: open_and_click("account", 3); break;
        case 25: open_and_click("account", 5); break;
        case 26: {

            POINT pt{400, 400};
            popup::show_tray(main_hwnd, pt.x, pt.y, scale, true);
            bool ok = popup::test_click_item(0);
            std::fprintf(stderr, "[SELFTEST] step=%d popup=tray idx=0 clicked=%s\n", step, ok ? "true" : "false");
            if (!ok) self_test_failed.store(true);
            break;
        }
        case 27:
            std::fprintf(stderr, "[SELFTEST] step=%d lib modes + maximize toggle\n", step);
            if (chrome_pane) {
                chrome_pane->eval_js("openLibView('games'); setLibMode('list'); setLibMode('grid'); setLibMode('details');");
            }
            ShowWindow(main_hwnd, SW_MAXIMIZE);
            layout_main_children();
            break;
        case 28:
            ShowWindow(main_hwnd, SW_RESTORE);
            layout_main_children();
            open_friends_window();
            open_settings_window("local");
            break;
        case 29:
            std::fprintf(stderr, "[SELFTEST] %s (30/30 steps completed)\n",
                         self_test_failed.load() ? "FAILED" : "PASS ALL 30 STEPS WITH ZERO CRASHES!");
            std::fflush(stderr);
            request_quit();
            break;
        }
    }

    void request_quit() {
        if (shutting_down.exchange(true)) return;
        if (shutdown_event) SetEvent(shutdown_event);
        if (content_pane) {
            if (!cfg.auto_login) {
                content_pane->eval_js("window.__csrLogout && window.__csrLogout(true);");
            } else {
                content_pane->eval_js("window.__csrSetPresence && window.__csrSetPresence('disconnect', false);");
            }
        }
        popup::hide();
        stop_browser_auth_poll();
        close_login_window();
        close_toast_window();
        close_chat_window();
        close_friends_window();
        close_settings_window();
        if (main_hwnd && IsWindow(main_hwnd)) {
            DestroyWindow(main_hwnd);
        }
    }

    static LRESULT CALLBACK main_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        App* app = instance;
        switch (msg) {
        case WM_NCCALCSIZE:
            if (wp == TRUE) {
                if (IsZoomed(hwnd)) {
                    auto* p = reinterpret_cast<NCCALCSIZE_PARAMS*>(lp);
                    HMONITOR mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                    MONITORINFO mi{};
                    mi.cbSize = sizeof(mi);
                    if (GetMonitorInfoW(mon, &mi)) {
                        p->rgrc[0] = mi.rcWork;
                    }
                }
                return 0;
            }
            return 0;

        case WM_NCACTIVATE:
            if (!IsIconic(hwnd)) return TRUE;
            break;

        case WM_NCHITTEST:
            return hit_test_resizable_frame(hwnd, lp);

        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
            double s = get_window_scale(hwnd);
            mmi->ptMinTrackSize.x = scaled_px(960.0, s);
            mmi->ptMinTrackSize.y = scaled_px(640.0, s);
            HMONITOR mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            MONITORINFO mi{};
            mi.cbSize = sizeof(mi);
            if (GetMonitorInfoW(mon, &mi)) {
                mmi->ptMaxPosition.x = mi.rcWork.left - mi.rcMonitor.left;
                mmi->ptMaxPosition.y = mi.rcWork.top - mi.rcMonitor.top;
                mmi->ptMaxSize.x = mi.rcWork.right - mi.rcWork.left;
                mmi->ptMaxSize.y = mi.rcWork.bottom - mi.rcWork.top;
            }
            return 0;
        }

        case WM_DPICHANGED: {
            const auto* suggested = reinterpret_cast<const RECT*>(lp);
            if (suggested) {
                SetWindowPos(
                    hwnd, nullptr,
                    suggested->left, suggested->top,
                    suggested->right - suggested->left,
                    suggested->bottom - suggested->top,
                    SWP_NOZORDER | SWP_NOACTIVATE
                );
            }
            if (app) app->layout_main_children();
            return 0;
        }

        case WM_ERASEBKGND:
            return 1;

        case WM_PAINT:
            paint_steam_frame(hwnd, true, IsZoomed(hwnd) != FALSE);
            return 0;

        case WM_SIZE:
            if (app) {
                popup::hide();
                if (wp != SIZE_MINIMIZED) {
                    app->layout_main_children();
                    if (app->chrome_pane) {
                        bool is_max = (wp == SIZE_MAXIMIZED);
                        app->chrome_pane->eval_js(std::string("window.__setMaximized && window.__setMaximized(") + (is_max ? "true" : "false") + ");");
                    }
                    InvalidateRect(hwnd, nullptr, FALSE);
                }
            }
            return 0;

        case WM_MOVE:
            popup::hide();
            return 0;

        case WM_ACTIVATE:
            if (LOWORD(wp) == WA_INACTIVE &&
                reinterpret_cast<HWND>(lp) != popup::hwnd() &&
                !popup::is_cursor_inside()) {
                popup::hide();
            }
            return 0;

        case WM_APP_TRAY:
            if (app) {
                if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK) {
                    app->restore_and_focus_main();
                } else if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) {
                    POINT pt{};
                    GetCursorPos(&pt);
                    popup::show_tray(hwnd, pt.x, pt.y, get_window_scale(hwnd), app->cfg.lang == "ru");
                }
            }
            return 0;

        case WM_APP_MENU_ACTION:
            if (app && !app->shutting_down.load()) {
                app->handle_menu_action(static_cast<popup::Action>(wp));
            }
            return 0;

        case WM_COPYDATA: {
            if (app && !app->shutting_down.load()) {
                const auto* cds = reinterpret_cast<const COPYDATASTRUCT*>(lp);
                if (cds && cds->dwData == protocol::kCopyDataUriMagic &&
                    cds->lpData && cds->cbData > 0 && cds->cbData <= protocol::kMaxUriBytes) {
                    std::string uri(static_cast<const char*>(cds->lpData), cds->cbData);
                    {
                        std::lock_guard<std::mutex> lk(app->protocol_mu);
                        app->incoming_protocol_uris.push_back(std::move(uri));
                    }
                    PostMessageW(hwnd, WM_APP_PROTOCOL_URI, 0, 0);
                    return TRUE;
                }
            }
            return FALSE;
        }

        case WM_APP_PROTOCOL_URI: {
            if (app && !app->shutting_down.load()) {
                std::vector<std::string> batch;
                {
                    std::lock_guard<std::mutex> lk(app->protocol_mu);
                    batch.swap(app->incoming_protocol_uris);
                }
                for (const auto& uri : batch) {
                    app->handle_protocol_uri(uri);
                }
            }
            return 0;
        }

        case WM_APP_OPEN_LOGIN:
            if (app && !app->shutting_down.load()) {
                app->open_login_window();
            }
            return 0;

        case WM_APP_GAME_EXITED:
            if (app && !app->shutting_down.load()) {
                app->game_running.store(false);
                {
                    std::lock_guard<std::mutex> lk(app->game_proc_mu);
                    if (app->game_proc_handle) {
                        CloseHandle(app->game_proc_handle);
                        app->game_proc_handle = nullptr;
                    }
                    app->game_pid = 0;
                }
                if (app->cfg.local_playtime_seconds != 0) {
                    app->cfg.local_playtime_seconds = 0;
                    app->cfg.save();
                }
                if (app->current_session.has_value() && app->current_session->is_object()) {
                    auto uit = app->current_session->find("user");
                    if (uit != app->current_session->end() && uit->is_object()) {
                        (*uit)["online_status"] = (app->cfg.presence_mode == "online" || app->cfg.presence_mode == "away")
                            ? app->cfg.presence_mode : std::string("offline");
                    }
                }
                app->push_state_to_chrome();
                app->push_state_to_friends();
                app->push_state_to_chat();
                if (app->content_pane) {
                    app->content_pane->eval_js(
                        "window.__csrSetPresence && window.__csrSetPresence(" +
                        js_quote(app->cfg.presence_mode) + ", false);"
                        "window.__csrSyncSession && window.__csrSyncSession();"
                        "window.__csrSyncAchievements && window.__csrSyncAchievements();"
                    );
                }

                if (app->cfg.cloud_sync_enabled && app->session_authenticated()) {
                    app->start_cloud_sync(cloud_sync::SyncMode::PostExit, false);
                }

                if (app->cfg.auto_check_updates && !app->update_check_running.load() &&
                    !app->update_apply_running.load() && !app->install_running.load()) {
                    app->start_check_updates(false);
                }
            }
            return 0;

        case WM_APP_SELFTEST_STEP:
            if (app && !app->shutting_down.load()) {
                app->run_self_test_step(static_cast<int>(wp));
            }
            return 0;

        case WM_APP_VERIFY_PROGRESS:
            if (app && !app->shutting_down.load()) {
                std::optional<verifier::Progress> snap;
                {
                    std::lock_guard<std::mutex> lk(app->verify_mu);
                    snap = app->latest_verify_progress;
                }
                if (snap.has_value()) {
                    std::string js = "window.__applyVerifyProgress && window.__applyVerifyProgress(" +
                                     snap->to_json().dump() + ");";
                    if (app->chrome_pane) app->chrome_pane->eval_js(js);
                    if (app->settings_pane) app->settings_pane->eval_js(js);
                }
            }
            return 0;

        case WM_APP_VERIFY_DONE:
            if (app && !app->shutting_down.load()) {
                std::optional<verifier::Report> rep;
                {
                    std::lock_guard<std::mutex> lk(app->verify_mu);
                    rep = app->latest_verify_report;
                }
                if (rep.has_value()) {
                    std::string js = "window.__applyVerifyReport && window.__applyVerifyReport(" +
                                     rep->to_json().dump() + ");";
                    if (app->chrome_pane) app->chrome_pane->eval_js(js);
                    if (app->settings_pane) app->settings_pane->eval_js(js);
                }
            }
            return 0;

        case WM_APP_SS_UPLOAD_DONE:
            if (app && !app->shutting_down.load()) {
                std::optional<nlohmann::json> res;
                {
                    std::lock_guard<std::mutex> lk(app->ss_upload_mu);
                    res = app->latest_ss_upload_result;
                }
                if (res.has_value() && app->settings_pane) {
                    app->settings_pane->eval_js(
                        "window.__onScreenshotUploadResult && window.__onScreenshotUploadResult(" +
                        res->dump() + ");"
                    );
                }
            }
            return 0;

        case WM_APP_WORKSHOP_PROGRESS:
            if (app && !app->shutting_down.load()) {
                std::optional<workshop_sync::ProgressSnapshot> snap;
                {
                    std::lock_guard<std::mutex> lk(app->ws_prog_mu);
                    snap = app->latest_ws_progress;
                }
                if (snap.has_value() && app->chrome_pane) {
                    app->chrome_pane->eval_js(
                        "window.__applyWorkshopProgress && window.__applyWorkshopProgress(" +
                        snap->to_json().dump() + ");"
                    );
                }
            }
            return 0;

        case WM_APP_UPDATE_CHECK_DONE:
            if (app && !app->shutting_down.load()) {
                std::optional<updater::CheckResult> chk;
                {
                    std::lock_guard<std::mutex> lk(app->update_mu);
                    chk = app->latest_update_check;
                    if (!app->update_apply_running.load() &&
                        app->latest_update_progress.has_value() &&
                        !app->latest_update_progress->active &&
                        !app->latest_update_progress->restart_required) {
                        app->latest_update_progress.reset();
                    }
                }
                if (chk.has_value() && chk->ok && chk->signature_verified) {
                    bool cfg_changed = false;
                    if (chk->manifest.published_at > 0) {
                        const uint64_t pub = static_cast<uint64_t>(chk->manifest.published_at);
                        if (pub > app->cfg.last_manifest_published_at) {
                            app->cfg.last_manifest_published_at = pub;
                            cfg_changed = true;
                        }
                    }
                    if (!chk->has_game_update && chk->manifest.game_build > app->cfg.installed_game_build) {
                        app->cfg.installed_game_build = chk->manifest.game_build;
                        cfg_changed = true;
                    }
                    if (cfg_changed) {
                        app->cfg.save();
                        app->push_state_to_chrome();
                    }
                }
                app->push_update_state();
                if (chk.has_value() && chk->ok && chk->has_any_update()) {
                    const std::string upd_key =
                        std::to_string(chk->manifest.launcher_build) + ":" +
                        std::to_string(chk->manifest.game_build);
                    const bool user_initiated = (wp != 0);
                    const bool newly_discovered = (upd_key != app->last_notified_update_key);
                    if (app->main_shown && (user_initiated || newly_discovered)) {
                        app->last_notified_update_key = upd_key;
                        bool ru = (app->cfg.lang == "ru");
                        ToastItem t;
                        t.kind = "online";
                        t.persona_name = "Reborn Client";
                        t.avatar_url = "/graphics/csgo_app_icon.jpg";
                        t.status = "online";
                        t.line1 = ru ? "Доступно обновление" : "Update available";
                        t.line2 = chk->has_launcher_update
                            ? ("v" + chk->manifest.launcher_version)
                            : chk->manifest.game_version;
                        app->enqueue_toast(std::move(t));
                        if (!user_initiated && app->main_hwnd && GetForegroundWindow() != app->main_hwnd) {
                            FLASHWINFO fi{};
                            fi.cbSize = sizeof(fi);
                            fi.hwnd = app->main_hwnd;
                            fi.dwFlags = FLASHW_TRAY;
                            fi.uCount = 2;
                            fi.dwTimeout = 0;
                            FlashWindowEx(&fi);
                        }
                    }
                } else if (chk.has_value() && chk->ok && !chk->has_any_update()) {
                    app->last_notified_update_key.clear();
                }
            }
            return 0;

        case WM_APP_UPDATE_PROGRESS:
            if (app && !app->shutting_down.load()) {
                app->push_update_state();
            }
            return 0;

        case WM_APP_UPDATE_DONE:
            if (app && !app->shutting_down.load()) {
                std::optional<updater::Progress> pr;
                uint64_t applied_pub = 0;
                {
                    std::lock_guard<std::mutex> lk(app->update_mu);
                    pr = app->latest_update_progress;
                    if (pr.has_value() && pr->stage == "done" && app->latest_update_check.has_value()) {
                        auto& chk = *app->latest_update_check;
                        if (chk.manifest.published_at > 0) {
                            applied_pub = static_cast<uint64_t>(chk.manifest.published_at);
                        }
                        chk.has_game_update = false;
                        chk.pending_game_files.clear();
                        if (!pr->restart_required) {
                            chk.has_launcher_update = false;
                        }
                        chk.total_download_bytes = 0;
                    }
                }
                if (pr.has_value() && pr->stage == "done") {
                    app->last_notified_update_key.clear();
                    bool cfg_changed = false;
                    if (pr->applied_game_build > app->cfg.installed_game_build) {
                        app->cfg.installed_game_build = pr->applied_game_build;
                        cfg_changed = true;
                    }
                    if (applied_pub > app->cfg.last_manifest_published_at) {
                        app->cfg.last_manifest_published_at = applied_pub;
                        cfg_changed = true;
                    }
                    if (cfg_changed) {
                        app->cfg.save();
                    }
                }
                app->push_state_to_chrome();
                app->push_update_state();
            }
            return 0;

        case WM_APP_INSTALL_PROGRESS:
            if (app && !app->shutting_down.load()) {
                app->push_install_state();
            }
            return 0;

        case WM_APP_INSTALL_DONE:
            if (app && !app->shutting_down.load()) {
                std::optional<game_installer::InstallProgress> pr;
                {
                    std::lock_guard<std::mutex> lk(app->install_mu);
                    pr = app->latest_install_progress;
                }
                if (pr.has_value() && pr->stage == "done") {
                    app->last_notified_update_key.clear();
                    bool cfg_changed = false;
                    if (pr->game_build > app->cfg.installed_game_build) {
                        app->cfg.installed_game_build = pr->game_build;
                        cfg_changed = true;
                    }
                    if (pr->published_at > app->cfg.last_game_manifest_published_at) {
                        app->cfg.last_game_manifest_published_at = pr->published_at;
                        cfg_changed = true;
                    }
                    if (cfg_changed) {
                        app->cfg.save();
                    }

                    app->start_check_updates(false);
                    if (app->main_shown) {
                        bool ru = (app->cfg.lang == "ru");
                        ToastItem t;
                        t.kind = "online";
                        t.persona_name = "Counter-Strike: Reborn";
                        t.avatar_url = "/graphics/csgo_app_icon.jpg";
                        t.status = "online";
                        if (pr->files_downloaded == 0) {
                            t.line1 = ru ? "Проверка файлов завершена" : "File verification complete";
                            t.line2 = ru ? "Все файлы игры актуальны" : "All game files are up to date";
                        } else if (pr->files_skipped > 0) {
                            t.line1 = ru ? "Восстановление завершено" : "Game repair complete";
                            t.line2 = ru
                                ? ("Восстановлено файлов: " + std::to_string(pr->files_downloaded))
                                : ("Repaired " + std::to_string(pr->files_downloaded) + " files");
                        } else {
                            t.line1 = ru ? "Загрузка игры завершена" : "Game download complete";
                            t.line2 = ru ? "Готово к запуску" : "Ready to play";
                        }
                        app->enqueue_toast(std::move(t));
                    }
                }
                app->push_state_to_chrome();
                app->push_install_state();
            }
            return 0;

        case WM_APP_CLOUD_SYNC_DONE:
            if (app && !app->shutting_down.load()) {
                const auto done_mode = static_cast<cloud_sync::SyncMode>(wp);
                std::optional<cloud_sync::SyncResult> cres;
                {
                    std::lock_guard<std::mutex> lk(app->cloud_mu);
                    cres = app->latest_cloud_result;
                }
                app->push_state_to_chrome();
                app->push_cloud_state();

                if (app->cloud_launch_after_sync &&
                    done_mode == cloud_sync::SyncMode::StatusOnly &&
                    app->cfg.cloud_sync_enabled &&
                    app->session_authenticated()) {

                    app->start_cloud_sync(cloud_sync::SyncMode::PreLaunch, true);
                    return 0;
                }

                if (cres.has_value()) {
                    if (cres->status == "conflict" && !cres->conflicts.empty()) {

                        app->restore_and_focus_main();
                        if (app->chrome_pane) {
                            app->chrome_pane->eval_js(
                                "window.__showCloudConflict && window.__showCloudConflict(" +
                                cres->to_json().dump() + ");"
                            );
                        }
                    } else if (app->cloud_launch_after_sync) {
                        app->cloud_launch_after_sync = false;
                        if (cres->status == "offline" || cres->status == "error") {
                            bool ru = (app->cfg.lang == "ru");
                            ToastItem t;
                            t.kind = "online";
                            t.persona_name = "CS: Reborn Cloud";
                            t.avatar_url = "/graphics/csgo_app_icon.jpg";
                            t.status = "online";
                            t.line1 = ru ? "Облако недоступно" : "Cloud unavailable";
                            t.line2 = ru ? "Запуск с локальными конфигами" : "Launching with local configs";
                            app->enqueue_toast(std::move(t));
                        }
                        app->launch_game_now_with_pending();
                    }
                } else if (app->cloud_launch_after_sync) {
                    app->cloud_launch_after_sync = false;
                    app->launch_game_now_with_pending();
                }
            }
            return 0;

        case WM_APP_HWID_CHECK_DONE:
            if (app && !app->shutting_down.load()) {
                if (wp == 0) {
                    std::optional<hwid::SubmitResult> hres;
                    {
                        std::lock_guard<std::mutex> lk(app->hwid_mu);
                        hres = std::move(app->latest_bg_hwid_result);
                        app->latest_bg_hwid_result.reset();
                    }
                    if (hres.has_value()) {
                        if (hres->banned) {
                            app->handle_account_banned();
                        } else if (hres->ok) {
                            app->hwid_verified_for_session = true;
                        }
                    }
                } else {
                    std::optional<hwid::SubmitResult> hres;
                    {
                        std::lock_guard<std::mutex> lk(app->hwid_mu);
                        hres = std::move(app->latest_launch_hwid_result);
                        app->latest_launch_hwid_result.reset();
                    }
                    if (hres.has_value() && hres->banned) {
                        app->handle_account_banned();
                        return 0;
                    }
                    if (!app->hwid_launch_pending.load() ||
                        static_cast<uint64_t>(lp) != app->hwid_launch_gen) {
                        return 0;
                    }
                    app->hwid_launch_pending.store(false);
                    std::string launch_cookie = std::move(app->pending_hwid_launch_cookie);
                    app->pending_hwid_launch_cookie.clear();
                    auto launch_extra = std::move(app->pending_hwid_launch_extra_args);
                    app->pending_hwid_launch_extra_args.clear();

                    if (hres.has_value() && hres->unauthorized) {
                        if (!launch_cookie.empty()) {
                            SecureZeroMemory(launch_cookie.data(), launch_cookie.size());
                        }
                        app->sign_out_to_login();
                        return 0;
                    }
                    if (!hres.has_value() || !hres->ok) {
                        if (!launch_cookie.empty()) {
                            SecureZeroMemory(launch_cookie.data(), launch_cookie.size());
                        }
                        const bool ru = (app->cfg.lang == "ru");
                        const wchar_t* err_msg = nullptr;
                        if (hres.has_value() && hres->error == "rate_limit") {
                            err_msg = ru
                                ? L"Слишком много попыток запуска. Подождите немного и попробуйте снова."
                                : L"Too many launch attempts. Please wait a moment and try again.";
                        } else if (hres.has_value() && (hres->error == "invalid_hwid" || hres->http_status == 400)) {
                            err_msg = ru
                                ? L"Не удалось подтвердить запуск игры. Перезапустите клиент и попробуйте снова."
                                : L"Could not verify this device before launch. Restart the client and try again.";
                        } else {
                            err_msg = ru
                                ? L"Не удалось подключиться к серверу для запуска игры. Проверьте интернет-соединение и попробуйте снова."
                                : L"Could not reach the server to start the game. Check your internet connection and try again.";
                        }
                        MessageBoxW(
                            app->main_hwnd,
                            err_msg,
                            L"Counter-Strike: Reborn",
                            MB_OK | MB_ICONWARNING
                        );
                        return 0;
                    }
                    app->hwid_verified_for_session = true;
                    app->do_launch_game_with_cookie(launch_cookie, launch_extra);
                    if (!launch_cookie.empty()) {
                        SecureZeroMemory(launch_cookie.data(), launch_cookie.size());
                    }
                }
            }
            return 0;

        case WM_TIMER:
            if (app && wp == kPollTimerId && !app->shutting_down.load()) {
                if (app->content_pane && app->content_pane->is_ready()) {
                    app->content_pane->eval_js("window.__csrSyncSession && window.__csrSyncSession();");
                    app->ach_poll_ticks++;
                    const int ach_mod = app->game_running.load() ? 6 : 30;
                    if (app->session_authenticated() && (app->ach_poll_ticks % ach_mod) == 0) {
                        app->content_pane->eval_js(
                            "window.__csrSyncAchievements && window.__csrSyncAchievements();"
                        );
                    }
                }
            } else if (app && wp == kAuthPollTimerId && !app->shutting_down.load()) {
                if (!app->pending_browser_auth_code.empty() &&
                    !app->pending_auth_poll_secret.empty() &&
                    app->content_pane && app->content_pane->is_ready()) {
                    app->content_pane->eval_js(
                        "window.__csrPollBrowserAuth && window.__csrPollBrowserAuth(" +
                        js_quote(app->pending_browser_auth_code) + ", " +
                        js_quote(app->pending_auth_poll_secret) + ");"
                    );
                }
            } else if (app && wp == kBootAuthTimerId && !app->shutting_down.load()) {
                KillTimer(hwnd, kBootAuthTimerId);
                if (app->awaiting_initial_auth) {
                    app->awaiting_initial_auth = false;
                    app->open_login_window();
                }
            } else if (app && wp == kAutoUpdateTimerId && !app->shutting_down.load()) {

                SetTimer(hwnd, kAutoUpdateTimerId, kAutoUpdatePollIntervalMs, nullptr);
                if (app->cfg.auto_check_updates &&
                    !app->update_check_running.load() &&
                    !app->update_apply_running.load() &&
                    !app->install_running.load() &&
                    !app->game_running.load()) {
                    app->start_check_updates(false);
                }
            }
            return 0;

        case WM_CLOSE:
            if (app && !app->shutting_down.load()) {
                app->hide_to_tray();
            } else {
                DestroyWindow(hwnd);
            }
            return 0;

        case WM_ENDSESSION:
            if (wp && app) app->request_quit();
            return 0;

        case WM_DESTROY:
            KillTimer(hwnd, kPollTimerId);
            KillTimer(hwnd, kBootAuthTimerId);
            KillTimer(hwnd, kAuthPollTimerId);
            KillTimer(hwnd, kAutoUpdateTimerId);
            if (app) {
                app->join_all_bg_threads_on_shutdown();
                app->workshop_mgr.shutdown();
                app->join_verify_thread_on_shutdown();
                app->remove_tray_icon();
                popup::destroy();
                app->stop_browser_auth_poll();
                app->close_login_window();
                app->close_toast_window();
                app->close_chat_window();
                app->close_friends_window();
                app->close_settings_window();
                if (app->content_pane) {
                    app->content_pane->close();
                    app->content_pane.reset();
                }
                if (app->chrome_pane) {
                    app->chrome_pane->close();
                    app->chrome_pane.reset();
                }
                app->main_hwnd = nullptr;
            }
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    static LRESULT CALLBACK friends_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        App* app = instance;
        switch (msg) {
        case WM_NCCALCSIZE:
            return 0;
        case WM_NCACTIVATE:
            if (!IsIconic(hwnd)) return TRUE;
            break;
        case WM_NCHITTEST:
            return hit_test_resizable_frame(hwnd, lp);
        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
            double s = get_window_scale(hwnd);
            mmi->ptMinTrackSize.x = scaled_px(260.0, s);
            mmi->ptMinTrackSize.y = scaled_px(380.0, s);
            return 0;
        }
        case WM_DPICHANGED: {
            const auto* suggested = reinterpret_cast<const RECT*>(lp);
            if (suggested) {
                SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                             suggested->right - suggested->left, suggested->bottom - suggested->top,
                             SWP_NOZORDER | SWP_NOACTIVATE);
            }
            if (app) app->layout_friends_child();
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT:
            paint_steam_frame(hwnd, false, false);
            return 0;
        case WM_SIZE:
            if (app) {
                popup::hide();
                app->layout_friends_child();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_MOVE:
            popup::hide();
            return 0;
        case WM_ACTIVATE:
            if (LOWORD(wp) == WA_INACTIVE &&
                reinterpret_cast<HWND>(lp) != popup::hwnd() &&
                !popup::is_cursor_inside()) {
                popup::hide();
            }
            return 0;
        case WM_CLOSE:
            if (app) app->close_friends_window();
            else DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            if (app && app->friends_hwnd == hwnd) {
                if (app->friends_pane) {
                    app->friends_pane->close();
                    app->friends_pane.reset();
                }
                app->friends_hwnd = nullptr;
                app->friends_host_hwnd = nullptr;
            }
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    static LRESULT CALLBACK settings_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        App* app = instance;
        switch (msg) {
        case WM_NCCALCSIZE:
            return 0;
        case WM_NCACTIVATE:
            if (!IsIconic(hwnd)) return TRUE;
            break;
        case WM_DPICHANGED: {
            const auto* suggested = reinterpret_cast<const RECT*>(lp);
            if (suggested) {
                SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                             suggested->right - suggested->left, suggested->bottom - suggested->top,
                             SWP_NOZORDER | SWP_NOACTIVATE);
            }
            if (app) app->layout_settings_child();
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT:
            paint_steam_frame(hwnd, false, false);
            return 0;
        case WM_SIZE:
            if (app) {
                app->layout_settings_child();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_CLOSE:
            if (app) app->close_settings_window();
            else DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            if (app && app->settings_hwnd == hwnd) {
                if (app->settings_pane) {
                    app->settings_pane->close();
                    app->settings_pane.reset();
                }
                app->settings_hwnd = nullptr;
                app->settings_host_hwnd = nullptr;
            }
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    static LRESULT CALLBACK chat_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        App* app = instance;
        switch (msg) {
        case WM_NCCALCSIZE:
            return 0;
        case WM_NCACTIVATE:
            if (!IsIconic(hwnd)) return TRUE;
            break;
        case WM_NCHITTEST:
            return hit_test_resizable_frame(hwnd, lp);
        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
            double s = get_window_scale(hwnd);
            mmi->ptMinTrackSize.x = scaled_px(360.0, s);
            mmi->ptMinTrackSize.y = scaled_px(300.0, s);
            return 0;
        }
        case WM_DPICHANGED: {
            const auto* suggested = reinterpret_cast<const RECT*>(lp);
            if (suggested) {
                SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                             suggested->right - suggested->left, suggested->bottom - suggested->top,
                             SWP_NOZORDER | SWP_NOACTIVATE);
            }
            if (app) app->layout_chat_child();
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT:
            paint_steam_frame(hwnd, true, false);
            return 0;
        case WM_SIZE:
            if (app) {
                app->layout_chat_child();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_CLOSE:
            if (app) app->close_chat_window();
            else DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            if (app && app->chat_hwnd == hwnd) {
                if (app->chat_pane) {
                    app->chat_pane->close();
                    app->chat_pane.reset();
                }
                app->chat_hwnd = nullptr;
                app->chat_host_hwnd = nullptr;
                app->active_chat_sid.clear();
            }
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    static LRESULT CALLBACK toast_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        App* app = instance;
        switch (msg) {
        case WM_MOUSEACTIVATE:
            return MA_NOACTIVATE;
        case WM_NCCALCSIZE:
            return 0;
        case WM_ERASEBKGND:
            return 1;
        case WM_TIMER:
            if (app && wp == kToastTimerId) {
                app->tick_toast_animation();
            }
            return 0;
        case WM_DESTROY:
            KillTimer(hwnd, kToastTimerId);
            if (app && app->toast_hwnd == hwnd) {
                app->toast_pane_ready = false;
                if (app->toast_pane) {
                    app->toast_pane->close();
                    app->toast_pane.reset();
                }
                app->toast_hwnd = nullptr;
                app->toast_host_hwnd = nullptr;
            }
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }

    static LRESULT CALLBACK login_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
        App* app = instance;
        switch (msg) {
        case WM_NCCALCSIZE:
            return 0;
        case WM_NCACTIVATE:
            if (!IsIconic(hwnd)) return TRUE;
            break;
        case WM_DPICHANGED: {
            const auto* suggested = reinterpret_cast<const RECT*>(lp);
            if (suggested) {
                SetWindowPos(hwnd, nullptr, suggested->left, suggested->top,
                             suggested->right - suggested->left, suggested->bottom - suggested->top,
                             SWP_NOZORDER | SWP_NOACTIVATE);
            }
            if (app) app->layout_login_child();
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT:
            paint_steam_frame(hwnd, true, false);
            return 0;
        case WM_SIZE:
            if (app) {
                app->layout_login_child();
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        case WM_COPYDATA: {
            if (app && !app->shutting_down.load()) {
                const auto* cds = reinterpret_cast<const COPYDATASTRUCT*>(lp);
                if (cds && cds->dwData == protocol::kCopyDataUriMagic &&
                    cds->lpData && cds->cbData > 0 && cds->cbData <= protocol::kMaxUriBytes) {
                    std::string uri(static_cast<const char*>(cds->lpData), cds->cbData);
                    if (app->main_hwnd && IsWindow(app->main_hwnd)) {
                        {
                            std::lock_guard<std::mutex> lk(app->protocol_mu);
                            app->incoming_protocol_uris.push_back(std::move(uri));
                        }
                        PostMessageW(app->main_hwnd, WM_APP_PROTOCOL_URI, 0, 0);
                    } else {
                        app->pending_protocol_uri = std::move(uri);
                    }
                    return TRUE;
                }
            }
            return FALSE;
        }
        case WM_CLOSE:
            if (app) {
                app->stop_browser_auth_poll();
                if (!app->main_shown) app->request_quit();
                else app->close_login_window();
            } else {
                DestroyWindow(hwnd);
            }
            return 0;
        case WM_DESTROY:
            if (app && app->login_hwnd == hwnd) {
                if (app->login_pane) {
                    app->login_pane->close();
                    app->login_pane.reset();
                }
                app->login_hwnd = nullptr;
                app->login_host_hwnd = nullptr;
            }
            return 0;
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
};

App* App::instance = nullptr;

}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    OleInitialize(nullptr);
    INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);

    int rc = 0;
    {
        App app;
        rc = app.run(hInstance);
    }

    OleUninitialize();
    return rc;
}
