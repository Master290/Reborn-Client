#include "popup_menu.hpp"
#include "protocol.hpp"
#include "utf.hpp"
#include <dwmapi.h>
#include <algorithm>
#include <cmath>
#include <vector>

namespace popup {

namespace {

struct MenuItem {
    std::optional<std::wstring> label;
    std::optional<Action> action;
    bool check_indent = false;
    bool checked = false;
};

struct State {
    HWND hwnd = nullptr;
    bool visible = false;
    bool is_tray_mode = false;
    std::string menu_name;
    bool is_supernav = false;
    std::vector<MenuItem> items;
    std::vector<RECT> item_rects;
    std::optional<size_t> hovered;
    double scale = 1.0;
    int width = 180;
    int height = 40;
    std::function<void(Action)> on_select;
    bool class_registered = false;
};

State g_state;

constexpr wchar_t kPopupClass[] = L"CSRebornSteam2018PopupMenu";

HFONT create_steam_font(int height) {
    return CreateFontW(
        height, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, 0, L"Arial"
    );
}

MenuItem make_sep() {
    return MenuItem{std::nullopt, std::nullopt, false, false};
}

MenuItem make_item(const char* utf8, Action act) {
    return MenuItem{utf::to_wide(utf8), act, false, false};
}

MenuItem make_item(const std::string& utf8, Action act) {
    return MenuItem{utf::to_wide(utf8), act, false, false};
}

MenuItem make_check_item(const char* utf8, Action act, bool checked) {
    return MenuItem{utf::to_wide(utf8), act, true, checked};
}

bool build_entries(
    std::string_view name,
    bool ru,
    bool authenticated,
    bool is_admin,
    int online_friends,
    std::string_view presence_mode,
    bool game_running,
    bool& out_is_supernav,
    std::vector<MenuItem>& out_items
) {
    out_items.clear();
    out_is_supernav = false;

    if (name == "steam") {
        out_items = {
            make_item(ru ? "Настройки..." : "Settings...", Action::OpenSettings),
            make_item(ru ? "Проверить наличие обновлений..." : "Check for Reborn Client Updates...", Action::CheckUpdates),
            make_item(ru ? "Проверить файлы клиента..." : "Verify Client Integrity...", Action::CheckFiles),
            make_sep(),
            make_item(ru ? "Перезагрузить веб-страницу" : "Reload Web Page", Action::ReloadWeb),
            make_item(ru ? "Открыть сайт в браузере" : "Open Site in Browser", Action::OpenExternalBrowser),
            make_sep(),
            make_item(ru ? "Сменить аккаунт..." : "Change Account...", Action::LogoutAccount),
            make_item(ru ? "Выход" : "Exit", Action::Quit),
        };
        return true;
    }
    if (name == "view") {
        out_items = {
            make_item(ru ? "Библиотека игр" : "Games Library", Action::NavLibrary),
            make_item(ru ? "Загрузки" : "Downloads", Action::NavDownloads),
            make_sep(),
            make_item(ru ? "Магазин" : "Store", Action::NavStore),
            make_item(ru ? "Центр сообщества" : "Community Hub", Action::NavCommunity),
            make_item(ru ? "Торговая площадка" : "Community Market", Action::NavMarket),
            make_item(ru ? "Мастерская" : "Workshop", Action::NavWorkshop),
            make_sep(),
            make_item(ru ? "Инвентарь" : "Inventory", Action::NavInventory),
            make_item(ru ? "Друзья" : "Friends", Action::OpenFriends),
            make_item(ru ? "Скриншоты" : "Screenshots", Action::OpenScreenshots),
        };
        return true;
    }
    if (name == "friends") {
        std::string list_lbl;
        if (authenticated) {
            list_lbl = ru
                ? ("Список друзей (" + std::to_string(std::max(0, online_friends)) + " в сети)")
                : ("Friends List (" + std::to_string(std::max(0, online_friends)) + " online)");
        } else {
            list_lbl = ru ? "Список друзей..." : "View Friends List...";
        }
        out_items = {
            make_item(list_lbl, Action::OpenFriends),
            make_sep(),
            make_item(ru ? "Добавить друга..." : "Add a Friend...", Action::NavFriendsWeb),
            make_item(ru ? "Сменить аватар или имя..." : "Change Profile Name / Avatar...", Action::NavProfileEdit),
        };
        if (authenticated) {
            std::string_view mode = presence_mode.empty() ? std::string_view("online") : presence_mode;
            out_items.push_back(make_sep());
            out_items.push_back(make_check_item(ru ? "В сети" : "Online", Action::SetStatusOnline, mode == "online"));
            out_items.push_back(make_check_item(ru ? "Нет на месте" : "Away", Action::SetStatusAway, mode == "away"));
            out_items.push_back(make_check_item(ru ? "Невидимка" : "Invisible", Action::SetStatusInvisible, mode == "invisible"));
            out_items.push_back(make_check_item(ru ? "Не в сети" : "Offline", Action::SetStatusOffline, mode == "offline"));
        }
        return true;
    }
    if (name == "games") {
        out_items = {
            make_item(ru ? "Запустить Counter-Strike: Global Offensive" : "Play Counter-Strike: Global Offensive", Action::LaunchGame),
            make_sep(),
            make_item(ru ? "Свойства..." : "Properties...", Action::OpenProperties),
            make_item(ru ? "Проверить целостность файлов..." : "Verify Integrity of Game Files...", Action::CheckFiles),
            make_item(ru ? "Просмотреть локальные файлы" : "Browse Local Files", Action::OpenGameFolder),
        };
        return true;
    }
    if (name == "help") {
        out_items = {
            make_item(ru ? "О Reborn Client" : "About Reborn Client", Action::ShowAbout),
            make_item(ru ? "Открыть сайт проекта" : "Open Project Website", Action::OpenExternalBrowser),
        };
        return true;
    }
    if (name == "account") {
        out_items = {
            make_item(ru ? "Просмотреть профиль" : "View profile", Action::NavProfile),
            make_item(ru ? "Инвентарь" : "Inventory", Action::NavInventory),
            make_item(ru ? "Значки" : "Badges", Action::NavBadges),
            make_item(ru ? "Кошелёк и транзакции" : "Wallet & Transactions", Action::NavWallet),
            make_sep(),
        };
        if (is_admin) {
            out_items.push_back(make_item(ru ? "Админ-панель" : "Admin Panel", Action::NavAdmin));
            out_items.push_back(make_sep());
        }
        out_items.push_back(make_item("Language: English", Action::SetSiteLangEn));
        out_items.push_back(make_item("Язык: Русский", Action::SetSiteLangRu));
        out_items.push_back(make_sep());
        out_items.push_back(make_item(ru ? "Выйти из аккаунта..." : "Sign Out...", Action::LogoutAccount));
        return true;
    }
    if (name == "tray") {
        out_items = {
            make_item(ru ? "Открыть Reborn Client" : "Open Reborn Client", Action::NavLibrary),
            make_sep(),
            make_item(ru ? "Библиотека" : "Library", Action::NavLibrary),
            make_item(ru ? "Магазин" : "Store", Action::NavStore),
            make_item(ru ? "Сообщество" : "Community", Action::NavCommunity),
            make_item(ru ? "Друзья" : "Friends", Action::OpenFriends),
            make_sep(),
            make_item(ru ? "Настройки..." : "Settings...", Action::OpenSettings),
            make_sep(),
            make_item(ru ? "Выход" : "Exit", Action::Quit),
        };
        return true;
    }
    if (name == "super_store") {
        out_is_supernav = true;
        out_items = {
            make_item(ru ? "ПОПУЛЯРНОЕ" : "FEATURED", Action::NavStore),
            make_item(ru ? "КОШЕЛЁК" : "WALLET", Action::NavWallet),
        };
        return true;
    }
    if (name == "super_library") {
        out_is_supernav = true;
        out_items = {
            make_item(ru ? "ИГРЫ" : "GAMES", Action::NavLibrary),
            make_item(ru ? "ЗАГРУЗКИ" : "DOWNLOADS", Action::NavDownloads),
        };
        return true;
    }
    if (name == "super_community") {
        out_is_supernav = true;
        out_items = {
            make_item(ru ? "ГЛАВНАЯ" : "HOME", Action::NavCommunity),
            make_item(ru ? "ОБСУЖДЕНИЯ" : "DISCUSSIONS", Action::NavDiscussions),
            make_item(ru ? "МАСТЕРСКАЯ" : "WORKSHOP", Action::NavWorkshop),
            make_item(ru ? "ТОРГОВАЯ ПЛОЩАДКА" : "MARKET", Action::NavMarket),
        };
        return true;
    }
    if (name == "super_profile") {
        if (!authenticated) return false;
        out_is_supernav = true;
        out_items = {
            make_item(ru ? "ПРОФИЛЬ" : "PROFILE", Action::NavProfile),
            make_item(ru ? "ДРУЗЬЯ" : "FRIENDS", Action::NavFriendsWeb),
            make_item(ru ? "ИНВЕНТАРЬ" : "INVENTORY", Action::NavInventory),
            make_item(ru ? "ЗНАЧКИ" : "BADGES", Action::NavBadges),
        };
        return true;
    }
    return false;
}

void paint_to_dc(HDC hdc) {
    int w = std::max(1, g_state.width);
    int h = std::max(1, g_state.height);

    HDC mem_dc = CreateCompatibleDC(hdc);
    if (!mem_dc) return;
    HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
    if (!bmp) {
        DeleteDC(mem_dc);
        return;
    }
    HGDIOBJ old_bmp = SelectObject(mem_dc, bmp);

    COLORREF border_col = g_state.is_supernav ? RGB(26, 31, 40) : RGB(18, 26, 42);
    HBRUSH border_br = CreateSolidBrush(border_col);
    RECT full_rc{0, 0, w, h};
    FillRect(mem_dc, &full_rc, border_br);
    DeleteObject(border_br);

    int grad_h = std::max(1, static_cast<int>(140.0 * g_state.scale));
    int r0 = g_state.is_supernav ? 57 : 56;
    int g0 = g_state.is_supernav ? 62 : 60;
    int b0 = g_state.is_supernav ? 70 : 68;
    int r1 = 41, g1 = 45, b1 = 51;
    for (int row = 1; row < h - 1; ++row) {
        float t = static_cast<float>(std::min(row - 1, grad_h)) / static_cast<float>(grad_h);
        BYTE r = static_cast<BYTE>(r0 + (r1 - r0) * t);
        BYTE g = static_cast<BYTE>(g0 + (g1 - g0) * t);
        BYTE b = static_cast<BYTE>(b0 + (b1 - b0) * t);
        HBRUSH br = CreateSolidBrush(RGB(r, g, b));
        RECT strip{1, row, w - 1, row + 1};
        FillRect(mem_dc, &strip, br);
        DeleteObject(br);
    }

    int font_h = -static_cast<int>(std::lround((g_state.is_supernav ? 14.0 : 13.0) * g_state.scale));
    HFONT font = create_steam_font(font_h);
    HGDIOBJ old_font = SelectObject(mem_dc, font);
    SetBkMode(mem_dc, TRANSPARENT);

    int pad_x = static_cast<int>(std::lround(14.0 * g_state.scale));
    int check_gutter = static_cast<int>(std::lround(20.0 * g_state.scale));
    HBRUSH focus_br = CreateSolidBrush(RGB(46, 66, 91));
    HBRUSH div_br = CreateSolidBrush(g_state.is_supernav ? RGB(66, 72, 80) : RGB(76, 84, 93));

    for (size_t i = 0; i < g_state.items.size() && i < g_state.item_rects.size(); ++i) {
        const auto& it = g_state.items[i];
        const RECT& rc = g_state.item_rects[i];
        if (it.label.has_value()) {
            bool is_hov = g_state.hovered.has_value() && *g_state.hovered == i;
            if (is_hov) {
                if (!g_state.is_supernav) {
                    FillRect(mem_dc, &rc, focus_br);
                }
                SetTextColor(mem_dc, RGB(255, 255, 255));
            } else {
                SetTextColor(mem_dc, RGB(168, 172, 179));
            }
            if (it.checked) {
                int cy = (rc.top + rc.bottom) / 2;
                int cx = rc.left + pad_x + static_cast<int>(std::lround(1.0 * g_state.scale));
                int pen_w = std::max(1, static_cast<int>(std::lround(1.8 * g_state.scale)));
                HPEN chk_pen = CreatePen(PS_SOLID, pen_w, is_hov ? RGB(255, 255, 255) : RGB(214, 220, 230));
                HGDIOBJ old_pen = SelectObject(mem_dc, chk_pen);
                POINT pts[3] = {
                    { cx, cy },
                    { cx + static_cast<int>(std::lround(3.5 * g_state.scale)), cy + static_cast<int>(std::lround(3.5 * g_state.scale)) },
                    { cx + static_cast<int>(std::lround(10.0 * g_state.scale)), cy - static_cast<int>(std::lround(3.5 * g_state.scale)) },
                };
                Polyline(mem_dc, pts, 3);
                SelectObject(mem_dc, old_pen);
                DeleteObject(chk_pen);
            }
            RECT trc = rc;
            trc.left += pad_x + (it.check_indent ? check_gutter : 0);
            trc.right -= pad_x / 2;
            DrawTextW(
                mem_dc,
                it.label->c_str(),
                static_cast<int>(it.label->size()),
                &trc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE
            );
        } else {
            int mid = (rc.top + rc.bottom) / 2;
            RECT s_rc{pad_x / 2, mid, w - pad_x / 2, mid + 1};
            FillRect(mem_dc, &s_rc, div_br);
        }
    }

    DeleteObject(focus_br);
    DeleteObject(div_br);
    SelectObject(mem_dc, old_font);
    DeleteObject(font);

    BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);
    SelectObject(mem_dc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mem_dc);
}

std::pair<std::optional<size_t>, std::optional<Action>> hit_test(int y) {
    for (size_t i = 0; i < g_state.items.size() && i < g_state.item_rects.size(); ++i) {
        if (g_state.items[i].action.has_value() && y >= g_state.item_rects[i].top && y < g_state.item_rects[i].bottom) {
            return {i, g_state.items[i].action};
        }
    }
    return {std::nullopt, std::nullopt};
}

LRESULT CALLBACK popup_wnd_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    switch (msg) {
    case WM_MOUSEACTIVATE:

        return MA_NOACTIVATE;

    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT: {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hwnd, &ps);
        if (hdc) paint_to_dc(hdc);
        EndPaint(hwnd, &ps);
        return 0;
    }

    case WM_PRINTCLIENT:
        if (wparam) {
            paint_to_dc(reinterpret_cast<HDC>(wparam));
        }
        return 0;

    case WM_MOUSEMOVE: {
        int y = static_cast<short>(HIWORD(lparam));
        TRACKMOUSEEVENT tme{sizeof(TRACKMOUSEEVENT), TME_LEAVE, hwnd, 0};
        TrackMouseEvent(&tme);
        auto [new_hov, _] = hit_test(y);
        if (g_state.hovered != new_hov) {
            g_state.hovered = new_hov;
            InvalidateRect(hwnd, nullptr, FALSE);
            UpdateWindow(hwnd);
        }
        return 0;
    }

    case WM_MOUSELEAVE:
        if (g_state.visible && g_state.hovered.has_value()) {
            g_state.hovered = std::nullopt;
            InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;

    case WM_LBUTTONDOWN: {

        int y = static_cast<short>(HIWORD(lparam));
        auto [_, act] = hit_test(y);
        hide();
        if (act.has_value() && g_state.on_select) {
            g_state.on_select(*act);
        }
        return 0;
    }

    case WM_LBUTTONUP:
        return 0;

    case WM_ACTIVATE:
        if (LOWORD(wparam) == WA_INACTIVE && g_state.is_tray_mode && g_state.visible) {
            hide();
        }
        return 0;

    case WM_KEYDOWN:
        if (wparam == VK_ESCAPE && g_state.visible) {
            hide();
            return 0;
        }
        break;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

HWND ensure_hwnd(HWND owner_hwnd) {
    if (!g_state.class_registered) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.style = CS_HREDRAW | CS_VREDRAW | CS_DROPSHADOW;
        wc.lpfnWndProc = popup_wnd_proc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = nullptr;
        wc.lpszClassName = kPopupClass;
        RegisterClassExW(&wc);
        g_state.class_registered = true;
    }
    if (g_state.hwnd && IsWindow(g_state.hwnd)) {
        return g_state.hwnd;
    }
    g_state.hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        kPopupClass,
        nullptr,
        WS_POPUP | WS_CLIPSIBLINGS,
        0, 0, 160, 40,
        owner_hwnd,
        nullptr,
        GetModuleHandleW(nullptr),
        nullptr
    );
    if (g_state.hwnd) {
        style_window(g_state.hwnd);
    }
    return g_state.hwnd;
}

void layout_and_show(
    HWND owner_hwnd,
    std::string_view menu_name,
    bool is_supernav,
    std::vector<MenuItem> items,
    POINT screen_pt,
    bool align_right,
    bool align_bottom,
    double scale,
    bool tray_mode
) {
    HWND popup_hwnd = ensure_hwnd(owner_hwnd);
    if (!popup_hwnd) return;

    double s = std::max(1.0, scale);
    int font_h = -static_cast<int>(std::lround((is_supernav ? 14.0 : 13.0) * s));
    int pad_x = static_cast<int>(std::lround(14.0 * s));
    int pad_top = static_cast<int>(std::lround(5.0 * s));
    int row_h = static_cast<int>(std::lround((is_supernav ? 24.0 : 24.0) * s));
    int sep_h = static_cast<int>(std::lround(9.0 * s));
    int min_w = static_cast<int>(std::lround((is_supernav ? 145.0 : 185.0) * s));

    int max_text_w = 0;
    int check_gutter = static_cast<int>(std::lround(20.0 * s));
    if (HDC hdc = GetDC(popup_hwnd)) {
        HFONT font = create_steam_font(font_h);
        HGDIOBJ old = SelectObject(hdc, font);
        for (const auto& it : items) {
            if (it.label.has_value()) {
                SIZE sz{};
                GetTextExtentPoint32W(hdc, it.label->c_str(), static_cast<int>(it.label->size()), &sz);
                int row_w = sz.cx + (it.check_indent ? check_gutter : 0);
                if (row_w > max_text_w) max_text_w = row_w;
            }
        }
        SelectObject(hdc, old);
        DeleteObject(font);
        ReleaseDC(popup_hwnd, hdc);
    }

    int width = std::max(min_w, max_text_w + pad_x * 2 + static_cast<int>(12.0 * s));
    int y = pad_top;
    std::vector<RECT> rects;
    rects.reserve(items.size());
    for (const auto& it : items) {
        int h = it.label.has_value() ? row_h : sep_h;
        rects.push_back(RECT{2, y, width - 2, y + h});
        y += h;
    }
    int height = y + pad_top;

    if (align_right) screen_pt.x -= width;
    if (align_bottom) screen_pt.y -= height;

    HMONITOR mon = MonitorFromPoint(screen_pt, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    if (GetMonitorInfoW(mon, &mi)) {
        if (screen_pt.x + width > mi.rcWork.right) screen_pt.x = mi.rcWork.right - width;
        if (screen_pt.x < mi.rcWork.left) screen_pt.x = mi.rcWork.left;
        if (screen_pt.y + height > mi.rcWork.bottom) screen_pt.y = mi.rcWork.bottom - height;
        if (screen_pt.y < mi.rcWork.top) screen_pt.y = mi.rcWork.top;
    }

    g_state.visible = true;
    g_state.is_tray_mode = tray_mode;
    g_state.menu_name = std::string(menu_name);
    g_state.is_supernav = is_supernav;
    g_state.items = std::move(items);
    g_state.item_rects = std::move(rects);
    g_state.hovered = std::nullopt;
    g_state.scale = s;
    g_state.width = width;
    g_state.height = height;

    LONG_PTR ex = GetWindowLongPtrW(popup_hwnd, GWL_EXSTYLE);
    if (tray_mode) {
        ex &= ~static_cast<LONG_PTR>(WS_EX_NOACTIVATE);
    } else {
        ex |= static_cast<LONG_PTR>(WS_EX_NOACTIVATE);
    }
    SetWindowLongPtrW(popup_hwnd, GWL_EXSTYLE, ex);

    UINT flags = SWP_SHOWWINDOW | (tray_mode ? 0u : SWP_NOACTIVATE);
    SetWindowPos(popup_hwnd, HWND_TOPMOST, screen_pt.x, screen_pt.y, width, height, flags);
    if (tray_mode) {
        SetForegroundWindow(popup_hwnd);
    }
    InvalidateRect(popup_hwnd, nullptr, FALSE);
    UpdateWindow(popup_hwnd);
}

}

void style_window(HWND hwnd) {
    if (!hwnd) return;

    BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd, 20, &dark, sizeof(dark));

    DWORD corner = 1;
    DwmSetWindowAttribute(hwnd, 33, &corner, sizeof(corner));

    COLORREF border_col = RGB(23, 51, 77);
    DwmSetWindowAttribute(hwnd, 34, &border_col, sizeof(border_col));
}

HANDLE lock_single_instance(std::string_view forward_uri, bool wait_for_release) {
    constexpr wchar_t kMutexName[] = L"Local\\CSRebornSteam2018LauncherSingleInstance";
    HANDLE h = nullptr;
    const int max_attempts = wait_for_release ? 30 : 1;
    for (int attempt = 0; attempt < max_attempts; ++attempt) {
        h = CreateMutexW(nullptr, FALSE, kMutexName);
        if (!h) return nullptr;
        if (GetLastError() != ERROR_ALREADY_EXISTS) {
            return h;
        }
        if (attempt + 1 < max_attempts) {
            CloseHandle(h);
            h = nullptr;
            Sleep(100);
        }
    }
    if (h) {
        HWND main_w = FindWindowW(L"CSRebornSteam2018MainWnd", nullptr);
        HWND login_w = FindWindowW(L"CSRebornSteam2018LoginWnd", nullptr);
        HWND target = main_w ? main_w : login_w;
        bool forwarded = false;
        if (target && !forward_uri.empty()) {
            forwarded = protocol::send_uri_ipc(target, forward_uri);
        }

        if (!forwarded) {
            HWND focus_w = (main_w && IsWindowVisible(main_w)) ? main_w : (login_w ? login_w : main_w);
            if (focus_w) {
                if (!IsWindowVisible(focus_w)) ShowWindow(focus_w, SW_SHOW);
                if (IsIconic(focus_w)) ShowWindow(focus_w, SW_RESTORE);
                SetForegroundWindow(focus_w);
            }
        }
        CloseHandle(h);
        return nullptr;
    }
    return nullptr;
}

void init(HWND owner_hwnd, std::function<void(Action)> on_select) {
    g_state.on_select = std::move(on_select);
    ensure_hwnd(owner_hwnd);
}

void show_client(
    HWND owner_hwnd,
    HWND anchor_hwnd,
    std::string_view menu_name,
    int client_x,
    int client_y,
    bool align_right,
    double scale,
    bool ru,
    bool authenticated,
    bool is_admin,
    bool toggle_if_same,
    int online_friends,
    std::string_view presence_mode,
    bool game_running
) {
    if (toggle_if_same && g_state.visible && g_state.menu_name == menu_name) {
        hide();
        return;
    }

    bool is_supernav = false;
    std::vector<MenuItem> items;
    if (!build_entries(menu_name, ru, authenticated, is_admin, online_friends, presence_mode, game_running, is_supernav, items)) {
        hide();
        return;
    }

    POINT pt{client_x, client_y};
    ClientToScreen(anchor_hwnd ? anchor_hwnd : owner_hwnd, &pt);
    layout_and_show(owner_hwnd, menu_name, is_supernav, std::move(items), pt, align_right, false, scale, false);
}

void show_friends_status(
    HWND owner_hwnd,
    HWND anchor_hwnd,
    int client_x,
    int client_y,
    double scale,
    bool ru,
    std::string_view presence_mode
) {
    if (g_state.visible && g_state.menu_name == "friends_status") {
        hide();
        return;
    }
    std::string_view mode = presence_mode.empty() ? std::string_view("online") : presence_mode;
    std::vector<MenuItem> items = {
        make_check_item(ru ? "В сети" : "Online", Action::SetStatusOnline, mode == "online"),
        make_check_item(ru ? "Нет на месте" : "Away", Action::SetStatusAway, mode == "away"),
        make_check_item(ru ? "Невидимка" : "Invisible", Action::SetStatusInvisible, mode == "invisible"),
        make_check_item(ru ? "Не в сети" : "Offline", Action::SetStatusOffline, mode == "offline"),
    };
    POINT pt{client_x, client_y};
    ClientToScreen(anchor_hwnd ? anchor_hwnd : owner_hwnd, &pt);
    layout_and_show(owner_hwnd, "friends_status", false, std::move(items), pt, false, false, scale, false);
}

void show_tray(HWND owner_hwnd, int screen_x, int screen_y, double scale, bool ru) {
    bool is_supernav = false;
    std::vector<MenuItem> items;
    if (!build_entries("tray", ru, true, false, 0, "online", false, is_supernav, items)) return;
    POINT pt{screen_x, screen_y};
    layout_and_show(owner_hwnd, "tray", false, std::move(items), pt, false, true, scale, true);
}

void show_friend_context(
    HWND owner_hwnd,
    HWND anchor_hwnd,
    int client_x,
    int client_y,
    double scale,
    bool ru
) {
    std::vector<MenuItem> items = {
        make_item(ru ? "Отправить сообщение..." : "Send Message...", Action::FriendSendMessage),
        make_sep(),
        make_item(ru ? "Открыть профиль" : "View Profile", Action::FriendViewProfile),
    };
    POINT pt{client_x, client_y};
    ClientToScreen(anchor_hwnd ? anchor_hwnd : owner_hwnd, &pt);
    layout_and_show(owner_hwnd, "friend_ctx", false, std::move(items), pt, false, false, scale, false);
}

void show_web_context(
    HWND owner_hwnd,
    HWND anchor_hwnd,
    int client_x,
    int client_y,
    double scale,
    bool ru,
    bool has_selection,
    bool is_editable,
    bool has_link
) {
    std::vector<MenuItem> items;
    if (is_editable) {
        items.push_back(make_item(ru ? "Вырезать" : "Cut", Action::WebCut));
        items.push_back(make_item(ru ? "Копировать" : "Copy", Action::WebCopy));
        items.push_back(make_item(ru ? "Вставить" : "Paste", Action::WebPaste));
        items.push_back(make_sep());
    } else if (has_selection) {
        items.push_back(make_item(ru ? "Копировать" : "Copy", Action::WebCopy));
        items.push_back(make_sep());
    }
    if (has_link) {
        items.push_back(make_item(ru ? "Копировать адрес ссылки" : "Copy Link Address", Action::WebCopyLink));
        items.push_back(make_sep());
    }
    items.push_back(make_item(ru ? "Назад" : "Back", Action::WebBack));
    items.push_back(make_item(ru ? "Вперёд" : "Forward", Action::WebForward));
    items.push_back(make_item(ru ? "Обновить" : "Reload", Action::WebReload));
    items.push_back(make_sep());
    items.push_back(make_item(ru ? "Копировать адрес страницы" : "Copy Page URL", Action::WebCopyPageUrl));

    POINT pt{client_x, client_y};
    ClientToScreen(anchor_hwnd ? anchor_hwnd : owner_hwnd, &pt);
    layout_and_show(owner_hwnd, "web_ctx", false, std::move(items), pt, false, false, scale, false);
}

void hide() {
    if (g_state.visible && g_state.hwnd) {
        g_state.visible = false;
        g_state.is_tray_mode = false;
        g_state.hovered = std::nullopt;
        g_state.menu_name.clear();
        ShowWindow(g_state.hwnd, SW_HIDE);
    }
}

void destroy() {
    hide();
    if (g_state.hwnd && IsWindow(g_state.hwnd)) {
        DestroyWindow(g_state.hwnd);
        g_state.hwnd = nullptr;
    }
}

bool is_visible() {
    return g_state.visible;
}

HWND hwnd() {
    return g_state.hwnd;
}

std::optional<std::string> current_name() {
    if (g_state.visible) return g_state.menu_name;
    return std::nullopt;
}

bool is_cursor_inside() {
    if (!g_state.visible || !g_state.hwnd) return false;
    POINT pt{};
    if (!GetCursorPos(&pt)) return false;
    RECT wr{};
    if (!GetWindowRect(g_state.hwnd, &wr)) return false;
    return pt.x >= wr.left && pt.x <= wr.right && pt.y >= wr.top && pt.y <= wr.bottom;
}

bool test_click_item(size_t item_index) {
    if (!g_state.visible || !g_state.hwnd) return false;
    if (item_index >= g_state.items.size() || item_index >= g_state.item_rects.size()) return false;
    if (!g_state.items[item_index].action.has_value()) return false;

    HWND hwnd = g_state.hwnd;
    RECT rc = g_state.item_rects[item_index];
    int x = (rc.left + rc.right) / 2;
    int y = (rc.top + rc.bottom) / 2;
    LPARAM lp = MAKELPARAM(x, y);

    LRESULT ma = SendMessageW(hwnd, WM_MOUSEACTIVATE, 0, 0);
    if (ma != MA_NOACTIVATE) return false;

    SendMessageW(hwnd, WM_MOUSEMOVE, 0, lp);
    SendMessageW(hwnd, WM_LBUTTONDOWN, MK_LBUTTON, lp);
    SendMessageW(hwnd, WM_LBUTTONUP, 0, lp);
    SendMessageW(hwnd, WM_MOUSELEAVE, 0, 0);
    return true;
}

}
