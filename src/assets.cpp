#include "assets.hpp"
#include <windows.h>
#include <unordered_map>
#include <string>

namespace assets {

struct Entry { WORD id; const wchar_t* mime; };

static const std::unordered_map<std::string, Entry>& table() {
    static const std::unordered_map<std::string, Entry> kMap = {
        {"main.html", {1000, L"text/html; charset=utf-8"}},
        {"friends.html", {1001, L"text/html; charset=utf-8"}},
        {"dialogs.html", {1002, L"text/html; charset=utf-8"}},
        {"chat.html", {1072, L"text/html; charset=utf-8"}},
        {"toast.html", {1073, L"text/html; charset=utf-8"}},
        {"login.html", {1080, L"text/html; charset=utf-8"}},
        {"steam2018.css", {1003, L"text/css; charset=utf-8"}},
        {"graphics/reborn_logo.png", {1074, L"image/png"}},
        {"graphics/chkSelStd.png", {1076, L"image/png"}},
        {"graphics/chkSelFocus.png", {1077, L"image/png"}},
        {"graphics/chkUnselStd.png", {1078, L"image/png"}},
        {"graphics/chkUnselFocus.png", {1079, L"image/png"}},
        {"graphics/avatarBorderInGame.png", {1004, L"image/png"}},
        {"graphics/avatarBorderOffline.png", {1005, L"image/png"}},
        {"graphics/avatarBorderOnline.png", {1006, L"image/png"}},
        {"graphics/avatar_32blank.png", {1007, L"image/png"}},
        {"graphics/clienttexture2.png", {1008, L"image/png"}},
        {"graphics/csgo_app_icon.jpg", {1009, L"image/jpeg"}},
        {"graphics/csgo_header_2018.jpg", {1010, L"image/jpeg"}},
        {"graphics/csgo_page_bg_2018.jpg", {1011, L"image/jpeg"}},
        {"graphics/csgo_ss1.jpg", {1012, L"image/jpeg"}},
        {"graphics/csgo_ss2.jpg", {1013, L"image/jpeg"}},
        {"graphics/dropdown_ingame.png", {1014, L"image/png"}},
        {"graphics/dropdown_offline.png", {1015, L"image/png"}},
        {"graphics/dropdown_online.png", {1016, L"image/png"}},
        {"graphics/glow_friendslist.png", {1017, L"image/png"}},
        {"graphics/html_lock.png", {1018, L"image/png"}},
        {"graphics/html_lock_disabled.png", {1019, L"image/png"}},
        {"graphics/icon_addgame.png", {1020, L"image/png"}},
        {"graphics/icon_addgame_over.png", {1021, L"image/png"}},
        {"graphics/icon_button_back.png", {1022, L"image/png"}},
        {"graphics/icon_button_back_disabled.png", {1023, L"image/png"}},
        {"graphics/icon_button_back_down.png", {1024, L"image/png"}},
        {"graphics/icon_button_back_over.png", {1025, L"image/png"}},
        {"graphics/icon_button_detail.png", {1026, L"image/png"}},
        {"graphics/icon_button_detail_down.png", {1027, L"image/png"}},
        {"graphics/icon_button_detail_over.png", {1028, L"image/png"}},
        {"graphics/icon_button_forward.png", {1029, L"image/png"}},
        {"graphics/icon_button_forward_disabled.png", {1030, L"image/png"}},
        {"graphics/icon_button_forward_down.png", {1031, L"image/png"}},
        {"graphics/icon_button_forward_over.png", {1032, L"image/png"}},
        {"graphics/icon_button_grid.png", {1033, L"image/png"}},
        {"graphics/icon_button_grid_down.png", {1034, L"image/png"}},
        {"graphics/icon_button_grid_over.png", {1035, L"image/png"}},
        {"graphics/icon_button_list.png", {1036, L"image/png"}},
        {"graphics/icon_button_list_down.png", {1037, L"image/png"}},
        {"graphics/icon_button_list_over.png", {1038, L"image/png"}},
        {"graphics/icon_button_reload.png", {1039, L"image/png"}},
        {"graphics/icon_button_reload_down.png", {1040, L"image/png"}},
        {"graphics/icon_button_reload_over.png", {1041, L"image/png"}},
        {"graphics/icon_button_search.png", {1042, L"image/png"}},
        {"graphics/icon_collapse.png", {1043, L"image/png"}},
        {"graphics/icon_collapse_over.png", {1044, L"image/png"}},
        {"graphics/icon_controller_bpm.png", {1045, L"image/png"}},
        {"graphics/icon_controller_bpm_down.png", {1046, L"image/png"}},
        {"graphics/icon_controller_bpm_over.png", {1047, L"image/png"}},
        {"graphics/icon_down_default.png", {1048, L"image/png"}},
        {"graphics/icon_down_hover.png", {1049, L"image/png"}},
        {"graphics/icon_friendslist.png", {1050, L"image/png"}},
        {"graphics/icon_friendslist_over.png", {1051, L"image/png"}},
        {"graphics/icon_install.png", {1052, L"image/png"}},
        {"graphics/icon_install_hover.png", {1053, L"image/png"}},
        {"graphics/icon_pause.png", {1054, L"image/png"}},
        {"graphics/icon_pause_hover.png", {1055, L"image/png"}},
        {"graphics/icon_play.png", {1056, L"image/png"}},
        {"graphics/icon_play_down.png", {1057, L"image/png"}},
        {"graphics/icon_play_hover.png", {1058, L"image/png"}},
        {"graphics/inbox_notification.png", {1059, L"image/png"}},
        {"graphics/inbox_notification_inactive.png", {1060, L"image/png"}},
        {"graphics/steam_avatar_default.jpg", {1061, L"image/jpeg"}},
        {"graphics/updatenew_notification.png", {1062, L"image/png"}},
        {"graphics/updatenone_notification.png", {1063, L"image/png"}},
        {"graphics/win32_win_close.png", {1064, L"image/png"}},
        {"graphics/win32_win_close_hover.png", {1065, L"image/png"}},
        {"graphics/win32_win_max.png", {1066, L"image/png"}},
        {"graphics/win32_win_max_hover.png", {1067, L"image/png"}},
        {"graphics/win32_win_min.png", {1068, L"image/png"}},
        {"graphics/win32_win_min_hover.png", {1069, L"image/png"}},
        {"graphics/win32_win_restore.png", {1070, L"image/png"}},
        {"graphics/win32_win_restore_hover.png", {1071, L"image/png"}},
    };
    return kMap;
}

EmbeddedAsset lookup(std::string_view url_path) {
    while (!url_path.empty() && url_path.front() == '/') url_path.remove_prefix(1);
    if (url_path.empty()) url_path = "main.html";
    const auto& m = table();
    auto it = m.find(std::string(url_path));
    if (it == m.end()) return {};
    HMODULE hmod = GetModuleHandleW(nullptr);
    HRSRC hr = FindResourceW(hmod, MAKEINTRESOURCEW(it->second.id), RT_RCDATA);
    if (!hr) return {};
    HGLOBAL hg = LoadResource(hmod, hr);
    if (!hg) return {};
    const auto* ptr = static_cast<const uint8_t*>(LockResource(hg));
    DWORD sz = SizeofResource(hmod, hr);
    if (!ptr || sz == 0) return {};
    return EmbeddedAsset{ptr, static_cast<size_t>(sz), it->second.mime};
}

}
