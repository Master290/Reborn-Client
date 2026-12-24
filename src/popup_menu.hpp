#pragma once
#include <windows.h>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace popup {

enum class Action {
    OpenSettings,
    OpenCloudSettings,
    OpenProperties,
    CheckUpdates,
    CheckFiles,
    LaunchGame,
    StopGame,
    OpenGameFolder,
    OpenFriends,
    OpenScreenshots,
    NavLibrary,
    NavDownloads,
    NavStore,
    NavCommunity,
    NavDiscussions,
    NavMarket,
    NavWorkshop,
    NavProfile,
    NavProfileEdit,
    NavFriendsWeb,
    NavInventory,
    NavBadges,
    NavWallet,
    NavAdmin,
    SetStatusOnline,
    SetStatusAway,
    SetStatusInvisible,
    SetStatusOffline,
    SetSiteLangRu,
    SetSiteLangEn,
    LogoutAccount,
    ReloadWeb,
    OpenExternalBrowser,
    ShowAbout,
    Quit,
    FriendSendMessage,
    FriendViewProfile,
    WebCut,
    WebCopy,
    WebPaste,
    WebCopyLink,
    WebBack,
    WebForward,
    WebReload,
    WebCopyPageUrl,
};

void style_window(HWND hwnd);

HANDLE lock_single_instance(std::string_view forward_uri = {}, bool wait_for_release = false);

void init(HWND owner_hwnd, std::function<void(Action)> on_select);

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
    int online_friends = 0,
    std::string_view presence_mode = "online",
    bool game_running = false
);

void show_friends_status(
    HWND owner_hwnd,
    HWND anchor_hwnd,
    int client_x,
    int client_y,
    double scale,
    bool ru,
    std::string_view presence_mode
);

void show_tray(
    HWND owner_hwnd,
    int screen_x,
    int screen_y,
    double scale,
    bool ru
);

void show_friend_context(
    HWND owner_hwnd,
    HWND anchor_hwnd,
    int client_x,
    int client_y,
    double scale,
    bool ru
);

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
);

void hide();
void destroy();

bool is_visible();
HWND hwnd();
std::optional<std::string> current_name();
bool is_cursor_inside();

bool test_click_item(size_t item_index);

}
