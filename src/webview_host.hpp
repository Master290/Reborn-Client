#pragma once
#include <windows.h>
#include <objbase.h>
#include <WebView2.h>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace wv {

bool valid_screenshot_name(std::string_view fname);

struct BgColor {
    BYTE r = 42;
    BYTE g = 46;
    BYTE b = 51;
};

struct PaneOptions {
    std::wstring initial_url;
    BgColor bg_color{42, 46, 51};
    bool initial_visible = true;
    bool enable_steamui_protocol = false;
    bool is_web_browser = false;

    std::string exact_message_source_utf8;
    std::string allowed_origin_utf8;
    std::string extra_init_script_utf8;
    std::function<void(std::string)> on_web_message;
    std::function<void()> on_ready;
    std::function<bool(std::string_view)> on_before_navigate;
    std::function<void(std::string)> on_open_external;
};

class WebViewPane;

class WebViewEnv {
public:
    WebViewEnv() = default;
    ~WebViewEnv();

    WebViewEnv(const WebViewEnv&) = delete;
    WebViewEnv& operator=(const WebViewEnv&) = delete;

    HRESULT init(const std::filesystem::path& user_data_dir, std::function<void(HRESULT)> on_init = nullptr);

    ICoreWebView2Environment* raw() const { return env_; }
    bool is_ready() const { return env_ != nullptr; }

    void attach_pane(WebViewPane* pane);

private:
    ICoreWebView2Environment* env_ = nullptr;
    std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);
    std::vector<std::pair<WebViewPane*, std::shared_ptr<bool>>> pending_panes_;
};

class WebViewPane {
public:
    WebViewPane(HWND host_hwnd, PaneOptions opts);
    ~WebViewPane();

    WebViewPane(const WebViewPane&) = delete;
    WebViewPane& operator=(const WebViewPane&) = delete;

    void start_with_env(ICoreWebView2Environment* env);

    void set_bounds(RECT rc);
    void set_visible(bool vis);
    void navigate(const std::string& url_utf8);
    void eval_js(const std::string& script_utf8);
    void update_allowed_origin(const std::string& origin_utf8, const std::string& extra_init_script_utf8 = {});
    void get_cookie_value(const std::string& uri_utf8, const std::string& name_utf8,
                          std::function<void(std::string)> cb);
    void close();

    bool is_ready() const { return webview_ != nullptr && controller_ != nullptr; }
    HWND host_hwnd() const { return host_hwnd_; }

private:
    friend class WebViewEnv;

    void on_controller_created(HRESULT hr, ICoreWebView2Controller* ctrl);
    void install_steamui_handler(ICoreWebView2Environment* env);
    bool is_allowed_message_source(std::string_view source_uri) const;
    bool is_allowed_navigation_uri(std::string_view uri) const;

    HWND host_hwnd_ = nullptr;
    PaneOptions opts_;
    ICoreWebView2Environment* env_ = nullptr;
    ICoreWebView2Controller* controller_ = nullptr;
    ICoreWebView2* webview_ = nullptr;

    std::shared_ptr<bool> alive_ = std::make_shared<bool>(true);
    bool closed_ = false;
    bool init_script_ready_ = false;
    std::wstring init_script_id_;
    bool has_bounds_ = false;
    RECT bounds_{0, 0, 0, 0};
    bool visible_ = true;
    std::wstring pending_nav_url_;
    std::vector<std::wstring> pending_scripts_;
};

}
