#include "webview_host.hpp"
#include "assets.hpp"
#include "config.hpp"
#include "game.hpp"
#include "utf.hpp"
#include <shlwapi.h>
#include <atomic>
#include <cctype>
#include <fstream>
#include <utility>
#include <vector>

namespace wv {

namespace {

template <typename Interface, typename InvokeFn>
class ComCallback final : public Interface {
public:
    explicit ComCallback(InvokeFn fn) : fn_(std::move(fn)) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, __uuidof(Interface))) {
            *ppv = static_cast<Interface*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return ++ref_count_;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --ref_count_;
        if (r == 0) delete this;
        return r;
    }

    template <typename... Args>
    HRESULT invoke_impl(Args... args) {
        return fn_(args...);
    }

private:
    std::atomic<ULONG> ref_count_{1};
    InvokeFn fn_;
};

template <typename Fn>
class EnvCompletedHandler final : public ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler {
public:
    explicit EnvCompletedHandler(Fn fn) : fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler)) {
            *ppv = static_cast<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG r = --ref_; if (!r) delete this; return r; }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT res, ICoreWebView2Environment* env) override {
        return fn_(res, env);
    }
private:
    std::atomic<ULONG> ref_{1};
    Fn fn_;
};

template <typename Fn>
class CtrlCompletedHandler final : public ICoreWebView2CreateCoreWebView2ControllerCompletedHandler {
public:
    explicit CtrlCompletedHandler(Fn fn) : fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICoreWebView2CreateCoreWebView2ControllerCompletedHandler)) {
            *ppv = static_cast<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG r = --ref_; if (!r) delete this; return r; }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT res, ICoreWebView2Controller* ctrl) override {
        return fn_(res, ctrl);
    }
private:
    std::atomic<ULONG> ref_{1};
    Fn fn_;
};

template <typename Fn>
class WebMessageHandler final : public ICoreWebView2WebMessageReceivedEventHandler {
public:
    explicit WebMessageHandler(Fn fn) : fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICoreWebView2WebMessageReceivedEventHandler)) {
            *ppv = static_cast<ICoreWebView2WebMessageReceivedEventHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG r = --ref_; if (!r) delete this; return r; }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* sender, ICoreWebView2WebMessageReceivedEventArgs* args) override {
        return fn_(sender, args);
    }
private:
    std::atomic<ULONG> ref_{1};
    Fn fn_;
};

template <typename Fn>
class ResourceRequestedHandler final : public ICoreWebView2WebResourceRequestedEventHandler {
public:
    explicit ResourceRequestedHandler(Fn fn) : fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICoreWebView2WebResourceRequestedEventHandler)) {
            *ppv = static_cast<ICoreWebView2WebResourceRequestedEventHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG r = --ref_; if (!r) delete this; return r; }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* sender, ICoreWebView2WebResourceRequestedEventArgs* args) override {
        return fn_(sender, args);
    }
private:
    std::atomic<ULONG> ref_{1};
    Fn fn_;
};

template <typename Fn>
class NewWindowHandler final : public ICoreWebView2NewWindowRequestedEventHandler {
public:
    explicit NewWindowHandler(Fn fn) : fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICoreWebView2NewWindowRequestedEventHandler)) {
            *ppv = static_cast<ICoreWebView2NewWindowRequestedEventHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG r = --ref_; if (!r) delete this; return r; }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* sender, ICoreWebView2NewWindowRequestedEventArgs* args) override {
        return fn_(sender, args);
    }
private:
    std::atomic<ULONG> ref_{1};
    Fn fn_;
};

template <typename Fn>
class NavigationStartingHandler final : public ICoreWebView2NavigationStartingEventHandler {
public:
    explicit NavigationStartingHandler(Fn fn) : fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICoreWebView2NavigationStartingEventHandler)) {
            *ppv = static_cast<ICoreWebView2NavigationStartingEventHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG r = --ref_; if (!r) delete this; return r; }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* sender, ICoreWebView2NavigationStartingEventArgs* args) override {
        return fn_(sender, args);
    }
private:
    std::atomic<ULONG> ref_{1};
    Fn fn_;
};

template <typename Fn>
class AddScriptCompletedHandler final : public ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler {
public:
    explicit AddScriptCompletedHandler(Fn fn) : fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler)) {
            *ppv = static_cast<ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG r = --ref_; if (!r) delete this; return r; }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT err, LPCWSTR id) override {
        return fn_(err, id);
    }
private:
    std::atomic<ULONG> ref_{1};
    Fn fn_;
};

template <typename Fn>
class GetCookiesHandler final : public ICoreWebView2GetCookiesCompletedHandler {
public:
    explicit GetCookiesHandler(Fn fn) : fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICoreWebView2GetCookiesCompletedHandler)) {
            *ppv = static_cast<ICoreWebView2GetCookiesCompletedHandler*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++ref_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG r = --ref_; if (!r) delete this; return r; }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT res, ICoreWebView2CookieList* list) override {
        return fn_(res, list);
    }
private:
    std::atomic<ULONG> ref_{1};
    Fn fn_;
};

static std::string extract_steamui_path(std::wstring_view uri_w) {
    std::string uri = utf::to_utf8(uri_w);
    constexpr std::string_view kPrefix = "http://steamui.localhost";
    if (!uri.starts_with(kPrefix)) return {};
    std::string_view rest = std::string_view(uri).substr(kPrefix.size());
    auto q = rest.find_first_of("?#");
    if (q != std::string_view::npos) rest = rest.substr(0, q);
    return std::string(rest);
}

static bool url_decode_segment(std::string_view in, std::string& out) {
    out.clear();
    out.reserve(in.size());
    auto hex_val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '%') {
            if (i + 2 >= in.size()) return false;
            int hi = hex_val(in[i + 1]);
            int lo = hex_val(in[i + 2]);
            if (hi < 0 || lo < 0) return false;
            char decoded = static_cast<char>((hi << 4) | lo);
            if (static_cast<unsigned char>(decoded) < 0x20 || decoded == 0x7F) return false;
            out.push_back(decoded);
            i += 2;
        } else {
            out.push_back(in[i]);
        }
    }
    return true;
}

static bool is_reparse_point_path(const std::filesystem::path& p) {
    DWORD attr = GetFileAttributesW(p.wstring().c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

static bool is_external_openable_uri(std::string_view u) {
    if (u.size() >= 11) {
        std::string pref(u.substr(0, 11));
        for (char& ch : pref) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        if (pref == "csreborn://") return true;
    }
    return game::is_safe_external_url(u);
}

}

bool valid_screenshot_name(std::string_view fname) {
    if (fname.empty() || fname.size() > 128) return false;
    if (fname.front() == '.' || fname.back() == '.' || fname.back() == ' ') return false;
    if (fname.find("..") != std::string_view::npos) return false;
    for (unsigned char c : fname) {

        if (c < 0x20 || c > 0x7E || c == '/' || c == '\\' || c == ':' ||
            c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
            return false;
        }
    }

    const size_t first_dot = fname.find('.');
    if (first_dot == std::string_view::npos || first_dot == 0) return false;
    std::string_view stem = fname.substr(0, first_dot);
    while (!stem.empty() && (stem.back() == ' ' || stem.back() == '.')) {
        stem.remove_suffix(1);
    }
    if (stem.empty()) return false;
    std::string stem_up(stem);
    for (char& c : stem_up) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    if (stem_up == "CON" || stem_up == "PRN" || stem_up == "AUX" || stem_up == "NUL") return false;
    if (stem_up.size() == 4 &&
        (stem_up.compare(0, 3, "COM") == 0 || stem_up.compare(0, 3, "LPT") == 0) &&
        stem_up[3] >= '0' && stem_up[3] <= '9') {
        return false;
    }

    const size_t last_dot = fname.rfind('.');
    if (last_dot == std::string_view::npos || last_dot == 0) return false;
    std::string ext(fname.substr(last_dot));
    for (char& c : ext) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return ext == ".png" || ext == ".jpg" || ext == ".jpeg";
}

WebViewEnv::~WebViewEnv() {
    *alive_ = false;
    pending_panes_.clear();
    if (env_) {
        env_->Release();
        env_ = nullptr;
    }
}

HRESULT WebViewEnv::init(const std::filesystem::path& user_data_dir, std::function<void(HRESULT)> on_init) {
    std::error_code ec;
    std::filesystem::create_directories(user_data_dir, ec);

    std::wstring data_w = user_data_dir.wstring();
    auto alive = alive_;
    auto* handler = new EnvCompletedHandler(
        [this, alive, on_init = std::move(on_init)](HRESULT hr, ICoreWebView2Environment* created_env) -> HRESULT {
            if (!*alive) return S_OK;
            if (SUCCEEDED(hr) && created_env) {
                env_ = created_env;
                env_->AddRef();
                auto queued = std::move(pending_panes_);
                pending_panes_.clear();
                for (auto& [pane, pane_alive] : queued) {
                    if (*pane_alive) {
                        pane->start_with_env(env_);
                    }
                }
            }
            if (on_init) on_init(hr);
            return S_OK;
        }
    );

    HRESULT hr = CreateCoreWebView2EnvironmentWithOptions(nullptr, data_w.c_str(), nullptr, handler);
    handler->Release();
    return hr;
}

void WebViewEnv::attach_pane(WebViewPane* pane) {
    if (!pane) return;
    if (env_) {
        pane->start_with_env(env_);
    } else {
        pending_panes_.emplace_back(pane, pane->alive_);
    }
}

WebViewPane::WebViewPane(HWND host_hwnd, PaneOptions opts)
    : host_hwnd_(host_hwnd),
      opts_(std::move(opts)),
      visible_(opts_.initial_visible),
      pending_nav_url_(opts_.initial_url) {
    RECT rc{};
    if (host_hwnd_ && GetClientRect(host_hwnd_, &rc)) {
        bounds_ = rc;
        has_bounds_ = true;
    }
}

WebViewPane::~WebViewPane() {
    close();
}

void WebViewPane::start_with_env(ICoreWebView2Environment* env) {
    if (closed_ || !env || !host_hwnd_) return;
    if (env_) {
        env_->Release();
        env_ = nullptr;
    }
    env_ = env;
    env_->AddRef();

    auto alive = alive_;
    auto* handler = new CtrlCompletedHandler(
        [this, alive](HRESULT hr, ICoreWebView2Controller* ctrl) -> HRESULT {
            if (!*alive) {
                if (ctrl) ctrl->Close();
                return S_OK;
            }
            on_controller_created(hr, ctrl);
            return S_OK;
        }
    );
    env_->CreateCoreWebView2Controller(host_hwnd_, handler);
    handler->Release();
}

void WebViewPane::on_controller_created(HRESULT hr, ICoreWebView2Controller* ctrl) {
    if (closed_ || FAILED(hr) || !ctrl) return;

    controller_ = ctrl;
    controller_->AddRef();

    ICoreWebView2Controller2* ctrl2 = nullptr;
    if (SUCCEEDED(controller_->QueryInterface(IID_ICoreWebView2Controller2, reinterpret_cast<void**>(&ctrl2))) && ctrl2) {
        COREWEBVIEW2_COLOR col{255, opts_.bg_color.r, opts_.bg_color.g, opts_.bg_color.b};
        ctrl2->put_DefaultBackgroundColor(col);
        ctrl2->Release();
    }

    RECT rc{};
    if (host_hwnd_ && GetClientRect(host_hwnd_, &rc)) {
        bounds_ = rc;
        has_bounds_ = true;
    }
    if (has_bounds_) {
        controller_->put_Bounds(bounds_);
    }
    controller_->put_IsVisible(visible_ ? TRUE : FALSE);

    if (FAILED(controller_->get_CoreWebView2(&webview_)) || !webview_) {
        return;
    }

    ICoreWebView2Settings* settings = nullptr;
    if (SUCCEEDED(webview_->get_Settings(&settings)) && settings) {
        settings->put_IsStatusBarEnabled(FALSE);
        settings->put_IsScriptEnabled(TRUE);
        settings->put_IsWebMessageEnabled(TRUE);
        settings->put_AreDefaultScriptDialogsEnabled(opts_.is_web_browser ? TRUE : FALSE);
        settings->put_AreDefaultContextMenusEnabled(FALSE);
        settings->put_IsZoomControlEnabled(FALSE);
        settings->put_AreDevToolsEnabled(FALSE);

        ICoreWebView2Settings3* settings3 = nullptr;
        if (SUCCEEDED(settings->QueryInterface(IID_ICoreWebView2Settings3, reinterpret_cast<void**>(&settings3))) && settings3) {
            settings3->put_AreBrowserAcceleratorKeysEnabled(FALSE);
            settings3->Release();
        }
        ICoreWebView2Settings4* settings4 = nullptr;
        if (SUCCEEDED(settings->QueryInterface(IID_ICoreWebView2Settings4, reinterpret_cast<void**>(&settings4))) && settings4) {
            settings4->put_IsPasswordAutosaveEnabled(FALSE);
            settings4->put_IsGeneralAutofillEnabled(FALSE);
            settings4->Release();
        }
        ICoreWebView2Settings5* settings5 = nullptr;
        if (SUCCEEDED(settings->QueryInterface(IID_ICoreWebView2Settings5, reinterpret_cast<void**>(&settings5))) && settings5) {
            settings5->put_IsPinchZoomEnabled(FALSE);
            settings5->Release();
        }
        ICoreWebView2Settings6* settings6 = nullptr;
        if (SUCCEEDED(settings->QueryInterface(IID_ICoreWebView2Settings6, reinterpret_cast<void**>(&settings6))) && settings6) {
            settings6->put_IsSwipeNavigationEnabled(FALSE);
            settings6->Release();
        }
        settings->Release();
    }

    if (opts_.enable_steamui_protocol && env_) {
        install_steamui_handler(env_);
    }

    auto alive = alive_;
    auto* msg_handler = new WebMessageHandler(
        [this, alive](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
            if (!*alive || closed_ || !opts_.on_web_message) return S_OK;
            LPWSTR source_uri = nullptr;
            if (FAILED(args->get_Source(&source_uri)) || !source_uri) {
                return S_OK;
            }
            std::string src = utf::to_utf8(source_uri);
            CoTaskMemFree(source_uri);
            if (!is_allowed_message_source(src)) {
                return S_OK;
            }
            LPWSTR raw = nullptr;
            if (SUCCEEDED(args->TryGetWebMessageAsString(&raw)) && raw) {
                std::string body = utf::to_utf8(raw);
                CoTaskMemFree(raw);
                opts_.on_web_message(std::move(body));
            }
            return S_OK;
        }
    );
    EventRegistrationToken msg_tok{};
    webview_->add_WebMessageReceived(msg_handler, &msg_tok);
    msg_handler->Release();

    auto* nav_handler = new NavigationStartingHandler(
        [this, alive](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* args) -> HRESULT {
            if (!*alive || closed_) return S_OK;
            LPWSTR uri_w = nullptr;
            if (FAILED(args->get_Uri(&uri_w)) || !uri_w) {
                args->put_Cancel(TRUE);
                return S_OK;
            }
            std::string u = utf::to_utf8(uri_w);
            CoTaskMemFree(uri_w);
            if (opts_.on_before_navigate && opts_.on_before_navigate(u)) {
                args->put_Cancel(TRUE);
                return S_OK;
            }
            if (is_allowed_navigation_uri(u)) {
                return S_OK;
            }
            args->put_Cancel(TRUE);
            BOOL is_user_initiated = FALSE;
            if (SUCCEEDED(args->get_IsUserInitiated(&is_user_initiated)) && is_user_initiated &&
                opts_.is_web_browser && is_external_openable_uri(u)) {
                if (opts_.on_open_external) {
                    opts_.on_open_external(u);
                } else if (u.starts_with("http://") || u.starts_with("https://")) {
                    game::open_browser(u);
                }
            }
            return S_OK;
        }
    );
    EventRegistrationToken nav_tok{};
    webview_->add_NavigationStarting(nav_handler, &nav_tok);
    nav_handler->Release();

    auto* frame_nav_handler = new NavigationStartingHandler(
        [this, alive](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* args) -> HRESULT {
            if (!*alive || closed_) return S_OK;
            LPWSTR uri_w = nullptr;
            if (FAILED(args->get_Uri(&uri_w)) || !uri_w) {
                args->put_Cancel(TRUE);
                return S_OK;
            }
            std::string u = utf::to_utf8(uri_w);
            CoTaskMemFree(uri_w);
            if (is_allowed_navigation_uri(u)) {
                return S_OK;
            }
            args->put_Cancel(TRUE);
            return S_OK;
        }
    );
    EventRegistrationToken frame_nav_tok{};
    webview_->add_FrameNavigationStarting(frame_nav_handler, &frame_nav_tok);
    frame_nav_handler->Release();

    auto* nw_handler = new NewWindowHandler(
        [this, alive](ICoreWebView2* sender, ICoreWebView2NewWindowRequestedEventArgs* args) -> HRESULT {
            if (!*alive || closed_) return S_OK;
            args->put_Handled(TRUE);
            if (!opts_.is_web_browser) return S_OK;
            BOOL is_user_initiated = FALSE;
            if (FAILED(args->get_IsUserInitiated(&is_user_initiated)) || !is_user_initiated) {
                return S_OK;
            }
            LPWSTR uri = nullptr;
            if (SUCCEEDED(args->get_Uri(&uri)) && uri) {
                std::string u = utf::to_utf8(uri);
                CoTaskMemFree(uri);
                if (opts_.on_before_navigate && opts_.on_before_navigate(u)) {
                    return S_OK;
                }
                auto target_origin = config::parse_url_origin(u);
                auto allowed_origin = config::parse_url_origin(opts_.allowed_origin_utf8);
                if (target_origin.has_value() && allowed_origin.has_value() && *target_origin == *allowed_origin) {
                    sender->Navigate(utf::to_wide(u).c_str());
                } else if (is_external_openable_uri(u)) {
                    if (opts_.on_open_external) {
                        opts_.on_open_external(u);
                    } else if (u.starts_with("http://") || u.starts_with("https://")) {
                        game::open_browser(u);
                    }
                }
            }
            return S_OK;
        }
    );
    EventRegistrationToken nw_tok{};
    webview_->add_NewWindowRequested(nw_handler, &nw_tok);
    nw_handler->Release();

    std::string init_js =
        "window.ipc = { postMessage: function(m) { try { window.chrome.webview.postMessage(String(m)); } catch (_) {} } };\n";
    if (!opts_.extra_init_script_utf8.empty()) {
        init_js += opts_.extra_init_script_utf8;
    }
    std::wstring init_js_w = utf::to_wide(init_js);

    auto* script_done = new AddScriptCompletedHandler(
        [this, alive](HRESULT hr_sc, LPCWSTR id) -> HRESULT {
            if (!*alive || closed_ || !webview_) return S_OK;
            if (SUCCEEDED(hr_sc) && id) {
                init_script_id_ = id;
            }
            init_script_ready_ = true;
            if (!pending_nav_url_.empty()) {
                std::wstring url = std::move(pending_nav_url_);
                pending_nav_url_.clear();
                webview_->Navigate(url.c_str());
            }
            if (!pending_scripts_.empty()) {
                auto queued = std::move(pending_scripts_);
                pending_scripts_.clear();
                for (const auto& s : queued) {
                    webview_->ExecuteScript(s.c_str(), nullptr);
                }
            }
            if (opts_.on_ready) {
                opts_.on_ready();
            }
            return S_OK;
        }
    );
    webview_->AddScriptToExecuteOnDocumentCreated(init_js_w.c_str(), script_done);
    script_done->Release();
}

bool WebViewPane::is_allowed_message_source(std::string_view source_uri) const {
    if (!opts_.exact_message_source_utf8.empty()) {
        std::string_view base = source_uri;
        const size_t qf = base.find_first_of("?#");
        if (qf != std::string_view::npos) base = base.substr(0, qf);
        return base == opts_.exact_message_source_utf8;
    }
    if (!opts_.allowed_origin_utf8.empty()) {
        auto src_origin = config::parse_url_origin(source_uri);
        auto allowed_origin = config::parse_url_origin(opts_.allowed_origin_utf8);
        return src_origin.has_value() && allowed_origin.has_value() && *src_origin == *allowed_origin;
    }
    return false;
}

bool WebViewPane::is_allowed_navigation_uri(std::string_view uri) const {
    if (opts_.enable_steamui_protocol) {
        auto o = config::parse_url_origin(uri);
        return o.has_value() && o->scheme == "http" && o->host == "steamui.localhost" && o->port == 80;
    }
    if (uri == "about:blank") return true;
    auto target_origin = config::parse_url_origin(uri);
    auto allowed_origin = config::parse_url_origin(opts_.allowed_origin_utf8);
    return target_origin.has_value() && allowed_origin.has_value() && *target_origin == *allowed_origin;
}

void WebViewPane::update_allowed_origin(const std::string& origin_utf8, const std::string& extra_init_script_utf8) {
    opts_.allowed_origin_utf8 = origin_utf8;
    if (!extra_init_script_utf8.empty()) {
        opts_.extra_init_script_utf8 = extra_init_script_utf8;
        if (webview_ && !closed_) {
            if (!init_script_id_.empty()) {
                webview_->RemoveScriptToExecuteOnDocumentCreated(init_script_id_.c_str());
                init_script_id_.clear();
            }
            init_script_ready_ = false;
            std::string init_js =
                "window.ipc = { postMessage: function(m) { try { window.chrome.webview.postMessage(String(m)); } catch (_) {} } };\n" +
                opts_.extra_init_script_utf8;
            std::wstring init_js_w = utf::to_wide(init_js);
            auto alive = alive_;
            auto* script_done = new AddScriptCompletedHandler(
                [this, alive](HRESULT hr_sc, LPCWSTR id) -> HRESULT {
                    if (!*alive || closed_ || !webview_) return S_OK;
                    if (SUCCEEDED(hr_sc) && id) init_script_id_ = id;
                    init_script_ready_ = true;
                    if (!pending_nav_url_.empty()) {
                        std::wstring url = std::move(pending_nav_url_);
                        pending_nav_url_.clear();
                        webview_->Navigate(url.c_str());
                    }
                    if (!pending_scripts_.empty()) {
                        auto queued = std::move(pending_scripts_);
                        pending_scripts_.clear();
                        for (const auto& s : queued) {
                            webview_->ExecuteScript(s.c_str(), nullptr);
                        }
                    }
                    return S_OK;
                }
            );
            HRESULT hr = webview_->AddScriptToExecuteOnDocumentCreated(init_js_w.c_str(), script_done);
            script_done->Release();
            if (FAILED(hr)) {
                init_script_ready_ = true;
            }
        }
    }
}

void WebViewPane::install_steamui_handler(ICoreWebView2Environment* env) {
    webview_->AddWebResourceRequestedFilter(
        L"http://steamui.localhost/*",
        COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL
    );

    auto alive = alive_;
    env->AddRef();
    auto* res_handler = new ResourceRequestedHandler(
        [env, alive](ICoreWebView2*, ICoreWebView2WebResourceRequestedEventArgs* args) -> HRESULT {
            if (!*alive) return S_OK;
            ICoreWebView2WebResourceRequest* req = nullptr;
            if (FAILED(args->get_Request(&req)) || !req) return S_OK;

            LPWSTR uri = nullptr;
            HRESULT hr_uri = req->get_Uri(&uri);
            req->Release();
            if (FAILED(hr_uri) || !uri) return S_OK;

            std::string path = extract_steamui_path(uri);
            CoTaskMemFree(uri);

            constexpr std::string_view kShotPrefix = "/local-screenshots/";
            if (path.starts_with(kShotPrefix)) {
                constexpr uint64_t kMaxLocalShotBytes = 10ull * 1024ull * 1024ull;
                std::string fname;
                if (url_decode_segment(std::string_view(path).substr(kShotPrefix.size()), fname) &&
                    valid_screenshot_name(fname)) {
                    const std::filesystem::path sdir = config::app_data_dir() / L"screenshots";
                    const std::filesystem::path fpath = sdir / utf::to_wide(fname);
                    std::error_code ec;
                    if (!is_reparse_point_path(sdir) && !is_reparse_point_path(fpath) &&
                        std::filesystem::is_regular_file(fpath, ec) && !ec) {
                        const uint64_t fsz = std::filesystem::file_size(fpath, ec);
                        if (!ec && fsz > 0 && fsz <= kMaxLocalShotBytes) {
                            std::ifstream ifs(fpath, std::ios::binary);
                            if (ifs) {
                                std::vector<BYTE> bytes(static_cast<size_t>(fsz));
                                ifs.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(fsz));
                                const auto got = static_cast<size_t>(ifs.gcount());
                                if (got > 0) {
                                    bytes.resize(got);
                                    std::string ext_low = fname.substr(fname.rfind('.'));
                                    for (char& ch : ext_low) {
                                        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
                                    }
                                    const wchar_t* mime = (ext_low == ".png") ? L"image/png" : L"image/jpeg";
                                    IStream* stream = SHCreateMemStream(bytes.data(), static_cast<UINT>(bytes.size()));
                                    std::wstring headers = std::wstring(L"Content-Type: ") + mime + L"\r\nCache-Control: no-store";
                                    ICoreWebView2WebResourceResponse* resp = nullptr;
                                    if (SUCCEEDED(env->CreateWebResourceResponse(stream, 200, L"OK", headers.c_str(), &resp)) && resp) {
                                        args->put_Response(resp);
                                        resp->Release();
                                    }
                                    if (stream) stream->Release();
                                    return S_OK;
                                }
                            }
                        }
                    }
                }
            }

            auto asset = assets::lookup(path);
            ICoreWebView2WebResourceResponse* resp = nullptr;
            if (asset.data && asset.size > 0) {
                IStream* stream = SHCreateMemStream(asset.data, static_cast<UINT>(asset.size));
                std::wstring headers = L"Content-Type: ";
                headers += asset.mime;
                if (SUCCEEDED(env->CreateWebResourceResponse(stream, 200, L"OK", headers.c_str(), &resp)) && resp) {
                    args->put_Response(resp);
                    resp->Release();
                }
                if (stream) stream->Release();
            } else {
                const char* msg = "Not Found";
                IStream* stream = SHCreateMemStream(reinterpret_cast<const BYTE*>(msg), 9);
                if (SUCCEEDED(env->CreateWebResourceResponse(stream, 404, L"Not Found", L"Content-Type: text/plain", &resp)) && resp) {
                    args->put_Response(resp);
                    resp->Release();
                }
                if (stream) stream->Release();
            }
            return S_OK;
        }
    );

    EventRegistrationToken res_tok{};
    webview_->add_WebResourceRequested(res_handler, &res_tok);
    res_handler->Release();

    env->Release();
}

void WebViewPane::set_bounds(RECT rc) {
    bounds_ = rc;
    has_bounds_ = true;
    if (controller_ && !closed_) {
        controller_->put_Bounds(rc);
    }
}

void WebViewPane::set_visible(bool vis) {
    visible_ = vis;
    if (controller_ && !closed_) {
        controller_->put_IsVisible(vis ? TRUE : FALSE);
    }
}

void WebViewPane::navigate(const std::string& url_utf8) {
    std::wstring w = utf::to_wide(url_utf8);
    if (webview_ && init_script_ready_ && !closed_) {
        webview_->Navigate(w.c_str());
    } else {
        pending_nav_url_ = std::move(w);
    }
}

void WebViewPane::eval_js(const std::string& script_utf8) {
    std::wstring w = utf::to_wide(script_utf8);
    if (webview_ && init_script_ready_ && !closed_) {
        webview_->ExecuteScript(w.c_str(), nullptr);
    } else {
        pending_scripts_.push_back(std::move(w));
    }
}

void WebViewPane::get_cookie_value(const std::string& uri_utf8, const std::string& name_utf8,
                                   std::function<void(std::string)> cb) {
    if (!cb) return;
    if (!webview_ || closed_) {
        cb({});
        return;
    }
    ICoreWebView2_2* wv2 = nullptr;
    if (FAILED(webview_->QueryInterface(IID_ICoreWebView2_2, reinterpret_cast<void**>(&wv2))) || !wv2) {
        cb({});
        return;
    }
    ICoreWebView2CookieManager* cm = nullptr;
    if (FAILED(wv2->get_CookieManager(&cm)) || !cm) {
        wv2->Release();
        cb({});
        return;
    }
    std::wstring uri_w = utf::to_wide(uri_utf8);
    std::wstring name_w = utf::to_wide(name_utf8);
    auto alive = alive_;
    auto shared_cb = std::make_shared<std::function<void(std::string)>>(std::move(cb));
    auto invoked = std::make_shared<bool>(false);
    auto* h = new GetCookiesHandler(
        [alive, name_w = std::move(name_w), shared_cb, invoked](HRESULT hr, ICoreWebView2CookieList* list) -> HRESULT {
            if (!*alive || *invoked) return S_OK;
            *invoked = true;
            std::string found;
            if (SUCCEEDED(hr) && list) {
                UINT count = 0;
                list->get_Count(&count);
                for (UINT i = 0; i < count; ++i) {
                    ICoreWebView2Cookie* c = nullptr;
                    if (SUCCEEDED(list->GetValueAtIndex(i, &c)) && c) {
                        LPWSTR n = nullptr;
                        if (SUCCEEDED(c->get_Name(&n)) && n) {
                            if (name_w == n) {
                                LPWSTR v = nullptr;
                                if (SUCCEEDED(c->get_Value(&v)) && v) {
                                    found = utf::to_utf8(v);
                                    CoTaskMemFree(v);
                                }
                            }
                            CoTaskMemFree(n);
                        }
                        c->Release();
                        if (!found.empty()) break;
                    }
                }
            }
            if (*shared_cb) (*shared_cb)(std::move(found));
            return S_OK;
        });
    HRESULT hr = cm->GetCookies(uri_w.c_str(), h);
    h->Release();
    cm->Release();
    wv2->Release();
    if (FAILED(hr) && *alive && !*invoked) {
        *invoked = true;
        if (*shared_cb) (*shared_cb)({});
    }
}

void WebViewPane::close() {
    if (closed_) return;
    closed_ = true;
    *alive_ = false;
    pending_scripts_.clear();
    if (webview_) {
        webview_->Release();
        webview_ = nullptr;
    }
    if (controller_) {
        controller_->Close();
        controller_->Release();
        controller_ = nullptr;
    }
    if (env_) {
        env_->Release();
        env_ = nullptr;
    }
}

}
