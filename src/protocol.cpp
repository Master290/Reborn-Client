#include "protocol.hpp"
#include "utf.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>

namespace protocol {

namespace {

std::string to_lower_ascii(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

bool has_forbidden_chars(std::string_view s) {
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7F) return true;
        if (c == '"' || c == '\'' || c == ';' || c == '|' || c == '&' ||
            c == '`' || c == '<' || c == '>' || c == '\\' || c == '$') {
            return true;
        }
    }
    if (s.find("..") != std::string_view::npos) return true;
    std::string low = to_lower_ascii(s);
    if (low.find("%00") != std::string::npos ||
        low.find("%0a") != std::string::npos ||
        low.find("%0d") != std::string::npos ||
        low.find("%22") != std::string::npos ||
        low.find("%3b") != std::string::npos) {
        return true;
    }
    return false;
}

bool is_all_digits(std::string_view s) {
    if (s.empty()) return false;
    for (unsigned char c : s) {
        if (c < '0' || c > '9') return false;
    }
    return true;
}

bool is_valid_ipv4(std::string_view host) {
    int parts = 0;
    size_t pos = 0;
    while (pos <= host.size()) {
        size_t dot = host.find('.', pos);
        std::string_view seg = (dot == std::string_view::npos)
            ? host.substr(pos)
            : host.substr(pos, dot - pos);
        if (seg.empty() || seg.size() > 3 || !is_all_digits(seg)) return false;
        if (seg.size() > 1 && seg[0] == '0') return false;
        int v = 0;
        auto [ptr, ec] = std::from_chars(seg.data(), seg.data() + seg.size(), v);
        if (ec != std::errc{} || ptr != seg.data() + seg.size() || v < 0 || v > 255) return false;
        parts++;
        if (dot == std::string_view::npos) break;
        pos = dot + 1;
    }
    return parts == 4;
}

bool is_valid_hostname(std::string_view host) {
    if (host.empty() || host.size() > 128) return false;
    if (is_valid_ipv4(host)) return true;
    if (host.front() == '-' || host.back() == '-' || host.front() == '.' || host.back() == '.') {
        return false;
    }
    bool prev_dot = false;
    bool has_alpha = false;
    for (unsigned char c : host) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '.';
        if (!ok) return false;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) has_alpha = true;
        if (c == '.') {
            if (prev_dot) return false;
            prev_dot = true;
        } else {
            prev_dot = false;
        }
    }

    return has_alpha;
}

std::wstring get_current_exe_path() {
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

std::vector<std::string> split_segments(std::string_view s) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < s.size()) {
        while (pos < s.size() && s[pos] == '/') pos++;
        if (pos >= s.size()) break;
        size_t next = s.find('/', pos);
        if (next == std::string_view::npos) {
            out.emplace_back(s.substr(pos));
            break;
        }
        out.emplace_back(s.substr(pos, next - pos));
        pos = next + 1;
    }
    return out;
}

bool write_reg_sz(HKEY parent, const wchar_t* subkey, const wchar_t* value_name, const std::wstring& data) {
    HKEY hk = nullptr;
    LONG rc = RegCreateKeyExW(parent, subkey, 0, nullptr, REG_OPTION_NON_VOLATILE,
                              KEY_SET_VALUE | KEY_CREATE_SUB_KEY, nullptr, &hk, nullptr);
    if (rc != ERROR_SUCCESS || !hk) return false;
    const DWORD bytes = static_cast<DWORD>((data.size() + 1) * sizeof(wchar_t));
    rc = RegSetValueExW(hk, value_name, 0, REG_SZ,
                        reinterpret_cast<const BYTE*>(data.c_str()), bytes);
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS;
}

}

bool is_valid_steamid64_str(std::string_view s) {
    if (s.size() != 17 || !is_all_digits(s)) return false;
    uint64_t val = 0;
    auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), val);
    if (ec != std::errc{} || ptr != s.data() + s.size()) return false;
    constexpr uint64_t kBase = 76561197960265728ull;
    return val > kBase && (val - kBase) <= 0xFFFFFFFFull;
}

bool is_valid_password_token(std::string_view pw) {
    if (pw.empty() || pw.size() > 64) return false;

    if (pw.front() == '-' || pw.front() == '+') return false;
    for (unsigned char c : pw) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

std::vector<std::string> ParsedCommand::build_connect_launch_args() const {
    if (kind != CommandKind::Connect || connect_host.empty() || connect_port == 0) {
        return {};
    }
    std::vector<std::string> args;
    args.push_back("+connect");
    args.push_back(connect_host + ":" + std::to_string(connect_port));
    if (!connect_password.empty()) {
        args.push_back("+password");
        args.push_back(connect_password);
    }
    return args;
}

bool is_valid_inspect_token(std::string_view token) {
    if (token.size() < 6 || token.size() > 64) return false;
    const char head = token[0];
    if (head != 'S' && head != 'M') return false;

    const size_t pos_a = token.find('A', 1);
    if (pos_a == std::string_view::npos || pos_a < 2) return false;
    const size_t pos_d = token.find('D', pos_a + 1);
    if (pos_d == std::string_view::npos || pos_d < pos_a + 2 || pos_d + 1 >= token.size()) return false;

    auto parse_u64 = [](std::string_view sv, uint64_t& out) -> bool {
        if (sv.empty() || sv.size() > 20 || !is_all_digits(sv)) return false;
        auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), out);
        return ec == std::errc{} && ptr == sv.data() + sv.size();
    };

    const std::string_view first_sv = token.substr(1, pos_a - 1);
    const std::string_view asset_sv = token.substr(pos_a + 1, pos_d - pos_a - 1);
    const std::string_view d_sv     = token.substr(pos_d + 1);

    uint64_t first_val = 0, asset_val = 0, d_val = 0;
    if (!parse_u64(first_sv, first_val)) return false;
    if (!parse_u64(asset_sv, asset_val)) return false;
    if (!parse_u64(d_sv, d_val)) return false;
    if (asset_val == 0) return false;

    if (head == 'S') {
        if (!is_valid_steamid64_str(first_sv)) return false;
    } else {
        if (first_val == 0) return false;
    }
    return true;
}

std::vector<std::string> ParsedCommand::build_inspect_launch_args() const {
    if (kind != CommandKind::Inspect || !is_valid_inspect_token(inspect_token)) {
        return {};
    }
    return {"+csgo_econ_action_preview", inspect_token};
}

bool send_inspect_cmd(std::string_view token) {
    if (!is_valid_inspect_token(token)) return false;

    constexpr const wchar_t* kPipeName = L"\\\\.\\pipe\\CSRebornInspectV1";
    HANDLE hPipe = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 2; ++attempt) {
        hPipe = CreateFileW(
            kPipeName,
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | FILE_FLAG_OVERLAPPED,
            nullptr);
        if (hPipe != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_PIPE_BUSY) return false;
        if (!WaitNamedPipeW(kPipeName, 500)) return false;
    }
    if (hPipe == INVALID_HANDLE_VALUE) return false;

    HWND game_hwnd = FindWindowW(L"Valve001", nullptr);
    if (game_hwnd) {
        DWORD game_pid = 0;
        GetWindowThreadProcessId(game_hwnd, &game_pid);
        if (game_pid != 0) {
            AllowSetForegroundWindow(game_pid);
        }
    }

    HANDLE hEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hEvt) {
        CloseHandle(hPipe);
        return false;
    }

    auto wait_overlapped = [&](OVERLAPPED& ov, DWORD& transferred, DWORD timeout_ms) -> bool {
        DWORD w = WaitForSingleObject(hEvt, timeout_ms);
        if (w == WAIT_OBJECT_0) {
            return GetOverlappedResult(hPipe, &ov, &transferred, FALSE) != FALSE;
        }
        CancelIoEx(hPipe, &ov);
        GetOverlappedResult(hPipe, &ov, &transferred, TRUE);
        return false;
    };

    std::string payload(token);
    payload.push_back('\n');
    DWORD written = 0;
    bool ok = false;

    OVERLAPPED ov_w{};
    ov_w.hEvent = hEvt;
    ResetEvent(hEvt);
    BOOL wr = WriteFile(hPipe, payload.data(), static_cast<DWORD>(payload.size()), &written, &ov_w);
    bool write_ok = false;
    if (wr) {
        write_ok = (written == payload.size());
    } else if (GetLastError() == ERROR_IO_PENDING) {
        write_ok = wait_overlapped(ov_w, written, 1500) && (written == payload.size());
    }

    if (write_ok) {
        char resp[32]{};
        DWORD read_bytes = 0;
        OVERLAPPED ov_r{};
        ov_r.hEvent = hEvt;
        ResetEvent(hEvt);
        BOOL rr = ReadFile(hPipe, resp, sizeof(resp) - 1, &read_bytes, &ov_r);
        bool read_ok = false;
        if (rr) {
            read_ok = true;
        } else if (GetLastError() == ERROR_IO_PENDING) {
            read_ok = wait_overlapped(ov_r, read_bytes, 1500);
        }
        if (read_ok && read_bytes >= 2 && resp[0] == 'O' && resp[1] == 'K') {
            ok = true;
        }
    }

    CloseHandle(hEvt);
    CloseHandle(hPipe);

    if (ok) {
        if (HWND fg_hwnd = game_hwnd ? game_hwnd : FindWindowW(L"Valve001", nullptr)) {
            if (IsIconic(fg_hwnd)) ShowWindow(fg_hwnd, SW_RESTORE);
            SetForegroundWindow(fg_hwnd);
        }
    }
    return ok;
}

ParsedCommand parse_uri(std::string_view raw) {
    ParsedCommand res;
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front()))) raw.remove_prefix(1);
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.back()))) raw.remove_suffix(1);
    if (raw.empty() || raw.size() > kMaxUriBytes) {
        res.error = "uri_length_invalid";
        return res;
    }
    if (has_forbidden_chars(raw)) {
        res.error = "uri_forbidden_chars";
        return res;
    }

    constexpr std::string_view kScheme = "csreborn://";
    if (raw.size() < kScheme.size() || to_lower_ascii(raw.substr(0, kScheme.size())) != kScheme) {
        res.error = "invalid_scheme";
        return res;
    }

    res.raw_uri = std::string(raw);
    std::string_view rest = raw.substr(kScheme.size());

    if (size_t q = rest.find_first_of("?#"); q != std::string_view::npos) {
        rest = rest.substr(0, q);
    }
    while (!rest.empty() && rest.back() == '/') rest.remove_suffix(1);

    auto segs = split_segments(rest);
    if (segs.empty()) {
        res.kind = CommandKind::OpenRoute;
        res.route = "library";
        return res;
    }

    const std::string verb = to_lower_ascii(segs[0]);

    if (verb == "launch") {
        if (segs.size() != 1) {
            res.error = "unexpected_args";
            return res;
        }
        res.kind = CommandKind::Launch;
        return res;
    }

    if (verb == "run") {
        if (segs.size() == 2 && segs[1] == "730") {
            res.kind = CommandKind::Launch;
            return res;
        }
        res.error = "unsupported_appid";
        return res;
    }

    if (verb == "connect") {
        if (segs.size() < 2 || segs.size() > 3) {
            res.error = "bad_connect_syntax";
            return res;
        }
        std::string_view addr = segs[1];
        size_t colon = addr.rfind(':');
        if (colon == std::string_view::npos || colon == 0 || colon + 1 >= addr.size()) {
            res.error = "missing_port";
            return res;
        }
        std::string_view host = addr.substr(0, colon);
        std::string_view port_sv = addr.substr(colon + 1);
        if (!is_valid_hostname(host) || !is_all_digits(port_sv) || port_sv.size() > 5) {
            res.error = "invalid_host_or_port";
            return res;
        }
        int port_num = 0;
        auto [ptr, ec] = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), port_num);
        if (ec != std::errc{} || ptr != port_sv.data() + port_sv.size() || port_num < 1 || port_num > 65535) {
            res.error = "invalid_port_range";
            return res;
        }
        std::string pw;
        if (segs.size() == 3) {
            if (!is_valid_password_token(segs[2])) {
                res.error = "invalid_password";
                return res;
            }
            pw = segs[2];
        }
        res.kind = CommandKind::Connect;
        res.connect_host = to_lower_ascii(host);
        res.connect_port = static_cast<uint16_t>(port_num);
        res.connect_password = std::move(pw);
        return res;
    }

    if (verb == "inspect") {
        if (segs.size() != 2) {
            res.error = "invalid_inspect_token";
            return res;
        }

        std::string canon = segs[1];
        for (char& ch : canon) {
            if (ch == 's' || ch == 'm' || ch == 'a' || ch == 'd') {
                ch = static_cast<char>(ch - 'a' + 'A');
            }
        }
        if (!is_valid_inspect_token(canon)) {
            res.error = "invalid_inspect_token";
            return res;
        }
        res.kind = CommandKind::Inspect;
        res.inspect_token = std::move(canon);
        return res;
    }

    if (verb == "verify") {
        res.kind = CommandKind::VerifyFiles;
        return res;
    }

    if (verb == "check-updates" || verb == "update") {
        res.kind = CommandKind::CheckUpdates;
        return res;
    }

    if (verb == "open" && segs.size() >= 2) {
        const std::string sub = to_lower_ascii(segs[1]);
        if (segs.size() == 2) {
            if (sub == "store" || sub == "library" || sub == "downloads" ||
                sub == "community" || sub == "market" || sub == "workshop" ||
                sub == "friends" || sub == "settings" || sub == "about") {
                res.kind = CommandKind::OpenRoute;
                res.route = (sub == "about") ? "settings_about" : sub;
                return res;
            }
            if (sub == "cloud") {
                res.kind = CommandKind::OpenRoute;
                res.route = "settings_cloud";
                return res;
            }
            if (sub == "updates") {
                res.kind = CommandKind::CheckUpdates;
                return res;
            }
        } else if (segs.size() == 3) {
            const std::string arg = segs[2];
            if (sub == "settings") {
                const std::string tab = to_lower_ascii(arg);
                if (tab == "cloud") {
                    res.kind = CommandKind::OpenRoute;
                    res.route = "settings_cloud";
                    return res;
                }
                if (tab == "about") {
                    res.kind = CommandKind::OpenRoute;
                    res.route = "settings_about";
                    return res;
                }
                if (tab == "general" || tab == "ingame" || tab == "screenshots" || tab == "local" || tab == "interface") {
                    res.kind = CommandKind::OpenRoute;
                    res.route = "settings_" + tab;
                    return res;
                }
            } else if (sub == "profile" || sub == "inventory" || sub == "chat") {
                if (is_valid_steamid64_str(arg)) {
                    res.kind = CommandKind::OpenRoute;
                    res.route = sub;
                    res.target_id = arg;
                    return res;
                }
                res.error = "invalid_steamid64";
                return res;
            } else if (sub == "workshop") {
                if (is_all_digits(arg) && arg.size() <= 16) {
                    uint64_t wid = 0;
                    auto [ptr, ec] = std::from_chars(arg.data(), arg.data() + arg.size(), wid);
                    if (ec == std::errc{} && ptr == arg.data() + arg.size() && wid > 0) {
                        res.kind = CommandKind::OpenRoute;
                        res.route = "workshop_item";
                        res.target_id = arg;
                        return res;
                    }
                }
                res.error = "invalid_workshop_id";
                return res;
            }
        }
    }

    res.error = "unknown_route";
    return res;
}

bool register_uri_scheme(std::string* out_error) {
    const std::wstring exe_path = get_current_exe_path();
    if (exe_path.empty()) {
        if (out_error) *out_error = "exe_path_unavailable";
        return false;
    }
    const std::wstring icon_val = L"\"" + exe_path + L"\",0";
    const std::wstring cmd_val  = L"\"" + exe_path + L"\" --uri \"%1\"";

    bool ok = true;
    ok = ok && write_reg_sz(HKEY_CURRENT_USER, L"Software\\Classes\\csreborn", nullptr, L"URL:Reborn Client");
    ok = ok && write_reg_sz(HKEY_CURRENT_USER, L"Software\\Classes\\csreborn", L"URL Protocol", L"");
    ok = ok && write_reg_sz(HKEY_CURRENT_USER, L"Software\\Classes\\csreborn\\Application", L"ApplicationName", L"Reborn Client");
    ok = ok && write_reg_sz(HKEY_CURRENT_USER, L"Software\\Classes\\csreborn\\DefaultIcon", nullptr, icon_val);
    ok = ok && write_reg_sz(HKEY_CURRENT_USER, L"Software\\Classes\\csreborn\\shell\\open\\command", nullptr, cmd_val);
    if (!ok && out_error) {
        *out_error = "registry_write_failed";
    }
    return ok;
}

bool is_protocol_registered() {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Classes\\csreborn\\shell\\open\\command",
                      0, KEY_READ, &hk) != ERROR_SUCCESS || !hk) {
        return false;
    }
    wchar_t buf[2048]{};
    DWORD cb = sizeof(buf) - sizeof(wchar_t);
    DWORD type = 0;
    LONG rc = RegQueryValueExW(hk, nullptr, nullptr, &type, reinterpret_cast<BYTE*>(buf), &cb);
    RegCloseKey(hk);
    if (rc != ERROR_SUCCESS || type != REG_SZ || cb < sizeof(wchar_t)) return false;
    size_t wlen = cb / sizeof(wchar_t);
    buf[wlen] = L'\0';
    while (wlen > 0 && buf[wlen - 1] == L'\0') --wlen;
    std::wstring val(buf, wlen);
    return val.find(L"--uri") != std::wstring::npos;
}

bool send_uri_ipc(HWND target_hwnd, std::string_view uri) {
    if (!target_hwnd || !IsWindow(target_hwnd)) return false;
    if (uri.empty() || uri.size() > kMaxUriBytes) return false;
    DWORD target_pid = 0;
    GetWindowThreadProcessId(target_hwnd, &target_pid);
    if (target_pid != 0) {
        AllowSetForegroundWindow(target_pid);
    }
    COPYDATASTRUCT cds{};
    cds.dwData = kCopyDataUriMagic;
    cds.cbData = static_cast<DWORD>(uri.size());
    cds.lpData = const_cast<char*>(uri.data());
    DWORD_PTR result = 0;
    return SendMessageTimeoutW(target_hwnd, WM_COPYDATA, 0, reinterpret_cast<LPARAM>(&cds),
                               SMTO_ABORTIFHUNG | SMTO_NORMAL, 3000, &result) != 0 && result != 0;
}

}
