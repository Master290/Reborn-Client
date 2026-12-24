#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace protocol {

constexpr ULONG_PTR kCopyDataUriMagic = 0x43535255u;
constexpr size_t kMaxUriBytes = 1024;

enum class CommandKind : uint8_t {
    Invalid = 0,
    Launch,
    Connect,
    Inspect,
    OpenRoute,
    VerifyFiles,
    CheckUpdates,
};

struct ParsedCommand {
    CommandKind kind = CommandKind::Invalid;
    std::string raw_uri;

    std::string connect_host;
    uint16_t connect_port = 0;
    std::string connect_password;

    std::string inspect_token;

    std::string route;
    std::string target_id;

    std::string error;

    bool valid() const { return kind != CommandKind::Invalid; }

    std::vector<std::string> build_connect_launch_args() const;

    std::vector<std::string> build_inspect_launch_args() const;
};

bool is_valid_steamid64_str(std::string_view s);

bool is_valid_password_token(std::string_view pw);

bool is_valid_inspect_token(std::string_view token);

bool send_inspect_cmd(std::string_view token);

ParsedCommand parse_uri(std::string_view raw);

bool register_uri_scheme(std::string* out_error = nullptr);

bool is_protocol_registered();

bool send_uri_ipc(HWND target_hwnd, std::string_view uri);

}
