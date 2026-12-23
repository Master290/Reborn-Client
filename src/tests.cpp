#include "cloud_sync.hpp"
#include "config.hpp"
#include "game.hpp"
#include "game_installer.hpp"
#include "hwid.hpp"
#include "protocol.hpp"
#include "updater.hpp"
#include "utf.hpp"
#include "verifier.hpp"
#include "workshop_sync.hpp"
#include <bcrypt.h>
#include <array>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <vector>

namespace fs = std::filesystem;

namespace {

[[noreturn]] void require_fail(const char* file, int line, const char* expr) {
    std::cerr << "[FAIL] " << file << ":" << line << ": REQUIRE(" << expr << ") failed\n";
    std::exit(1);
}

#define REQUIRE(expr) \
    do { \
        if (!(expr)) { \
            require_fail(__FILE__, __LINE__, #expr); \
        } \
    } while (0)

std::string read_file_str(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream ss;
    ss << ifs.rdbuf();
    return ss.str();
}

std::optional<std::wstring> get_env_w(const wchar_t* name) {
    DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0) return std::nullopt;
    std::wstring val(needed, L'\0');
    DWORD got = GetEnvironmentVariableW(name, val.data(), needed);
    if (got == 0 || got >= needed) return std::nullopt;
    val.resize(got);
    if (val.empty()) return std::nullopt;
    return val;
}

std::string bytes_to_hex(const uint8_t* data, size_t len) {
    static const char* kHex = "0123456789abcdef";
    std::string out(len * 2, '0');
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = kHex[(data[i] >> 4) & 0xF];
        out[i * 2 + 1] = kHex[data[i] & 0xF];
    }
    return out;
}

struct EphemeralEcdsaP256 {
    BCRYPT_ALG_HANDLE ecdsa_alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    std::string pubkey_xy_hex;

    EphemeralEcdsaP256() {
        if (BCryptOpenAlgorithmProvider(&ecdsa_alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) != 0) return;
        if (BCryptGenerateKeyPair(ecdsa_alg, &key, 256, 0) != 0) return;
        if (BCryptFinalizeKeyPair(key, 0) != 0) return;

        DWORD cb_pub = 0;
        if (BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &cb_pub, 0) != 0 ||
            cb_pub != sizeof(BCRYPT_ECCKEY_BLOB) + 64) {
            return;
        }
        std::vector<uint8_t> blob(cb_pub);
        if (BCryptExportKey(key, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob.data(), cb_pub, &cb_pub, 0) != 0) {
            return;
        }
        pubkey_xy_hex = bytes_to_hex(blob.data() + sizeof(BCRYPT_ECCKEY_BLOB), 64);
    }

    ~EphemeralEcdsaP256() {
        if (key) BCryptDestroyKey(key);
        if (ecdsa_alg) BCryptCloseAlgorithmProvider(ecdsa_alg, 0);
    }

    bool valid() const { return key != nullptr && pubkey_xy_hex.size() == 128; }

    std::string sign_hex(std::string_view payload) const {
        if (!valid()) return {};
        BCRYPT_ALG_HANDLE sha_alg = nullptr;
        BCRYPT_HASH_HANDLE hash = nullptr;
        std::array<uint8_t, 32> digest{};
        bool hashed = false;
        if (BCryptOpenAlgorithmProvider(&sha_alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 && sha_alg) {
            DWORD obj_len = 0, cb = 0;
            if (BCryptGetProperty(sha_alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len),
                                  sizeof(obj_len), &cb, 0) == 0) {
                std::vector<uint8_t> obj(obj_len);
                if (BCryptCreateHash(sha_alg, &hash, obj.data(), obj_len, nullptr, 0, 0) == 0 && hash) {
                    if ((payload.empty() ||
                         BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(payload.data())),
                                        static_cast<ULONG>(payload.size()), 0) == 0) &&
                        BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0) == 0) {
                        hashed = true;
                    }
                }
            }
        }
        if (hash) BCryptDestroyHash(hash);
        if (sha_alg) BCryptCloseAlgorithmProvider(sha_alg, 0);
        if (!hashed) return {};

        DWORD cb_sig = 0;
        if (BCryptSignHash(key, nullptr, digest.data(), static_cast<ULONG>(digest.size()),
                           nullptr, 0, &cb_sig, 0) != 0 || cb_sig != 64) {
            return {};
        }
        std::array<uint8_t, 64> sig{};
        if (BCryptSignHash(key, nullptr, digest.data(), static_cast<ULONG>(digest.size()),
                           sig.data(), static_cast<ULONG>(sig.size()), &cb_sig, 0) != 0 || cb_sig != 64) {
            return {};
        }
        return bytes_to_hex(sig.data(), sig.size());
    }
};

bool env_has_prefix(const std::vector<wchar_t>& block, std::wstring_view prefix) {
    size_t i = 0;
    while (i < block.size() && block[i] != L'\0') {
        size_t start = i;
        while (i < block.size() && block[i] != L'\0') ++i;
        std::wstring_view entry(block.data() + start, i - start);
        if (entry.size() >= prefix.size() && entry.compare(0, prefix.size(), prefix) == 0) {
            return true;
        }
        if (i < block.size()) ++i;
    }
    return false;
}

}

int main() {

    REQUIRE(config::sanitize_web_base_url("http://127.0.0.1:8080/") == "http://127.0.0.1:8080");
    REQUIRE(config::sanitize_web_base_url("http://localhost:8080/") == "http://localhost:8080");
    REQUIRE(config::sanitize_web_base_url("http://[::1]:8080/") == "http://[::1]:8080");
    REQUIRE(config::sanitize_web_base_url("  https://csreborn.gg///  ") == "https://csreborn.gg");
    REQUIRE(config::sanitize_web_base_url("http://csreborn.gg") == config::kDefaultWebBaseUrl);
    REQUIRE(config::sanitize_web_base_url("http://evil.com:8080") == config::kDefaultWebBaseUrl);
    REQUIRE(config::sanitize_web_base_url("http://127.0.0.1.evil.com") == config::kDefaultWebBaseUrl);
    REQUIRE(config::sanitize_web_base_url("http://127.0.0.1@evil.com") == config::kDefaultWebBaseUrl);
    REQUIRE(config::sanitize_web_base_url("http://localhost\\@evil.com") == config::kDefaultWebBaseUrl);
    REQUIRE(config::sanitize_web_base_url("javascript:alert(1)") == config::kDefaultWebBaseUrl);
    REQUIRE(config::sanitize_web_base_url("file:///C:/Windows") == config::kDefaultWebBaseUrl);
    REQUIRE(config::migrate_web_url("http://127.0.0.1:8080", 1) == config::kDefaultWebBaseUrl);
    REQUIRE(config::migrate_web_url("http://localhost:8080", 1) == config::kDefaultWebBaseUrl);
    REQUIRE(config::migrate_web_url("https://custom.rbrn.cc", 1) == "https://custom.rbrn.cc");
    REQUIRE(config::migrate_web_url("http://127.0.0.1:8080", 2) == "http://127.0.0.1:8080");
    {
        auto o1 = config::parse_url_origin("https://CSReborn.GG:443/store");
        auto o2 = config::parse_url_origin("https://csreborn.gg/market");
        auto o3 = config::parse_url_origin("https://csreborn.gg:8443/market");
        REQUIRE(o1.has_value() && o2.has_value() && o3.has_value());
        REQUIRE(*o1 == *o2);
        REQUIRE(*o1 != *o3);
        REQUIRE(o1->serialized() == "https://csreborn.gg");
        REQUIRE(!config::parse_url_origin("http://127.0.0.1@evil.com/").has_value());
        REQUIRE(!config::parse_url_origin("javascript:alert(1)").has_value());
    }
    {
        auto def_cfg = config::LauncherConfig::make_default();
        REQUIRE(def_cfg.auto_login == true);
        REQUIRE(def_cfg.cloud_sync_enabled == true);
        REQUIRE(def_cfg.auto_check_updates == true);
        REQUIRE(def_cfg.last_manifest_published_at == 0);
        REQUIRE(def_cfg.to_json().value("auto_login", false) == true);
        REQUIRE(def_cfg.to_json().value("cloud_sync_enabled", false) == true);
        def_cfg.cloud_sync_enabled = false;
        REQUIRE(def_cfg.to_json().value("cloud_sync_enabled", true) == false);
        REQUIRE(def_cfg.local_playtime_seconds == 0);
        REQUIRE(def_cfg.to_json().value("local_playtime_seconds", 999u) == 0u);
    }

    {
        auto opts = game::parse_launch_options("-novid -console +name \"John Doe\" -tickrate 128");
        REQUIRE(opts.size() == 6);
        REQUIRE(opts[0] == "-novid");
        REQUIRE(opts[3] == "John Doe");
        REQUIRE(opts[5] == "128");

        REQUIRE(game::quote_win32_arg(L"") == L"\"\"");
        REQUIRE(game::quote_win32_arg(L"-novid") == L"-novid");
        REQUIRE(game::quote_win32_arg(L"John Doe") == L"\"John Doe\"");
        REQUIRE(game::quote_win32_arg(L"C:\\Program Files\\") == L"\"C:\\Program Files\\\\\"");
        REQUIRE(game::quote_win32_arg(L"a\\\"b") == L"\"a\\\\\\\"b\"");
        REQUIRE(game::quote_win32_arg(L"a\\b c") == L"\"a\\b c\"");
        REQUIRE(game::quote_win32_arg(L"foo bar\\\\") == L"\"foo bar\\\\\\\\\"");

        REQUIRE(!game::is_safe_game_dir("\\\\evil-server\\share", false));
        REQUIRE(!game::is_safe_game_dir("//evil-server/share", false));
        REQUIRE(!game::is_safe_game_dir("\\\\?\\UNC\\evil-server\\share", false));
        REQUIRE(!game::is_safe_game_dir("\\\\.\\PhysicalDrive0", false));
        REQUIRE(!game::is_safe_game_dir("C:\\Games\\..\\Windows", false));
        REQUIRE(!game::is_safe_game_dir("C:/Games/../Windows", false));
        REQUIRE(!game::is_safe_game_dir("C:\\Games\\CSReborn:ads", false));
        REQUIRE(game::is_safe_game_dir("D:\\Games\\CSReborn", false));

        const std::string nul_cookie("abc\0def", 7);
        REQUIRE(game::is_safe_overlay_cookie("valid_Session-Token.0123/+="));
        REQUIRE(!game::is_safe_overlay_cookie(""));
        REQUIRE(!game::is_safe_overlay_cookie(nul_cookie));
        REQUIRE(!game::is_safe_overlay_cookie("abc;evil=1"));
        REQUIRE(!game::is_safe_overlay_cookie("abc,def"));
        REQUIRE(!game::is_safe_overlay_cookie("abc\"def"));
        REQUIRE(!game::is_safe_overlay_cookie("abc\\def"));
        REQUIRE(!game::is_safe_overlay_cookie("abc def"));
        REQUIRE(!game::is_safe_overlay_cookie("abc\r\ndef"));
        REQUIRE(!game::is_safe_overlay_cookie("abc\x7F" "def"));
        REQUIRE(!game::is_safe_overlay_cookie("abc\x80" "def"));

        auto env_nul = game::build_child_env(nul_cookie);
        REQUIRE(env_has_prefix(env_nul, L"SteamNoOverlayUIDrawing=1"));
        REQUIRE(!env_has_prefix(env_nul, L"CSREBORN_OVERLAY_COOKIE="));

        auto env_semi = game::build_child_env("abc;evil=1");
        REQUIRE(!env_has_prefix(env_semi, L"CSREBORN_OVERLAY_COOKIE="));

        auto env_ok = game::build_child_env("ok_cookie_42");
        REQUIRE(env_has_prefix(env_ok, L"CSREBORN_OVERLAY_COOKIE=ok_cookie_42"));

        std::cout << "[TEST] Launch options, Win32 quoting, overlay_cookie & game_dir validation PASS\n";
    }

    fs::path tmp = fs::temp_directory_path() / L"csreborn_verifier_ut";
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp / L"bin", ec);

    auto write_bytes = [](const fs::path& p, const std::string& data) {
        std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
        ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
    };

    const std::string payload_ok = "CSReborn-Engine-Binary-Payload-OK!";
    const std::string payload_tamper_orig = "CSReborn-Client-DLL-Original-Bytes";
    const std::string payload_tamper_flip = "CSReborn-Client-DLL-Original-ByteZ";
    write_bytes(tmp / L"bin" / L"ok.dll", payload_ok);
    write_bytes(tmp / L"bin" / L"tampered.dll", payload_tamper_orig);
    write_bytes(tmp / L"bin" / L"truncated.dll", "1234567890");

    std::array<uint8_t, 32> h_ok{}, h_tamper{}, h_trunc{};
    uint64_t sz_ok = 0, sz_tamper = 0, sz_trunc = 0;
    DWORD werr = 0;
    REQUIRE(verifier::sha256_file_cng((tmp / L"bin" / L"ok.dll").wstring(), h_ok, sz_ok, nullptr, nullptr, werr));
    REQUIRE(verifier::sha256_file_cng((tmp / L"bin" / L"tampered.dll").wstring(), h_tamper, sz_tamper, nullptr, nullptr, werr));
    REQUIRE(verifier::sha256_file_cng((tmp / L"bin" / L"truncated.dll").wstring(), h_trunc, sz_trunc, nullptr, nullptr, werr));

    write_bytes(tmp / L"bin" / L"tampered.dll", payload_tamper_flip);
    write_bytes(tmp / L"bin" / L"truncated.dll", "1234");

    std::vector<verifier::ManifestEntry> synth = {
        {verifier::Category::Reborn, sz_ok, h_ok, "bin/ok.dll"},
        {verifier::Category::Reborn, sz_tamper, h_tamper, "bin/tampered.dll"},
        {verifier::Category::Bin, sz_trunc, h_trunc, "bin/truncated.dll"},
        {verifier::Category::Content, 42, h_ok, "bin/missing.vpk"},
    };
    auto srep = verifier::verify_directory(tmp.string(), synth, nullptr, nullptr, 2);
    REQUIRE(srep.total == 4);
    REQUIRE(srep.passed == 1);
    REQUIRE(srep.failed == 3);
    REQUIRE(srep.missing == 1);
    REQUIRE(srep.corrupted == 2);
    REQUIRE(srep.issues.size() == 3);
    REQUIRE(srep.issues[0].status == verifier::FileStatus::HashMismatch);
    REQUIRE(srep.issues[1].status == verifier::FileStatus::SizeMismatch);
    REQUIRE(srep.issues[2].status == verifier::FileStatus::Missing);

    {
        const std::string bad_tsv =
            "bin\t123abc\t" + std::string(64, 'a') + "\tbin/bad1.dll\n"
            "bin\t99999999999999999999999999\t" + std::string(64, 'a') + "\tbin/bad2.dll\n"
            "bin\t\t" + std::string(64, 'a') + "\tbin/bad3.dll\n"
            "bin\t42\t" + std::string(64, 'a') + "\tbin/good.dll\n";
        auto parsed_entries = verifier::parse_manifest(bad_tsv);
        REQUIRE(parsed_entries.size() == 1);
        REQUIRE(parsed_entries[0].rel_path == "bin/good.dll");
        REQUIRE(parsed_entries[0].expected_size == 42);
    }

    fs::remove_all(tmp, ec);
    std::cout << "[TEST] Synthetic tamper detection & manifest parser PASS\n";

    auto env_game_dir_w = get_env_w(L"CSREBORN_LOCAL_GAME_DIR");
    auto env_manifest_path_w = get_env_w(L"CSREBORN_MANIFEST_PATH");
    if (env_game_dir_w.has_value()) {
        fs::path manifest_path = env_manifest_path_w.has_value()
            ? fs::path(*env_manifest_path_w)
            : (fs::current_path() / L"assets" / L"manifest.tsv");
        REQUIRE(fs::is_regular_file(manifest_path));
        auto entries = verifier::parse_manifest(read_file_str(manifest_path));
        REQUIRE(!entries.empty());

        const std::string env_game_dir_utf8 = utf::to_utf8(*env_game_dir_w);
        auto rep = verifier::verify_directory(env_game_dir_utf8, entries, nullptr, nullptr, 4);
        std::cout << "[TEST] Full local SHA-256 verify (" << env_game_dir_utf8 << "): "
                  << rep.passed << "/" << rep.total
                  << " (reborn=" << rep.reborn_passed << "/" << rep.reborn_total
                  << ", bin=" << rep.bin_passed << "/" << rep.bin_total
                  << ", content=" << rep.content_passed << "/" << rep.content_total
                  << ") in " << (rep.elapsed_ms / 1000.0) << "s (" << rep.avg_mbps << " MB/s)\n";
        if (rep.failed > 0) {
            for (const auto& iss : rep.issues) {
                std::cerr << "  FAIL: " << iss.rel_path << " -> " << iss.note << "\n";
            }
        }
        REQUIRE(rep.failed == 0);
    } else {
        std::cout << "[TEST] Full local install SHA-256 verify skipped (set CSREBORN_LOCAL_GAME_DIR to run)\n";
    }

    {
        using namespace workshop_sync;
        REQUIRE(is_safe_map_slug("de_tuscan_2018"));
        REQUIRE(!is_safe_map_slug("../evil"));
        REQUIRE(!is_safe_map_slug("sub/map"));
        REQUIRE(!is_safe_map_slug("map.bsp"));
        REQUIRE(!is_safe_map_slug(""));

        REQUIRE(is_safe_preview_url(""));
        REQUIRE(is_safe_preview_url("/uploads/previews/map_42.jpg"));
        REQUIRE(!is_safe_preview_url("/uploads/previews/%2e%2e/secret.jpg"));
        REQUIRE(!is_safe_preview_url("/uploads/previews/a.jpg?foo=1"));
        REQUIRE(!is_safe_preview_url("/uploads/previews/a.jpg#frag"));
        REQUIRE(!is_safe_preview_url("/uploads/previews/a\\b.jpg"));
        REQUIRE(!is_safe_preview_url("/uploads/previews/a\nb.jpg"));

        const std::uint8_t good_vbsp[8] = {'V','B','S','P', 21, 0, 0, 0};
        const std::uint8_t bad_zip[8]   = {'P','K', 3, 4, 20, 0, 0, 0};
        const std::uint8_t bad_ver[8]   = {'V','B','S','P', 99, 0, 0, 0};
        REQUIRE(is_valid_vbsp_prefix(good_vbsp, sizeof(good_vbsp)));
        REQUIRE(!is_valid_vbsp_prefix(bad_zip, sizeof(bad_zip)));
        REQUIRE(!is_valid_vbsp_prefix(bad_ver, sizeof(bad_ver)));

        nlohmann::json valid_j = {
            {"id", 42},
            {"title", "de_tuscan"},
            {"map_slug", "de_tuscan"},
            {"file_name", "de_tuscan.bsp"},
            {"file_size_bytes", 2048000},
            {"file_sha256", std::string(64, 'a')},
            {"download_url", "/workshop/download/42"},
            {"preview_url", "/uploads/previews/de_tuscan.jpg"},
        };
        SubscriptionItem parsed;
        REQUIRE(parse_and_validate_item(valid_j, parsed));
        REQUIRE(parsed.id == 42 && parsed.file_name == "de_tuscan.bsp");

        auto zip_j = valid_j; zip_j["file_name"] = "de_tuscan.zip";
        REQUIRE(!parse_and_validate_item(zip_j, parsed));

        auto trav_j = valid_j; trav_j["map_slug"] = "..\\evil";
        REQUIRE(!parse_and_validate_item(trav_j, parsed));

        auto ssrf_j = valid_j; ssrf_j["download_url"] = "https://evil.com/pwn.bsp";
        REQUIRE(!parse_and_validate_item(ssrf_j, parsed));

        auto prev_j = valid_j; prev_j["preview_url"] = "/uploads/previews/%2e%2e/pwn.jpg";
        REQUIRE(!parse_and_validate_item(prev_j, parsed));

        auto huge_j = valid_j; huge_j["file_size_bytes"] = 999999999ull;
        REQUIRE(!parse_and_validate_item(huge_j, parsed));

        std::cout << "[TEST] Workshop sync BSP-only & path-traversal security tests PASS\n";
    }

    {
        using namespace protocol;
        REQUIRE(is_valid_password_token("mix_pass_1"));
        REQUIRE(is_valid_password_token("abc-123"));
        REQUIRE(!is_valid_password_token("-insecure"));
        REQUIRE(!is_valid_password_token("-dev"));
        REQUIRE(!is_valid_password_token("+exec"));
        REQUIRE(!is_valid_password_token("+quit"));
        REQUIRE(!is_valid_password_token("-"));

        auto c1 = parse_uri("csreborn://launch");
        REQUIRE(c1.valid() && c1.kind == CommandKind::Launch);
        auto c2 = parse_uri("csreborn://run/730");
        REQUIRE(c2.valid() && c2.kind == CommandKind::Launch);
        auto c3 = parse_uri("csreborn://connect/185.12.34.56:27015/mix_pass_1");
        REQUIRE(c3.valid() && c3.kind == CommandKind::Connect);
        REQUIRE(c3.connect_host == "185.12.34.56" && c3.connect_port == 27015 && c3.connect_password == "mix_pass_1");
        auto args = c3.build_connect_launch_args();
        REQUIRE(args.size() == 4 && args[0] == "+connect" && args[1] == "185.12.34.56:27015" && args[2] == "+password");

        auto c4 = parse_uri("csreborn://connect/play.csreborn.gg:27016");
        REQUIRE(c4.valid() && c4.connect_host == "play.csreborn.gg" && c4.connect_port == 27016);
        auto c5 = parse_uri("csreborn://open/settings/cloud");
        REQUIRE(c5.valid() && c5.kind == CommandKind::OpenRoute && c5.route == "settings_cloud");
        auto c6 = parse_uri("csreborn://open/profile/76561199378288627");
        REQUIRE(c6.valid() && c6.route == "profile" && c6.target_id == "76561199378288627");
        auto c7 = parse_uri("csreborn://open/workshop/42");
        REQUIRE(c7.valid() && c7.route == "workshop_item" && c7.target_id == "42");
        auto c8 = parse_uri("csreborn://check-updates");
        REQUIRE(c8.valid() && c8.kind == CommandKind::CheckUpdates);
        auto c9 = parse_uri("csreborn://inspect/S76561199378288627A483D9842105729134561");
        REQUIRE(c9.valid() && c9.kind == CommandKind::Inspect && c9.inspect_token == "S76561199378288627A483D9842105729134561");
        auto iargs = c9.build_inspect_launch_args();
        REQUIRE(iargs.size() == 2 && iargs[0] == "+csgo_econ_action_preview" && iargs[1] == "S76561199378288627A483D9842105729134561");
        auto c10 = parse_uri("csreborn://inspect/M42A483D1234567890123456789");
        REQUIRE(c10.valid() && c10.kind == CommandKind::Inspect && c10.inspect_token == "M42A483D1234567890123456789");

        auto c11 = parse_uri("csreborn://inspect/s76561199378288627a483d1");
        REQUIRE(c11.valid() && c11.kind == CommandKind::Inspect && c11.inspect_token == "S76561199378288627A483D1");

        REQUIRE(!parse_uri("csreborn://inspect/S76561199378288627A483D1;quit").valid());
        REQUIRE(!parse_uri("csreborn://inspect/S76561199378288627A483D1 +quit").valid());
        REQUIRE(!parse_uri("csreborn://inspect/S12345A483D1").valid());
        REQUIRE(!parse_uri("csreborn://inspect/M0A483D1").valid());
        REQUIRE(!parse_uri("csreborn://inspect/M42A0D1").valid());
        REQUIRE(!parse_uri("csreborn://inspect/X76561199378288627A483D1").valid());
        REQUIRE(!parse_uri("csreborn://inspect/M42A483").valid());
        REQUIRE(!parse_uri("csreborn://inspect/M42A483D1/extra").valid());
        REQUIRE(!parse_uri("csreborn://connect/1.2.3.4:27015;quit").valid());
        REQUIRE(!parse_uri("csreborn://connect/1.2.3.4:27015/a\"+quit").valid());
        REQUIRE(!parse_uri("csreborn://connect/1.2.3.4:27015/bad%3Bquit").valid());
        REQUIRE(!parse_uri("csreborn://connect/1.2.3.4:27015/-insecure").valid());
        REQUIRE(!parse_uri("csreborn://connect/1.2.3.4:27015/+exec").valid());
        REQUIRE(!parse_uri("csreborn://connect/1.2.3.4:99999").valid());
        REQUIRE(!parse_uri("csreborn://connect/1.2.3.4:0").valid());
        REQUIRE(!parse_uri("csreborn://connect/999.1.1.1:27015").valid());
        REQUIRE(!parse_uri("csreborn://connect/-evil.com:27015").valid());
        REQUIRE(!parse_uri("csreborn://open/profile/../../admin").valid());
        REQUIRE(!parse_uri("csreborn://open/profile/12345").valid());
        REQUIRE(!parse_uri("csreborn://run/440").valid());
        REQUIRE(!parse_uri("javascript:alert(1)").valid());
        REQUIRE(!parse_uri("csreborn://launch\r\n+quit").valid());
        std::cout << "[TEST] csreborn:// URI protocol security & parser tests PASS\n";
    }

    {
        using namespace updater;
        REQUIRE(is_safe_update_url("/api/updates/files/csreborn-launcher_b101.exe"));
        REQUIRE(!is_safe_update_url("https://evil.com/pwn.exe"));
        REQUIRE(!is_safe_update_url("/api/updates/files/../secret.pkcs8"));
        REQUIRE(is_safe_game_rel_path("csgo/resource/flash/mainmenuselectpanel.swf"));
        REQUIRE(is_safe_game_rel_path("csgo/console.cfg"));
        REQUIRE(is_safe_game_rel_path("bin/com10.dll"));
        REQUIRE(!is_safe_game_rel_path("../csgo.exe"));
        REQUIRE(!is_safe_game_rel_path("C:/Windows/System32/cmd.exe"));
        REQUIRE(!is_safe_game_rel_path("bin\\evil.dll"));
        REQUIRE(!is_safe_game_rel_path("bin/file.dll:ads"));

        REQUIRE(!is_safe_game_rel_path("CON"));
        REQUIRE(!is_safe_game_rel_path("bin/con.dll"));
        REQUIRE(!is_safe_game_rel_path("CON .dll"));
        REQUIRE(!is_safe_game_rel_path("csgo/CON .dll"));
        REQUIRE(!is_safe_game_rel_path("csgo/NUL"));
        REQUIRE(!is_safe_game_rel_path("NUL .png"));
        REQUIRE(!is_safe_game_rel_path("csgo/NUL   .png"));
        REQUIRE(!is_safe_game_rel_path("csgo/prn.cfg"));
        REQUIRE(!is_safe_game_rel_path("csgo/aux.txt.cfg"));
        REQUIRE(!is_safe_game_rel_path("COM0.txt"));
        REQUIRE(!is_safe_game_rel_path("csgo/COM0.txt"));
        REQUIRE(!is_safe_game_rel_path("csgo/LPT0.dll"));
        REQUIRE(!is_safe_game_rel_path("csgo/lpt0 .cfg"));
        REQUIRE(!is_safe_game_rel_path("csgo/COM1.dll"));
        REQUIRE(!is_safe_game_rel_path("csgo/lpt9.vpk"));
        REQUIRE(!is_safe_game_rel_path("csgo/file."));
        REQUIRE(!is_safe_game_rel_path("csgo/file "));
        REQUIRE(!is_safe_game_rel_path("csgo/dir./file.cfg"));
        REQUIRE(!is_safe_game_rel_path("csgo/dir /file.cfg"));
        REQUIRE(!is_safe_game_rel_path("csgo/\xD0\xBF\xD1\x80\xD0\xB8\xD0\xB2\xD0\xB5\xD1\x82.cfg"));
        REQUIRE(!is_safe_game_rel_path("csgo/COM\xC2\xB9.dll"));
        REQUIRE(!is_safe_game_rel_path("csgo/\x80.bin"));

        REQUIRE(kPinnedUpdatePubKeysHex.size() == 2);
        REQUIRE(kPinnedUpdatePubKeysHex[0] == std::string_view(kPinnedUpdatePubKeyHex));
        REQUIRE(kPinnedUpdatePubKeysHex[1] == std::string_view(kPinnedUpdatePubKey2Hex));
        REQUIRE(kPinnedUpdatePubKeysHex[0] != kPinnedUpdatePubKeysHex[1]);
        for (std::string_view pk : kPinnedUpdatePubKeysHex) {
            REQUIRE(pk.size() == 128);
            REQUIRE(is_valid_sha256_hex(pk.substr(0, 64)));
            REQUIRE(is_valid_sha256_hex(pk.substr(64, 64)));
        }

        REQUIRE(!verify_p256("{\"schema_version\":1}", std::string(128, '0')));
        REQUIRE(!verify_p256("{\"schema_version\":1}", std::string(128, '0'), kPinnedUpdatePubKey2Hex));

        {
            EphemeralEcdsaP256 signer;
            REQUIRE(signer.valid());

            constexpr int64_t kNow = 1790000000LL;
            auto make_signed_env = [&](uint64_t lbuild, uint64_t gbuild, int64_t published_at) -> std::string {
                nlohmann::json m = {
                    {"schema_version", 1},
                    {"launcher_build", lbuild},
                    {"launcher_version", "1.0.0"},
                    {"game_build", gbuild},
                    {"game_version", "1.36.5.1"},
                    {"published_at", published_at},
                    {"notes_en", "test"},
                    {"notes_ru", "test"},
                };
                const std::string m_str = m.dump();
                const std::string sig_hex = signer.sign_hex(m_str);
                REQUIRE(sig_hex.size() == 128);
                nlohmann::json env = {
                    {"ok", true},
                    {"manifest_json", m_str},
                    {"signature_hex", sig_hex},
                };
                return env.dump();
            };

            const std::string tmp_dir = fs::temp_directory_path().string();
            CheckResult cr;

            REQUIRE(verify_envelope(
                make_signed_env(10, 5, kNow), 10, 5, tmp_dir, cr,
                signer.pubkey_xy_hex, static_cast<uint64_t>(kNow - 60), kNow));
            REQUIRE(cr.ok && cr.signature_verified);

            REQUIRE(!verify_envelope(
                make_signed_env(10, 5, kNow - 10), 10, 5, tmp_dir, cr,
                signer.pubkey_xy_hex, static_cast<uint64_t>(kNow), kNow));
            REQUIRE(!cr.ok && cr.error == "rollback_rejected");

            REQUIRE(!verify_envelope(
                make_signed_env(10, 5, 0), 10, 5, tmp_dir, cr,
                signer.pubkey_xy_hex, 0, kNow));
            REQUIRE(!cr.ok && cr.error == "invalid_published_at");
            REQUIRE(!verify_envelope(
                make_signed_env(10, 5, 0), 10, 5, tmp_dir, cr,
                signer.pubkey_xy_hex, static_cast<uint64_t>(kNow), kNow));
            REQUIRE(!cr.ok && cr.error == "invalid_published_at");

            REQUIRE(!verify_envelope(
                make_signed_env(10, 5, kNow - (90LL * 86400LL) - 1), 10, 5, tmp_dir, cr,
                signer.pubkey_xy_hex, 0, kNow));
            REQUIRE(!cr.ok && cr.error == "manifest_timestamp_stale");

            REQUIRE(!verify_envelope(
                make_signed_env(10, 5, kNow + (24LL * 3600LL) + 1), 10, 5, tmp_dir, cr,
                signer.pubkey_xy_hex, 0, kNow));
            REQUIRE(!cr.ok && cr.error == "manifest_timestamp_future");

            REQUIRE(verify_envelope(
                make_signed_env(10, 5, kNow - (90LL * 86400LL)), 10, 5, tmp_dir, cr,
                signer.pubkey_xy_hex, 0, kNow));
            REQUIRE(verify_envelope(
                make_signed_env(10, 5, kNow + (24LL * 3600LL)), 10, 5, tmp_dir, cr,
                signer.pubkey_xy_hex, 0, kNow));

            REQUIRE(!verify_envelope(
                make_signed_env(9, 5, kNow), 10, 5, tmp_dir, cr,
                signer.pubkey_xy_hex, 0, kNow));
            REQUIRE(!cr.ok && cr.error == "downgrade_rejected");

            REQUIRE(is_safe_cdn_base_url("https://cdn-backup.rbrn.cc"));
            REQUIRE(is_safe_cdn_base_url("https://cdn.rbrn.cc/"));
            REQUIRE(is_safe_cdn_base_url("https://s3.buckets.ru/rbrn"));
            REQUIRE(!is_safe_cdn_base_url(""));
            REQUIRE(!is_safe_cdn_base_url("http://cdn.rbrn.cc"));
            REQUIRE(!is_safe_cdn_base_url("https://127.0.0.1/rbrn"));
            REQUIRE(!is_safe_cdn_base_url("https://localhost/rbrn"));
            REQUIRE(!is_safe_cdn_base_url("https://user@cdn.rbrn.cc"));
            REQUIRE(!is_safe_cdn_base_url("https://cdn.rbrn.cc?foo=1"));
            REQUIRE(!is_safe_cdn_base_url("https://cdn.rbrn.cc#frag"));
            REQUIRE(!is_safe_cdn_base_url("https://cdn.rbrn.cc/../secret"));
            REQUIRE(!is_safe_cdn_base_url("https://cdn.rbrn.cc//double"));

            REQUIRE(build_cdn_update_url("https://cdn.rbrn.cc/", "/api/updates/files/csreborn-launcher_b123.exe") ==
                    "https://cdn.rbrn.cc/updates/files/csreborn-launcher_b123.exe");
            REQUIRE(build_cdn_update_url("http://cdn.rbrn.cc", "/api/updates/files/a.exe").empty());
            REQUIRE(build_cdn_update_url("https://cdn.rbrn.cc", "/evil/path").empty());

            auto make_cdn_env = [&](const nlohmann::json& cdn_val) -> std::string {
                nlohmann::json m = {
                    {"schema_version", 1},
                    {"launcher_build", 10},
                    {"launcher_version", "1.0.23"},
                    {"game_build", 5},
                    {"game_version", "1.36.5.1"},
                    {"published_at", kNow},
                    {"notes_en", "test"},
                    {"notes_ru", "test"},
                    {"cdn_base_url", cdn_val},
                };
                const std::string m_str = m.dump();
                const std::string sig_hex = signer.sign_hex(m_str);
                nlohmann::json env = {{"ok", true}, {"manifest_json", m_str}, {"signature_hex", sig_hex}};
                return env.dump();
            };

            REQUIRE(verify_envelope(
                make_cdn_env("https://cdn.rbrn.cc/"), 10, 5, tmp_dir, cr,
                signer.pubkey_xy_hex, 0, kNow));
            REQUIRE(cr.ok && cr.manifest.cdn_base_url == "https://cdn.rbrn.cc");
            REQUIRE(cr.manifest.cdn_mirrors.size() == 1 && cr.manifest.cdn_mirrors[0] == "https://cdn.rbrn.cc");

            {
                nlohmann::json mm = {
                    {"schema_version", 1},
                    {"launcher_build", 10},
                    {"launcher_version", "1.0.24"},
                    {"game_build", 5},
                    {"game_version", "1.36.5.1"},
                    {"published_at", kNow},
                    {"notes_en", "test"},
                    {"notes_ru", "test"},
                    {"cdn_base_url", "https://cdn-east-eu.rbrn.cc/"},
                    {"cdn_mirrors", nlohmann::json::array({
                        "https://cdn-east-eu.rbrn.cc",
                        "https://cdn-backup.rbrn.cc/"
                    })},
                };
                const std::string ms = mm.dump();
                nlohmann::json env_mm = {{"ok", true}, {"manifest_json", ms}, {"signature_hex", signer.sign_hex(ms)}};
                REQUIRE(verify_envelope(env_mm.dump(), 10, 5, tmp_dir, cr, signer.pubkey_xy_hex, 0, kNow));
                REQUIRE(cr.ok);
                REQUIRE(cr.manifest.cdn_base_url == "https://cdn-east-eu.rbrn.cc");
                REQUIRE(cr.manifest.cdn_mirrors.size() == 2);
                REQUIRE(cr.manifest.cdn_mirrors[0] == "https://cdn-east-eu.rbrn.cc");
                REQUIRE(cr.manifest.cdn_mirrors[1] == "https://cdn-backup.rbrn.cc");

                mm["cdn_mirrors"] = nlohmann::json::array({"https://cdn-east-eu.rbrn.cc", "http://evil.example"});
                const std::string ms_bad = mm.dump();
                nlohmann::json env_bad = {{"ok", true}, {"manifest_json", ms_bad}, {"signature_hex", signer.sign_hex(ms_bad)}};
                REQUIRE(!verify_envelope(env_bad.dump(), 10, 5, tmp_dir, cr, signer.pubkey_xy_hex, 0, kNow));
                REQUIRE(!cr.ok && cr.error == "invalid_cdn_base_url");
            }

            REQUIRE(!verify_envelope(
                make_cdn_env("http://evil.example"), 10, 5, tmp_dir, cr,
                signer.pubkey_xy_hex, 0, kNow));
            REQUIRE(!cr.ok && cr.error == "invalid_cdn_base_url");

            REQUIRE(!verify_envelope(
                make_cdn_env(12345), 10, 5, tmp_dir, cr,
                signer.pubkey_xy_hex, 0, kNow));
            REQUIRE(!cr.ok && cr.error == "invalid_cdn_base_url");

            std::cout << "[TEST] Signed updater envelope anti-rollback, staleness & CDN tests PASS\n";
        }

        const std::string check_dir = env_game_dir_w.has_value()
            ? utf::to_utf8(*env_game_dir_w)
            : fs::temp_directory_path().string();
        auto live = check_for_updates("http://127.0.0.1:8080", check_dir, 1, kCurrentLauncherBuild);
        if (live.ok) {
            REQUIRE(live.signature_verified == true);
            std::cout << "[TEST] Live Rust->CNG ECDSA-P256 manifest verification PASS (launcher_build="
                      << live.manifest.launcher_build << ", game_build=" << live.manifest.game_build << ")\n";

            auto dg = check_for_updates("http://127.0.0.1:8080", check_dir, 999999, 999999);
            REQUIRE(!dg.ok && dg.error == "downgrade_rejected");
            std::cout << "[TEST] Auto-updater anti-downgrade check PASS\n";
        } else {
            std::cout << "[TEST] Live server check skipped (" << live.error << ")\n";
        }
    }

    {
        using namespace cloud_sync;
        REQUIRE(safe_baseline_path("../../evil").empty());
        REQUIRE(safe_baseline_path("76561199378288627/../../evil").empty());
        REQUIRE(safe_baseline_path("not_a_steamid").empty());
        REQUIRE(safe_baseline_path("").empty());
        REQUIRE(!safe_baseline_path("76561199378288627").empty());

        auto bad_sid_res = perform_sync("http://127.0.0.1:8080", "valid_cookie", "../../evil", "D:\\Games\\CSReborn", SyncMode::StatusOnly);
        REQUIRE(!bad_sid_res.ok && bad_sid_res.error == "invalid_steamid64");

        auto bad_ck_res = perform_sync("http://127.0.0.1:8080", "abc\r\nX-Evil: 1", "76561199378288627", "D:\\Games\\CSReborn", SyncMode::StatusOnly);
        REQUIRE(!bad_ck_res.ok && bad_ck_res.error == "invalid_session_cookie");

        std::string canon;
        REQUIRE(valid_cloud_path("local/config.cfg", canon) && canon == "local/config.cfg");
        REQUIRE(valid_cloud_path("local/Video.TXT", canon) && canon == "local/video.txt");
        REQUIRE(valid_cloud_path("local/videodefaults.txt", canon) && canon == "local/videodefaults.txt");
        REQUIRE(valid_cloud_path("local/buypresets_ct.vdf", canon) && canon == "local/buypresets_ct.vdf");
        REQUIRE(valid_cloud_path("game/autoexec.cfg", canon) && canon == "game/autoexec.cfg");
        REQUIRE(valid_cloud_path("game/practice.cfg", canon) && canon == "game/practice.cfg");

        REQUIRE(!valid_cloud_path("../config.cfg", canon));
        REQUIRE(!valid_cloud_path("local/../evil.cfg", canon));
        REQUIRE(!valid_cloud_path("local/sub/config.cfg", canon));
        REQUIRE(!valid_cloud_path("local/payload.exe", canon));
        REQUIRE(!valid_cloud_path("local/cs2_user_convars_0_slot0.vcfg", canon));
        REQUIRE(!valid_cloud_path("local/video.change1795684236.txt", canon));
        REQUIRE(!valid_cloud_path("game/gamemode_competitive.cfg", canon));
        REQUIRE(!valid_cloud_path("game/server.cfg", canon));
        REQUIRE(!valid_cloud_path("game/valve.rc", canon));

        const std::string hA(64, 'a'), hB(64, 'b'), hC(64, 'c');
        std::unordered_map<std::string, FileEntry> base = {
            {"local/config.cfg", {"local/config.cfg", hA, 100, 1000, 1}},
        };
        std::unordered_map<std::string, FileEntry> loc_same = base;
        std::unordered_map<std::string, FileEntry> loc_mod = {
            {"local/config.cfg", {"local/config.cfg", hB, 110, 2000, 1}},
        };
        std::unordered_map<std::string, FileEntry> rem_mod = {
            {"local/config.cfg", {"local/config.cfg", hC, 120, 2100, 2}},
        };

        auto p1 = compute_sync_plan(base, loc_mod, base, SyncMode::PreLaunch);
        REQUIRE(p1.uploads.size() == 1 && p1.downloads.empty() && p1.conflicts.empty());

        auto p2 = compute_sync_plan(base, loc_same, rem_mod, SyncMode::PreLaunch);
        REQUIRE(p2.downloads.size() == 1 && p2.uploads.empty() && p2.conflicts.empty());

        auto p3 = compute_sync_plan(base, loc_mod, rem_mod, SyncMode::PreLaunch);
        REQUIRE(p3.conflicts.size() == 1 && p3.uploads.empty() && p3.downloads.empty());

        auto p4 = compute_sync_plan(base, loc_mod, rem_mod, SyncMode::PostExit);
        REQUIRE(p4.uploads.size() == 1 && p4.conflicts.empty());

        auto p5 = compute_sync_plan(base, loc_mod, rem_mod, SyncMode::ForceUploadLocal);
        REQUIRE(p5.uploads.size() == 1 && p5.conflicts.empty());
        auto p6 = compute_sync_plan(base, loc_mod, rem_mod, SyncMode::ForceDownloadCloud);
        REQUIRE(p6.downloads.size() == 1 && p6.conflicts.empty());

        std::cout << "[TEST] Steam Cloud CFG security & 3-way conflict resolution tests PASS\n";
    }

    {
        using namespace game_installer;
        REQUIRE(encode_url_rel_path("bin/csreborn_gc.dll") == "bin/csreborn_gc.dll");
        REQUIRE(encode_url_rel_path("bin/prefabs/prefabs hl2/npc_metrocop_assault.vmf") ==
                "bin/prefabs/prefabs%20hl2/npc_metrocop_assault.vmf");

        EphemeralEcdsaP256 kp;
        REQUIRE(kp.valid());
        const std::string empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        const std::string hello_sha = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
        const int64_t now_ts = 1795726201;

        nlohmann::json payload = {
            {"schema_version", 1},
            {"game_build", 1},
            {"game_version", "1.36.3.7-reborn.1"},
            {"published_at", now_ts},
            {"total_files", 3},
            {"total_bytes", 5ull + 385152000ull},
            {"files", {
                {{"c", "content"}, {"p", "csgo/cfg/listenserver.cfg"}, {"s", 0}, {"h", empty_sha}},
                {{"c", "bin"}, {"p", "platform/shaders/fxc/character_ps30.vcs"}, {"s", 385152000ull}, {"h", hello_sha}},
                {{"c", "reborn"}, {"p", "bin/csreborn_gc.dll"}, {"s", 5}, {"h", hello_sha}},
            }},
        };
        const std::string m_str = payload.dump();
        const std::string sig = kp.sign_hex(m_str);
        REQUIRE(sig.size() == 128);

        nlohmann::json env = {
            {"ok", true},
            {"alg", "ECDSA-P256-SHA256-FIXED"},
            {"pubkey_hex", kp.pubkey_xy_hex},
            {"manifest_json", m_str},
            {"signature_hex", sig},
        };
        DistManifest parsed;
        std::string err;
        REQUIRE(verify_game_manifest(env.dump(), parsed, err, kp.pubkey_xy_hex, now_ts));
        REQUIRE(parsed.files.size() == 3);
        REQUIRE(parsed.game_build == 1);

        nlohmann::json bad_env = env;
        bad_env["manifest_json"] = m_str + " ";
        REQUIRE(!verify_game_manifest(bad_env.dump(), parsed, err, kp.pubkey_xy_hex, now_ts));
        REQUIRE(err == "invalid_signature");

        nlohmann::json trav = payload;
        trav["files"][0]["p"] = "../evil.dll";
        const std::string t_str = trav.dump();
        nlohmann::json trav_env = {
            {"ok", true}, {"manifest_json", t_str}, {"signature_hex", kp.sign_hex(t_str)},
        };
        REQUIRE(!verify_game_manifest(trav_env.dump(), parsed, err, kp.pubkey_xy_hex, now_ts));
        REQUIRE(err == "unsafe_file_path");

        nlohmann::json dup = payload;
        dup["files"][1]["p"] = "BIN/CSREBORN_GC.DLL";
        const std::string d_str = dup.dump();
        nlohmann::json dup_env = {
            {"ok", true}, {"manifest_json", d_str}, {"signature_hex", kp.sign_hex(d_str)},
        };
        REQUIRE(!verify_game_manifest(dup_env.dump(), parsed, err, kp.pubkey_xy_hex, now_ts));
        REQUIRE(err == "duplicate_file_path");

        fs::path tmp_dir = fs::temp_directory_path() / "csreborn_inst_scan_test";
        std::error_code ec;
        fs::remove_all(tmp_dir, ec);
        fs::create_directories(tmp_dir / "csgo" / "cfg", ec);
        fs::create_directories(tmp_dir / "bin", ec);
        { std::ofstream f(tmp_dir / "csgo" / "cfg" / "listenserver.cfg", std::ios::binary); }

        { std::ofstream f(tmp_dir / "bin" / "csreborn_gc.dll", std::ios::binary); f << "hellX"; }
        REQUIRE(verify_game_manifest(env.dump(), parsed, err, kp.pubkey_xy_hex, now_ts));
        size_t skipped = 0;
        const std::string tmp_dir_u8 = utf::to_utf8(tmp_dir.wstring());
        clear_scan_cache_for_dir(tmp_dir_u8);
        auto pending = scan_pending_files(tmp_dir_u8, parsed, nullptr, skipped, nullptr, false);
        REQUIRE(skipped == 1);
        REQUIRE(pending.size() == 2);
        REQUIRE(pending[0].category == "reborn" && pending[0].rel_path == "bin/csreborn_gc.dll");
        REQUIRE(pending[1].category == "bin");
        clear_scan_cache_for_dir(tmp_dir_u8);
        fs::remove_all(tmp_dir, ec);

        {
            fs::path qtmp = fs::temp_directory_path() / L"csreborn_quick_scan_ut";
            const std::string qtmp_u8 = utf::to_utf8(qtmp.wstring());
            clear_scan_cache_for_dir(qtmp_u8);
            fs::remove_all(qtmp, ec);
            fs::create_directories(qtmp / L"csgo", ec);
            fs::create_directories(qtmp / L"csgo" / L"resource" / L"flash", ec);
            fs::create_directories(qtmp / L"bin", ec);

            const size_t big_sz = 1500 * 1024;
            std::vector<uint8_t> big_buf(big_sz);
            for (size_t i = 0; i < big_sz; ++i) big_buf[i] = static_cast<uint8_t>((i * 31 + 7) & 0xFF);

            const fs::path big_vpk = qtmp / L"csgo" / L"pak01_000.vpk";
            const fs::path big_swf = qtmp / L"csgo" / L"resource" / L"flash" / L"sharedlib.swf";
            const fs::path reborn_dll = qtmp / L"bin" / L"csreborn_gc.dll";
            { std::ofstream f(big_vpk, std::ios::binary); f.write(reinterpret_cast<const char*>(big_buf.data()), big_sz); }
            { std::ofstream f(big_swf, std::ios::binary); f.write(reinterpret_cast<const char*>(big_buf.data()), big_sz); }
            { std::ofstream f(reborn_dll, std::ios::binary); f.write("hello", 5); }

            std::string qhex;
            REQUIRE(hash_file_quick(big_vpk.wstring(), big_sz, qhex));
            REQUIRE(qhex.size() == 64);

            std::array<uint8_t, 32> full_dig{};
            uint64_t full_sz = 0;
            DWORD werr = 0;
            REQUIRE(verifier::sha256_file_cng(big_vpk.wstring(), full_dig, full_sz, nullptr, nullptr, werr));
            const std::string full_hex = verifier::hex_prefix(full_dig, 64);

            DistManifest qm;
            qm.game_build = 2;
            qm.files = {
                DistFile{"content", "csgo/pak01_000.vpk", big_sz, full_hex, qhex},

                DistFile{"content", "csgo/resource/flash/sharedlib.swf", big_sz, full_hex, qhex},

                DistFile{"reborn", "bin/csreborn_gc.dll", 5, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", ""},
            };
            qm.total_files = qm.files.size();

            size_t qskip = 0;
            auto qp = scan_pending_files(qtmp_u8, qm, nullptr, qskip, nullptr, false);
            REQUIRE(qskip == 3);
            REQUIRE(qp.empty());

            const size_t tamper_offs[4] = {12, big_sz / 3 + 100, (big_sz * 2) / 3 + 200, big_sz - 16};
            for (size_t off : tamper_offs) {
                auto mod = big_buf;
                mod[off] ^= 0x55;
                { std::ofstream f(big_vpk, std::ios::binary | std::ios::trunc); f.write(reinterpret_cast<const char*>(mod.data()), big_sz); }
                auto qp_bad = scan_pending_files(qtmp_u8, qm, nullptr, qskip, nullptr, false);
                REQUIRE(qp_bad.size() == 1);
                REQUIRE(qp_bad[0].rel_path == "csgo/pak01_000.vpk");
            }

            { std::ofstream f(big_vpk, std::ios::binary | std::ios::trunc); f.write(reinterpret_cast<const char*>(big_buf.data()), big_sz); }

            {
                auto mod = big_buf;
                mod[128 * 1024] ^= 0x5A;
                { std::ofstream f(big_vpk, std::ios::binary | std::ios::trunc); f.write(reinterpret_cast<const char*>(mod.data()), big_sz); }
                auto qp_full = scan_pending_files(qtmp_u8, qm, nullptr, qskip, nullptr, false);
                REQUIRE(qp_full.size() == 1);
                REQUIRE(qp_full[0].rel_path == "csgo/pak01_000.vpk");

                { std::ofstream f(big_vpk, std::ios::binary | std::ios::trunc); f.write(reinterpret_cast<const char*>(big_buf.data()), big_sz); }
            }

            {
                auto mod = big_buf;
                mod[128 * 1024] ^= 0xAA;
                std::ofstream f(big_swf, std::ios::binary | std::ios::trunc);
                f.write(reinterpret_cast<const char*>(mod.data()), big_sz);
                auto qp_swf = scan_pending_files(qtmp_u8, qm, nullptr, qskip, nullptr, true);
                REQUIRE(qp_swf.size() == 1);
                REQUIRE(qp_swf[0].rel_path == "csgo/resource/flash/sharedlib.swf");
            }

            const fs::path bin_dll = qtmp / L"bin" / L"tier0.dll";
            { std::ofstream f(bin_dll, std::ios::binary | std::ios::trunc); f.write("hello", 5); }
            qm.files.push_back(DistFile{"bin", "bin/tier0.dll", 5, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", ""});
            qm.total_files = qm.files.size();
            { std::ofstream f(big_swf, std::ios::binary | std::ios::trunc); f.write(reinterpret_cast<const char*>(big_buf.data()), big_sz); }
            auto qp_ok = scan_pending_files(qtmp_u8, qm, nullptr, qskip, nullptr, true);
            REQUIRE(qp_ok.empty());

            { std::ofstream f(reborn_dll, std::ios::binary | std::ios::trunc); f.write("hellX", 5); }
            { std::ofstream f(bin_dll, std::ios::binary | std::ios::trunc); f.write("hellY", 5); }
            auto qp_reb = scan_pending_files(qtmp_u8, qm, nullptr, qskip, nullptr, true);
            REQUIRE(qp_reb.size() == 2);
            REQUIRE(qp_reb[0].rel_path == "bin/csreborn_gc.dll");
            REQUIRE(qp_reb[1].rel_path == "bin/tier0.dll");

            clear_scan_cache_for_dir(qtmp_u8);
            fs::remove_all(qtmp, ec);
        }

        REQUIRE(!game::has_non_ascii_path("D:\\Games\\CSReborn"));
        REQUIRE(game::has_non_ascii_path("C:\\\xD0\x98\xD0\xB3\xD1\x80\xD1\x8B\\CSReborn"));

        fs::path inst_tmp = fs::temp_directory_path() / L"csreborn_is_installed_ut";
        fs::remove_all(inst_tmp, ec);
        fs::create_directories(inst_tmp / L"bin", ec);
        fs::create_directories(inst_tmp / L"csgo" / L"bin", ec);
        fs::create_directories(inst_tmp / L"csgo" / L"resource" / L"flash", ec);
        auto touch_str = [](const fs::path& p, const std::string& s) {
            std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
            ofs.write(s.data(), static_cast<std::streamsize>(s.size()));
        };
        touch_str(inst_tmp / L"CSReborn.exe", "MZ");
        touch_str(inst_tmp / L"csgo.exe", "MZ");
        touch_str(inst_tmp / L"bin" / L"csreborn_gc.dll", "MZ");
        touch_str(inst_tmp / L"bin" / L"engine.dll", "MZ");
        touch_str(inst_tmp / L"csgo" / L"bin" / L"client.dll", "MZ");
        touch_str(inst_tmp / L"csgo" / L"pak01_dir.vpk", "VPK");
        touch_str(inst_tmp / L"csgo" / L"steam.inf", "PatchVersion=1.38.7.9\n");
        touch_str(inst_tmp / L"csgo" / L"resource" / L"flash" / L"mainmenu.swf", "CWS");
        touch_str(inst_tmp / L"csgo" / L"resource" / L"flash" / L"inventorypanel.swf", "CWS");
        touch_str(inst_tmp / L"csgo" / L"resource" / L"flash" / L"mainmenuselectpanel.swf", "CWS");
        const std::string inst_utf8 = utf::to_utf8(inst_tmp.wstring());
        REQUIRE(!game::is_game_installed(inst_utf8));

        touch_str(inst_tmp / L"csgo" / L"steam.inf", "PatchVersion=1.36.3.7\nVersionDate=May 31 2018\n");
        REQUIRE(game::is_game_installed(inst_utf8));

        fs::remove(inst_tmp / L"csgo" / L"steam.inf", ec);
        fs::remove(inst_tmp / L"csgo" / L"resource" / L"flash" / L"inventorypanel.swf", ec);
        REQUIRE(game::is_game_installed(inst_utf8));

        fs::remove(inst_tmp / L"csgo" / L"resource" / L"flash" / L"mainmenu.swf", ec);
        REQUIRE(!game::is_game_installed(inst_utf8));
        REQUIRE(game::has_partial_game_install(inst_utf8));
        fs::remove_all(inst_tmp, ec);
        REQUIRE(!game::has_partial_game_install(inst_utf8));

        auto drives = game::list_drives();
        REQUIRE(!drives.empty());
        for (const auto& d : drives) {
            REQUIRE(d.drive_root.size() == 3 && d.drive_root[1] == ':' && d.drive_root[2] == '\\');
            REQUIRE(!game::has_non_ascii_path(d.default_path));
            REQUIRE(game::is_safe_game_dir(d.default_path, false));
            REQUIRE(game::get_free_disk_space_bytes(d.default_path) > 0);
        }
        REQUIRE(game::get_free_disk_space_bytes("\\\\server\\share\\CSReborn") == 0);
        REQUIRE(game::get_free_disk_space_bytes("") == 0);

        auto read_env_str = [](const wchar_t* name) -> std::string {
            wchar_t buf[1024]{};
            DWORD len = GetEnvironmentVariableW(name, buf, 1024);
            if (len == 0 || len >= 1024) return {};
            return utf::to_utf8(std::wstring(buf, len));
        };
        const std::string bench_m = read_env_str(L"CSREBORN_BENCH_MANIFEST");
        if (!bench_m.empty()) {
            const std::string bench_dir = read_env_str(L"CSREBORN_BENCH_GAME_DIR");
            REQUIRE(!bench_dir.empty());
            std::ifstream mf(fs::path(utf::to_wide(bench_m)), std::ios::binary);
            REQUIRE(mf.is_open());
            std::string raw((std::istreambuf_iterator<char>(mf)), std::istreambuf_iterator<char>());

            auto doc = nlohmann::json::parse(raw);
            doc["ok"] = true;
            DistManifest bm;
            std::string berr;
            REQUIRE(verify_game_manifest(doc.dump(), bm, berr, updater::kPinnedUpdatePubKeyHex));
            clear_scan_cache_for_dir(bench_dir);
            size_t sk1 = 0;
            auto t0 = std::chrono::steady_clock::now();
            auto p1 = scan_pending_files(bench_dir, bm, nullptr, sk1, nullptr, false);
            auto t1 = std::chrono::steady_clock::now();
            size_t sk2 = 0;
            auto p2 = scan_pending_files(bench_dir, bm, nullptr, sk2, nullptr, true);
            auto t2 = std::chrono::steady_clock::now();
            auto ms1 = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
            auto ms2 = std::chrono::duration_cast<std::chrono::milliseconds>(t2 - t1).count();
            std::cout << "[BENCH] Real 16.35GB scan (" << bm.total_files << " files): "
                      << "uncached_verify=" << ms1 << " ms (skipped=" << sk1 << ", pending=" << p1.size() << "), "
                      << "cached_resume=" << ms2 << " ms (skipped=" << sk2 << ", pending=" << p2.size() << ")\n";
            REQUIRE(sk1 == bm.total_files && p1.empty());
            REQUIRE(sk2 == bm.total_files && p2.empty());
        }

        {
            nlohmann::json zero_pub = payload;
            zero_pub["published_at"] = 0;
            const std::string zp_str = zero_pub.dump();
            nlohmann::json zp_env = {{"ok", true}, {"manifest_json", zp_str}, {"signature_hex", kp.sign_hex(zp_str)}};
            REQUIRE(!verify_game_manifest(zp_env.dump(), parsed, err, kp.pubkey_xy_hex, now_ts));
            REQUIRE(err == "invalid_published_at");

            REQUIRE(!verify_game_manifest(env.dump(), parsed, err, kp.pubkey_xy_hex, now_ts,
                                                    static_cast<uint64_t>(now_ts + 60), 0));
            REQUIRE(err == "rollback_rejected");

            REQUIRE(!verify_game_manifest(env.dump(), parsed, err, kp.pubkey_xy_hex, now_ts,
                                                    static_cast<uint64_t>(now_ts), 2));
            REQUIRE(err == "downgrade_rejected");

            REQUIRE(verify_game_manifest(env.dump(), parsed, err, kp.pubkey_xy_hex, now_ts,
                                                   static_cast<uint64_t>(now_ts), 1));
            REQUIRE(parsed.cdn_base_url.empty());

            nlohmann::json cdn_ok = payload;
            cdn_ok["cdn_base_url"] = "https://cdn-east-eu.rbrn.cc/";
            cdn_ok["cdn_mirrors"] = nlohmann::json::array({
                "https://cdn-east-eu.rbrn.cc/",
                "https://cdn-backup.rbrn.cc/"
            });
            const std::string cdn_ok_str = cdn_ok.dump();
            nlohmann::json cdn_ok_env = {{"ok", true}, {"manifest_json", cdn_ok_str}, {"signature_hex", kp.sign_hex(cdn_ok_str)}};
            REQUIRE(verify_game_manifest(cdn_ok_env.dump(), parsed, err, kp.pubkey_xy_hex, now_ts));
            REQUIRE(parsed.cdn_base_url == "https://cdn-east-eu.rbrn.cc");
            REQUIRE(parsed.cdn_mirrors.size() == 2);
            REQUIRE(parsed.cdn_mirrors[0] == "https://cdn-east-eu.rbrn.cc");
            REQUIRE(parsed.cdn_mirrors[1] == "https://cdn-backup.rbrn.cc");

            {
                auto ord = rank_mirrors({{true, 45.0}, {true, 160.0}});
                REQUIRE(ord.size() == 2 && ord[0] == 0 && ord[1] == 1);
            }

            {
                auto ord = rank_mirrors({{true, 120.0}, {true, 90.0}});
                REQUIRE(ord.size() == 2 && ord[0] == 0 && ord[1] == 1);
            }

            {
                auto ord = rank_mirrors({{true, 1800.0}, {true, 80.0}});
                REQUIRE(ord.size() == 2 && ord[0] == 1 && ord[1] == 0);
            }

            {
                auto ord = rank_mirrors({{false, 0.0}, {true, 95.0}});
                REQUIRE(ord.size() == 2 && ord[0] == 1 && ord[1] == 0);
            }

            {
                auto ord = rank_mirrors({{false, 0.0}, {false, 0.0}});
                REQUIRE(ord.size() == 2 && ord[0] == 0 && ord[1] == 1);
            }

            nlohmann::json cdn_bad = payload;
            cdn_bad["cdn_base_url"] = "http://cdn.evil.example";
            const std::string cdn_bad_str = cdn_bad.dump();
            nlohmann::json cdn_bad_env = {{"ok", true}, {"manifest_json", cdn_bad_str}, {"signature_hex", kp.sign_hex(cdn_bad_str)}};
            REQUIRE(!verify_game_manifest(cdn_bad_env.dump(), parsed, err, kp.pubkey_xy_hex, now_ts));
            REQUIRE(err == "invalid_cdn_base_url");
        }

        std::cout << "[TEST] Full-game ECDSA installer, differential scanner, install location & Scaleform pre-launch checks PASS\n";
    }

    {
        REQUIRE(updater::kCurrentLauncherBuild == 124);
        REQUIRE(std::string_view(updater::kCurrentLauncherVersion) == "1.0.24");

        auto s1 = game::filter_launch_opts("-novid -web https://evil.example -tickrate 128 -gc evil:27015 +fps_max 400");
        REQUIRE(s1.size() == 5);
        REQUIRE(s1[0] == "-novid");
        REQUIRE(s1[1] == "-tickrate");
        REQUIRE(s1[2] == "128");
        REQUIRE(s1[3] == "+fps_max");
        REQUIRE(s1[4] == "400");

        auto s2 = game::filter_launch_opts("-web=https://evil.example --web https://x.com +web=https://y.com -gc=1.2.3.4:99 +gc=5.6.7.8:27015 -console\r\n");
        REQUIRE(s2.size() == 1 && s2[0] == "-console");

        {
            auto upd_http = updater::check_for_updates("http://evil.example", "D:\\Games\\CSReborn", 1, updater::kCurrentLauncherBuild);
            REQUIRE(!upd_http.ok && upd_http.error == "invalid_url");
            auto inst_http = game_installer::install_or_repair_game("http://evil.example", "D:\\Games\\CSReborn", false, nullptr);
            REQUIRE(inst_http.stage == "error" && inst_http.error == "invalid_server_url");
            auto cld_http = cloud_sync::perform_sync("http://evil.example", "valid_cookie", "76561199378288627", "D:\\Games\\CSReborn", cloud_sync::SyncMode::StatusOnly);
            REQUIRE(!cld_http.ok && cld_http.status == "offline");
        }

        REQUIRE(!game::is_safe_game_dir("C:\\", false));
        REQUIRE(!game::is_safe_game_dir("D:\\", false));
        REQUIRE(!game::is_safe_game_dir("C:\\Windows", false));
        REQUIRE(!game::is_safe_game_dir("C:\\Windows\\System32", false));
        REQUIRE(game::is_safe_game_dir("D:\\Games\\CSReborn", false));

        REQUIRE(game::is_safe_external_url("https://beta-de.rbrn.cc/store"));
        REQUIRE(game::is_safe_external_url("http://127.0.0.1:8080/test"));
        REQUIRE(!game::is_safe_external_url("http://evil.example/phish"));
        REQUIRE(!game::is_safe_external_url("javascript:alert(1)"));
        REQUIRE(!game::is_safe_external_url("file:///C:/Windows/win.ini"));
        REQUIRE(!game::is_safe_external_url("https://beta-de.rbrn.cc/a\"b"));
        REQUIRE(!game::is_safe_external_url("https://user@beta-de.rbrn.cc/"));
        REQUIRE(!game::is_safe_external_url("https://beta-de.rbrn.cc/a|calc"));

        const std::string bad_manifest =
            "bin\t10\t0000000000000000000000000000000000000000000000000000000000000000\t../evil.dll\n"
            "bin\t10\t0000000000000000000000000000000000000000000000000000000000000000\tC:/Windows/cmd.exe\n"
            "bin\t10\t0000000000000000000000000000000000000000000000000000000000000000\tbin/ok.dll\n";
        auto parsed_v = verifier::parse_manifest(bad_manifest);
        REQUIRE(parsed_v.size() == 1 && parsed_v[0].rel_path == "bin/ok.dll");

        std::string canon_out;
        REQUIRE(!cloud_sync::valid_cloud_path("local/con.cfg", canon_out));
        REQUIRE(!cloud_sync::valid_cloud_path("local/nul.cfg", canon_out));
        REQUIRE(!cloud_sync::valid_cloud_path("game/COM1.cfg", canon_out));
        REQUIRE(!cloud_sync::valid_cloud_path("local/LPT9.txt", canon_out));
        REQUIRE(cloud_sync::valid_cloud_path("local/config.cfg", canon_out));

        REQUIRE(!workshop_sync::is_safe_map_slug("con"));
        REQUIRE(!workshop_sync::is_safe_map_slug("nul"));
        REQUIRE(!workshop_sync::is_safe_map_slug("aux"));
        REQUIRE(!workshop_sync::is_safe_map_slug("prn"));
        REQUIRE(!workshop_sync::is_safe_map_slug("com1"));
        REQUIRE(!workshop_sync::is_safe_map_slug("lpt2"));
        REQUIRE(workshop_sync::is_safe_map_slug("de_dust2_2018"));

        std::cout << "[TEST] Security hardening regression tests PASS\n";
    }

    {

        for (const char* bad : {
                 "", "   ", "a", "ab", "abc", "123",
                 "0000", "FFFF", "11111111", "aaaaaaaa",
                 "00000000000000000000000000000000",
                 "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
                 "00000000-0000-0000-0000-000000000000",
                 "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
                 "To Be Filled By O.E.M.",
                 "  to be filled by o.e.m. \r\n",
                 "Default string",
                 "System Serial Number",
                 "System Product Name",
                 "Base Board Serial Number",
                 "Chassis Serial Number",
                 "Asset Tag",
                 "None",
                 "N/A",
                 "Not Applicable",
                 "Not Specified",
                 "Unknown",
                 "Standard",
                 "OEM",
                 "0123456789",
                 "123456789",
             }) {
            REQUIRE(hwid::is_generic_serial(bad));
        }

        for (const char* good : {
                 "MB-SN-998877",
                 "  NVME-ALPHA-01  ",
                 "a1b2c3d4-e5f6-4789-abcd-0123456789ab",
                 "S4EWNX0N123456K",
             }) {
            REQUIRE(!hwid::is_generic_serial(good));
        }

        hwid::RawInputs v1;
        v1.cpu_vendor = " GenuineIntel ";
        v1.cpu_signature = 0x000906ecu;
        v1.has_cpu_signature = true;
        v1.cpu_brand = "  Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz  ";
        v1.smbios_uuid_hex = "0123456789abcdef0123456789abcdef";
        v1.baseboard_serial = "  MB-SN-998877  ";
        v1.system_serial = " SYS-SN-112233 ";
        v1.physical_disk_serials = {
            " SATA-BETA-02 ",
            "NVME-ALPHA-01",
            "To Be Filled By O.E.M.",
            "nvme-alpha-01",
        };
        v1.machine_guid = " A1B2C3D4-E5F6-4789-ABCD-0123456789AB ";

        const auto fp1 = hwid::compute_v2_from_raw(v1);
        REQUIRE(fp1.cpu_hash == "a3b109a924ec5e06b8d8d2da49bf218b56c237f8dbda89ca0c77948492996dfe");
        REQUIRE(fp1.board_hash == "7686bedb8e37bd02e0209566ca3965939f4ead742d0ea40044a0ef2a344fe561");
        REQUIRE(fp1.disk_hash == "828c26984df66d15a9fdd47579775b70f48534b55e6d5fe2e33baedbc4e58e4b");
        REQUIRE(fp1.machine_guid_hash == "c13ae93ce9cfe4efc01894366d96cbbba08e846e24498f03e60900cfcc32b600");
        REQUIRE(fp1.hwid_hash == "e1021c468c80677cf45f0c8572565209c26936d4311368da7458f62e645f9946");
        REQUIRE(fp1.hwid_components ==
                "v=2;cpu=a3b109a924ec5e06b8d8d2da49bf218b56c237f8dbda89ca0c77948492996dfe"
                ";board=7686bedb8e37bd02e0209566ca3965939f4ead742d0ea40044a0ef2a344fe561"
                ";disk=828c26984df66d15a9fdd47579775b70f48534b55e6d5fe2e33baedbc4e58e4b"
                ";guid=c13ae93ce9cfe4efc01894366d96cbbba08e846e24498f03e60900cfcc32b600");
        REQUIRE(fp1.valid());

        hwid::RawInputs v2 = v1;
        v2.smbios_uuid_hex = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";
        v2.baseboard_serial = "To Be Filled By O.E.M.";
        v2.system_serial = "Default string";
        v2.physical_disk_serials = {"00000000", "Default string", "   "};
        const auto fp2 = hwid::compute_v2_from_raw(v2);
        REQUIRE(fp2.board_hash.empty());
        REQUIRE(fp2.disk_hash.empty());
        REQUIRE(fp2.cpu_hash == fp1.cpu_hash);
        REQUIRE(fp2.machine_guid_hash == fp1.machine_guid_hash);
        REQUIRE(fp2.hwid_hash == "e128e3e59d7e401c58123a7e37a83f3ea2a388db033d6edbd6fda2a6194a6081");
        REQUIRE(fp2.valid());

        hwid::RawInputs cpu_only;
        cpu_only.cpu_vendor = "GenuineIntel";
        cpu_only.cpu_signature = 0x000906ecu;
        cpu_only.has_cpu_signature = true;
        cpu_only.cpu_brand = "Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz";
        const auto fp_cpu_only = hwid::compute_v2_from_raw(cpu_only);
        REQUIRE(!fp_cpu_only.valid());

        REQUIRE(!hwid::verify_v2_fingerprint("0000000000000000000000000000000000000000000000000000000000000000", fp1.hwid_components));
        REQUIRE(!hwid::verify_v2_fingerprint(fp1.hwid_hash, "v=1;cpu=" + fp1.cpu_hash + ";board=" + fp1.board_hash + ";disk=" + fp1.disk_hash + ";guid=" + fp1.machine_guid_hash));
        REQUIRE(!hwid::verify_v2_fingerprint(fp1.hwid_hash, "v=2;cpu=" + fp1.cpu_hash.substr(0, 16) + ";board=" + fp1.board_hash + ";disk=" + fp1.disk_hash + ";guid=" + fp1.machine_guid_hash));
        REQUIRE(!hwid::verify_v2_fingerprint(fp1.hwid_hash, fp1.hwid_components + ";extra=1"));

        const auto bad_url_res = hwid::submit_hwid_v2("http://evil.example", "0123456789abcdef0123456789abcdef", fp1);
        REQUIRE(!bad_url_res.ok && !bad_url_res.transport_ok && bad_url_res.error == "insecure_url");
        const auto bad_ck_res = hwid::submit_hwid_v2("https://beta-de.rbrn.cc", "bad\r\ncookie", fp1);
        REQUIRE(!bad_ck_res.ok && bad_ck_res.unauthorized);
        const auto bad_fp_res = hwid::submit_hwid_v2("https://beta-de.rbrn.cc", "0123456789abcdef0123456789abcdef", fp_cpu_only);
        REQUIRE(!bad_fp_res.ok && !bad_fp_res.transport_ok && bad_fp_res.http_status == 0 && bad_fp_res.error == "invalid_hwid");

        const auto live1 = hwid::collect_v2();
        const auto live2 = hwid::collect_v2();
        REQUIRE(live1.valid());
        REQUIRE(live1.hwid_hash == live2.hwid_hash);
        REQUIRE(live1.hwid_components == live2.hwid_components);
        REQUIRE(live1.hwid_components.starts_with("v=2;"));
        std::cout << "[TEST] HWID V2 parity vectors, placeholder filters & live collection PASS "
                  << "(cpu=" << (!live1.cpu_hash.empty() ? "ok" : "empty")
                  << ", board=" << (!live1.board_hash.empty() ? "ok" : "empty")
                  << ", disk=" << (!live1.disk_hash.empty() ? "ok" : "empty")
                  << ", guid=" << (!live1.machine_guid_hash.empty() ? "ok" : "empty") << ")\n";
    }
    std::cout << "ALL C++ TESTS PASSED!\n";
    return 0;
}
