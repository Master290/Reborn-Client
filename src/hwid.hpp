#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace hwid {

struct RawInputs {
    std::string cpu_vendor;
    uint32_t cpu_signature = 0;
    bool has_cpu_signature = false;
    std::string cpu_brand;

    std::string smbios_uuid_hex;
    std::string baseboard_serial;
    std::string system_serial;

    std::vector<std::string> physical_disk_serials;
    std::string machine_guid;
};

struct FingerprintV2 {
    std::string hwid_hash;
    std::string hwid_components;
    std::string cpu_hash;
    std::string board_hash;
    std::string disk_hash;
    std::string machine_guid_hash;

    bool valid() const;
};

struct SubmitResult {
    bool transport_ok = false;
    unsigned long http_status = 0;
    bool ok = false;
    bool banned = false;
    bool unauthorized = false;
    std::string error;
    std::string ban_reason;
};

std::string trim_ascii(std::string_view s);
std::string normalize_serial(std::string_view s);
bool is_generic_serial(std::string_view raw);
bool is_lower_hex_64(std::string_view s);
std::string sha256_hex(std::string_view input);

FingerprintV2 compute_v2_from_raw(const RawInputs& raw);
bool verify_v2_fingerprint(std::string_view hwid_hash, std::string_view hwid_components);

FingerprintV2 collect_v2();

SubmitResult submit_hwid_v2(const std::string& web_base_url,
                            const std::string& session_cookie,
                            const FingerprintV2& fp);

}
