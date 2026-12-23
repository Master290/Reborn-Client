#pragma once
#include <array>
#include <cstdint>
#include <string_view>

namespace updater {

constexpr uint64_t kCurrentLauncherBuild = 124;
constexpr const char* kCurrentLauncherVersion = "1.0.24";

constexpr const char* kPinnedUpdatePubKeyHex =
    "239762c93b423fdcc17ed906fab022e1da387bb01bc9c7b7809620721c41f98c"
    "5b5499d7af88a45d4203f01b462d079de1963f5d4e661bd51423e8c0eb57d7ed";

constexpr const char* kPinnedUpdatePubKey2Hex =
    "16ec7ff9044b600314ca45ab8fbfb3909037cea157b4e777f3eb1d090d5b9199"
    "80f355a28d3b2a7d9c76a5f7d45744dc1c6f7116e5dc4da83b906cdc2429f0f9";

inline constexpr std::array<std::string_view, 2> kPinnedUpdatePubKeysHex = {
    kPinnedUpdatePubKeyHex,
    kPinnedUpdatePubKey2Hex,
};

}
