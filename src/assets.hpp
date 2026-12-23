#pragma once
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace assets {

struct EmbeddedAsset {
    const uint8_t* data = nullptr;
    size_t size = 0;
    const wchar_t* mime = L"application/octet-stream";
};

EmbeddedAsset lookup(std::string_view url_path);

}
