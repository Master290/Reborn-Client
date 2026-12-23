#pragma once
#include <windows.h>
#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <vector>

namespace verifier {

enum class Category : uint8_t {
    Reborn = 0,
    Bin = 1,
    Content = 2,
};

const char* category_name(Category c);

struct ManifestEntry {
    Category category = Category::Content;
    uint64_t expected_size = 0;
    std::array<uint8_t, 32> expected_sha256{};
    std::string rel_path;
};

struct Progress {
    size_t done_files = 0;
    size_t total_files = 0;
    uint64_t bytes_done = 0;
    uint64_t bytes_total = 0;
    double speed_mbps = 0.0;
    size_t failed = 0;
    std::string current_file;

    nlohmann::json to_json() const;
};

enum class FileStatus : uint8_t {
    Ok = 0,
    Missing = 1,
    SizeMismatch = 2,
    HashMismatch = 3,
    ReadError = 4,
};

struct FileCheck {
    std::string rel_path;
    Category category = Category::Content;
    FileStatus status = FileStatus::Ok;
    uint64_t expected_size = 0;
    uint64_t actual_size = 0;
    std::string expected_hash_short;
    std::string actual_hash_short;
    std::string note;

    bool ok() const { return status == FileStatus::Ok; }
    nlohmann::json to_json() const;
};

struct Report {
    bool cancelled = false;
    std::string build_label = "CS:GO 1.36.3.7 (May 31 2018) + CS: Reborn";
    size_t total = 0;
    size_t passed = 0;
    size_t failed = 0;
    size_t missing = 0;
    size_t corrupted = 0;

    size_t reborn_total = 0;
    size_t reborn_passed = 0;
    size_t bin_total = 0;
    size_t bin_passed = 0;
    size_t content_total = 0;
    size_t content_passed = 0;

    uint64_t bytes_verified = 0;
    uint64_t bytes_total = 0;
    uint64_t elapsed_ms = 0;
    double avg_mbps = 0.0;

    size_t truncated_issues = 0;
    std::vector<FileCheck> issues;
    std::vector<FileCheck> highlights;

    nlohmann::json to_json() const;
};

std::vector<ManifestEntry> load_embedded_manifest();

std::vector<ManifestEntry> parse_manifest(std::string_view tsv);

bool sha256_file_cng(
    const std::wstring& full_path,
    std::array<uint8_t, 32>& out_hash,
    uint64_t& out_size,
    std::atomic<uint64_t>* bytes_counter,
    const std::atomic<bool>* cancel_flag,
    DWORD& out_win32_err
);

Report verify_directory(
    const std::string& game_dir,
    const std::vector<ManifestEntry>& manifest,
    const std::atomic<bool>* cancel_flag = nullptr,
    std::function<void(const Progress&)> on_progress = nullptr,
    unsigned int thread_count = 4
);

std::string hex_prefix(const std::array<uint8_t, 32>& digest, size_t hex_chars = 12);

}
