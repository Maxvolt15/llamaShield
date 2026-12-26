#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#if defined(_MSC_VER) && defined(_M_X64)
#include <intrin.h>
#endif

#include "URLNormalizer.hpp"
#include "binfuse/filter.hpp"
#include "coherent_memory_manager.hpp"

// ---------------------------------------------------------------------------
// Binary Fuse 8-bit Static Cold Filter (L3)
// ---------------------------------------------------------------------------
// Supports both in-memory construction and true zero-copy memory-mapped
// persistence via binfuse::filter8_sink / binfuse::filter8_source (mio::mmap).
// ---------------------------------------------------------------------------

class BinaryFuseWrapper {
public:
    BinaryFuseWrapper();
    ~BinaryFuseWrapper();

    bool build_from_keys(const std::vector<uint64_t>& keys, int numa_node = -1);
    bool contains(uint64_t key) const noexcept;
    bool contains_hash(const llamashield::URLHash& h) const noexcept { return contains(h.h1); }

    bool save_to_file(const std::string& path) const;
    bool load_from_file(const std::string& path, int numa_node = -1);

    bool is_ready() const noexcept { return static_cast<bool>(ram_filter_) || static_cast<bool>(mmap_filter_); }
    bool is_mmapped() const noexcept { return static_cast<bool>(mmap_filter_); }
    size_t get_memory_usage() const noexcept;

    static uint64_t hash_url(std::string_view url) noexcept;

private:
    std::unique_ptr<binfuse::filter8, CoherentMemoryManager::ObjectDeleter<binfuse::filter8>> ram_filter_;
    std::unique_ptr<binfuse::filter8_source> mmap_filter_;
};
