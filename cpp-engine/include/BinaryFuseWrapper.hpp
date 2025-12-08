#pragma once

#include <cstdint>
#include <vector>
#include <string>
#include <memory>

#if defined(_MSC_VER) && defined(_M_X64)
#    include <intrin.h>
#endif

#include "binfuse/filter.hpp"
#include "coherent_memory_manager.hpp"

class BinaryFuseWrapper {
public:
    BinaryFuseWrapper();
    ~BinaryFuseWrapper();

    bool build_from_keys(const std::vector<uint64_t>& keys, int numa_node = -1);
    bool contains(uint64_t key) const;
    bool save_to_file(const std::string& path) const;
    bool load_from_file(const std::string& path, int numa_node = -1);

    static uint64_t hash_url(const std::string& url);

private:
    std::unique_ptr<binfuse::filter8, CoherentMemoryManager::Deleter<binfuse::filter8>> filter_;
};