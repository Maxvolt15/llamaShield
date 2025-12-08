#include "BinaryFuseWrapper.hpp"
#include <xxhash.h>
#include <fstream>
#include <iostream>

BinaryFuseWrapper::BinaryFuseWrapper() : filter_(nullptr) {}

BinaryFuseWrapper::~BinaryFuseWrapper() {}

bool BinaryFuseWrapper::build_from_keys(const std::vector<uint64_t>& keys, int numa_node) {
    try {
        void* mem = CoherentMemoryManager::allocate_numa_local(sizeof(binfuse::filter8), numa_node);
        if (!mem) {
            std::cerr << "[BinaryFuseWrapper] Failed to allocate memory on NUMA node " << numa_node << std::endl;
            return false;
        }
        binfuse::filter8* filter = new (mem) binfuse::filter8(keys);
        filter_.reset(filter);
        return true;
    } catch (const std::exception& e) {
        std::cerr << "[BinaryFuseWrapper] Build failed: " << e.what() << std::endl;
        return false;
    }
}

bool BinaryFuseWrapper::contains(uint64_t key) const {
    return filter_ ? filter_->contains(key) : false;
}

bool BinaryFuseWrapper::save_to_file(const std::string& path) const {
    if (!filter_) return false;
    std::ofstream out(path, std::ios::binary);
    if (!out) return false;

    size_t size = filter_->serialization_bytes();
    std::vector<char> buffer(size);
    filter_->serialize(buffer.data());

    out.write(reinterpret_cast<const char*>(&size), sizeof(size));
    out.write(buffer.data(), size);
    
    std::cout << "[BinaryFuseWrapper] Saved " << size << " bytes to " << path << std::endl;
    return out.good();
}

bool BinaryFuseWrapper::load_from_file(const std::string& path, int numa_node) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;

    size_t size;
    in.read(reinterpret_cast<char*>(&size), sizeof(size));

    void* mem = CoherentMemoryManager::allocate_numa_local(size, numa_node);
    if (!mem) {
        std::cerr << "[BinaryFuseWrapper] Failed to allocate memory on NUMA node " << numa_node << std::endl;
        return false;
    }
    
    std::vector<char> buffer(size);
    in.read(buffer.data(), size);

    filter_.reset(new (mem) binfuse::filter8());
    filter_->deserialize(buffer.data());
    
    std::cout << "[BinaryFuseWrapper] Loaded " << size << " bytes from " << path << std::endl;
    return in.good();
}

uint64_t BinaryFuseWrapper::hash_url(const std::string& url) {
    return XXH3_64bits(url.data(), url.size());
}