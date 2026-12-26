#include "BinaryFuseWrapper.hpp"
#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>

BinaryFuseWrapper::BinaryFuseWrapper() = default;
BinaryFuseWrapper::~BinaryFuseWrapper() = default;

bool BinaryFuseWrapper::build_from_keys(const std::vector<uint64_t>& keys, int numa_node) {
    if (keys.empty()) {
        return false;
    }
    try {
        // Binary fuse construction requires unique 64-bit keys; deduplicate safely.
        std::vector<uint64_t> unique_keys = keys;
        std::sort(unique_keys.begin(), unique_keys.end());
        unique_keys.erase(std::unique(unique_keys.begin(), unique_keys.end()), unique_keys.end());

        void* mem = CoherentMemoryManager::allocate_numa_local(sizeof(binfuse::filter8), numa_node);
        if (!mem) {
            return false;
        }
        binfuse::filter8* built = nullptr;
        try {
            built = new (mem) binfuse::filter8(unique_keys);
        } catch (...) {
            CoherentMemoryManager::free_numa_local(mem, sizeof(binfuse::filter8));
            throw;
        }
        mmap_filter_.reset();
        ram_filter_.reset(built);
        return true;
    } catch (const std::exception& e) {
        std::cerr << "[BinaryFuseWrapper] Build failed: " << e.what() << std::endl;
        return false;
    }
}

bool BinaryFuseWrapper::contains(uint64_t key) const noexcept {
    if (mmap_filter_) {
        return mmap_filter_->contains(key);
    }
    if (ram_filter_) {
        return ram_filter_->contains(key);
    }
    return false;
}

bool BinaryFuseWrapper::save_to_file(const std::string& path) const {
    const binfuse::filter8* active = mmap_filter_
        ? static_cast<const binfuse::filter8*>(mmap_filter_.get())
        : ram_filter_.get();
    if (!active || !active->is_populated()) {
        return false;
    }
    try {
        const size_t ser_bytes = active->serialization_bytes();
        constexpr size_t header_len = 16; // Matches binfuse::persistent_filter header format
        const std::filesystem::path fp(path);
        {
            std::ofstream touch(fp, std::ios::binary | std::ios::trunc);
            if (!touch) return false;
        }
        std::filesystem::resize_file(fp, header_len + ser_bytes);

        std::error_code err;
        mio::mmap_sink sink;
        sink.map(fp.string(), err);
        if (err) {
            std::cerr << "[BinaryFuseWrapper] mmap save failed: " << err.message() << std::endl;
            return false;
        }
        std::memset(sink.data(), 0, header_len);
        std::memcpy(sink.data(), "binfuse08", 9);
        active->serialize(sink.data() + header_len);
        sink.sync(err);
        return !err;
    } catch (const std::exception& e) {
        std::cerr << "[BinaryFuseWrapper] Save failed: " << e.what() << std::endl;
        return false;
    }
}

bool BinaryFuseWrapper::load_from_file(const std::string& path, int /*numa_node*/) {
    try {
        auto source = std::make_unique<binfuse::filter8_source>();
        source->load(std::filesystem::path(path));
        ram_filter_.reset();
        mmap_filter_ = std::move(source);
        return true;
    } catch (const std::exception& e) {
        std::cerr << "[BinaryFuseWrapper] Load (mmap) failed: " << e.what() << std::endl;
        return false;
    }
}

size_t BinaryFuseWrapper::get_memory_usage() const noexcept {
    if (mmap_filter_) {
        return mmap_filter_->serialization_bytes();
    }
    if (ram_filter_) {
        return ram_filter_->serialization_bytes();
    }
    return 0;
}

uint64_t BinaryFuseWrapper::hash_url(std::string_view url) noexcept {
    return llamashield::URLNormalizer::hash_bytes(url).h1;
}
