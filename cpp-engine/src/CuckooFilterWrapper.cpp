#include "CuckooFilterWrapper.hpp"
#include <cstring>
#include <fstream>
#include <iostream>

namespace {

// RAII seqlock guard: ensures EVERY mutation (fast insert, eviction kick,
// delete, stash update, clear, load) brackets writes with an odd->even version
// transition so lock-free readers always observe a linearizable snapshot.
struct SeqlockWriteGuard {
    std::atomic<uint64_t>& version;
    explicit SeqlockWriteGuard(std::atomic<uint64_t>& v) noexcept : version(v) {
        version.fetch_add(1, std::memory_order_acq_rel); // odd: write active
    }
    ~SeqlockWriteGuard() noexcept {
        version.fetch_add(1, std::memory_order_release); // even: snapshot consistent
    }
    SeqlockWriteGuard(const SeqlockWriteGuard&) = delete;
    SeqlockWriteGuard& operator=(const SeqlockWriteGuard&) = delete;
};

} // namespace

CuckooFilterWrapper::CuckooFilterWrapper()
    : rng_(0x9e3779b97f4a7c15ULL) {}

bool CuckooFilterWrapper::initialize(size_t capacity, double false_positive_rate, int numa_node) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    if (capacity == 0) capacity = 16;

    capacity_ = capacity;
    false_positive_rate_ = false_positive_rate;

    // Target <= 85% max load at full capacity for fast, reliable inserts
    const size_t min_buckets = static_cast<size_t>((capacity / (SLOTS_PER_BUCKET * 0.85)) + 1);
    num_buckets_ = next_power_of_two(min_buckets);
    bucket_mask_ = static_cast<uint64_t>(num_buckets_ - 1);

    void* mem = CoherentMemoryManager::allocate_numa_local(num_buckets_ * sizeof(Bucket), numa_node);
    if (!mem) {
        return false;
    }
    std::memset(mem, 0, num_buckets_ * sizeof(Bucket));

    SeqlockWriteGuard seq(version_);
    buckets_.reset(static_cast<Bucket*>(mem));
    stash_count_.store(0, std::memory_order_relaxed);
    items_count_.store(0, std::memory_order_relaxed);
    kick_count_.store(0, std::memory_order_relaxed);
    initialized_ = true;
    return true;
}

void CuckooFilterWrapper::clear() {
    std::lock_guard<std::mutex> lock(write_mutex_);
    if (!initialized_ || !buckets_) return;
    SeqlockWriteGuard seq(version_);
    std::memset(buckets_.get(), 0, num_buckets_ * sizeof(Bucket));
    stash_count_.store(0, std::memory_order_relaxed);
    items_count_.store(0, std::memory_order_relaxed);
    kick_count_.store(0, std::memory_order_relaxed);
}

bool CuckooFilterWrapper::insert_unlocked(uint16_t fp, size_t index) {
    SeqlockWriteGuard seq(version_);

    // Fast path 1: try primary bucket
    uint64_t b1 = buckets_.get()[index].packed.load(std::memory_order_relaxed);
    for (size_t slot = 0; slot < SLOTS_PER_BUCKET; ++slot) {
        if (get_slot(b1, slot) == 0) {
            buckets_.get()[index].packed.store(set_slot(b1, slot, fp), std::memory_order_relaxed);
            return true;
        }
    }

    // Fast path 2: try alternate bucket
    const size_t alt_index = get_alt_index(index, fp);
    uint64_t b2 = buckets_.get()[alt_index].packed.load(std::memory_order_relaxed);
    for (size_t slot = 0; slot < SLOTS_PER_BUCKET; ++slot) {
        if (get_slot(b2, slot) == 0) {
            buckets_.get()[alt_index].packed.store(set_slot(b2, slot, fp), std::memory_order_relaxed);
            return true;
        }
    }

    // Slow path: Cuckoo eviction chain under the active seqlock write bracket.
    size_t cur_index = (rng_() & 1ULL) ? index : alt_index;
    uint16_t cur_fp = fp;
    bool placed = false;

    for (size_t kick = 0; kick < max_kicks_; ++kick) {
        kick_count_.fetch_add(1, std::memory_order_relaxed);
        const size_t victim_slot = static_cast<size_t>(rng_() & (SLOTS_PER_BUCKET - 1));

        uint64_t cur_bucket = buckets_.get()[cur_index].packed.load(std::memory_order_relaxed);
        const uint16_t victim_fp = get_slot(cur_bucket, victim_slot);
        buckets_.get()[cur_index].packed.store(
            set_slot(cur_bucket, victim_slot, cur_fp), std::memory_order_relaxed);

        // Defensive guard: never kick an empty slot (0) into an alternate bucket.
        if (victim_fp == 0) {
            placed = true;
            break;
        }

        cur_index = get_alt_index(cur_index, victim_fp);
        cur_fp = victim_fp;

        uint64_t next_bucket = buckets_.get()[cur_index].packed.load(std::memory_order_relaxed);
        for (size_t slot = 0; slot < SLOTS_PER_BUCKET; ++slot) {
            if (get_slot(next_bucket, slot) == 0) {
                buckets_.get()[cur_index].packed.store(
                    set_slot(next_bucket, slot, cur_fp), std::memory_order_relaxed);
                placed = true;
                break;
            }
        }
        if (placed) break;
    }

    // Fallback: stash the final displaced fingerprint so NO existing key is ever lost!
    if (!placed) {
        const size_t sc = stash_count_.load(std::memory_order_relaxed);
        if (sc < MAX_STASH_SIZE) {
            const size_t other_idx = get_alt_index(cur_index, cur_fp);
            stash_[sc].index1.store(cur_index, std::memory_order_relaxed);
            stash_[sc].index2.store(other_idx, std::memory_order_relaxed);
            stash_[sc].fp.store(cur_fp, std::memory_order_relaxed);
            stash_count_.store(sc + 1, std::memory_order_relaxed);
            placed = true;
        }
    }

    return placed;
}

bool CuckooFilterWrapper::remove_unlocked(uint16_t fp, size_t index) {
    SeqlockWriteGuard seq(version_);

    // Check primary bucket
    uint64_t b1 = buckets_.get()[index].packed.load(std::memory_order_relaxed);
    for (size_t slot = 0; slot < SLOTS_PER_BUCKET; ++slot) {
        if (get_slot(b1, slot) == fp) {
            buckets_.get()[index].packed.store(set_slot(b1, slot, 0), std::memory_order_relaxed);
            return true;
        }
    }

    // Check alternate bucket
    const size_t alt_index = get_alt_index(index, fp);
    uint64_t b2 = buckets_.get()[alt_index].packed.load(std::memory_order_relaxed);
    for (size_t slot = 0; slot < SLOTS_PER_BUCKET; ++slot) {
        if (get_slot(b2, slot) == fp) {
            buckets_.get()[alt_index].packed.store(set_slot(b2, slot, 0), std::memory_order_relaxed);
            return true;
        }
    }

    // Check overflow stash
    const size_t sc = stash_count_.load(std::memory_order_relaxed);
    for (size_t i = 0; i < sc; ++i) {
        const uint16_t sfp = stash_[i].fp.load(std::memory_order_relaxed);
        const size_t s1 = stash_[i].index1.load(std::memory_order_relaxed);
        const size_t s2 = stash_[i].index2.load(std::memory_order_relaxed);
        if (sfp == fp && (s1 == index || s2 == index)) {
            stash_[i].index1.store(stash_[sc - 1].index1.load(std::memory_order_relaxed), std::memory_order_relaxed);
            stash_[i].index2.store(stash_[sc - 1].index2.load(std::memory_order_relaxed), std::memory_order_relaxed);
            stash_[i].fp.store(stash_[sc - 1].fp.load(std::memory_order_relaxed), std::memory_order_relaxed);
            stash_count_.store(sc - 1, std::memory_order_relaxed);
            return true;
        }
    }

    return false;
}

bool CuckooFilterWrapper::insert_hash(const llamashield::URLHash& h) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    if (!initialized_) return false;
    const uint16_t fp = get_fingerprint(h);
    const size_t index = get_index(h);
    if (insert_unlocked(fp, index)) {
        items_count_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    return false;
}

bool CuckooFilterWrapper::remove_hash(const llamashield::URLHash& h) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    if (!initialized_) return false;
    const uint16_t fp = get_fingerprint(h);
    const size_t index = get_index(h);
    if (remove_unlocked(fp, index)) {
        items_count_.fetch_sub(1, std::memory_order_relaxed);
        return true;
    }
    return false;
}

bool CuckooFilterWrapper::contains_hash(const llamashield::URLHash& h) const noexcept {
    if (!initialized_) return false;

    const uint16_t fp = get_fingerprint(h);
    const size_t index = get_index(h);
    const size_t alt_index = get_alt_index(index, fp);

    for (;;) {
        const uint64_t v1 = version_.load(std::memory_order_acquire);
        if (v1 & 1ULL) {
            continue; // Concurrent mutation in progress
        }

        const uint64_t b1 = buckets_.get()[index].packed.load(std::memory_order_relaxed);
        const uint64_t b2 = buckets_.get()[alt_index].packed.load(std::memory_order_relaxed);
        bool found = bucket_has_fp(b1, fp) || bucket_has_fp(b2, fp);

        if (!found) {
            const size_t sc = stash_count_.load(std::memory_order_relaxed);
            for (size_t i = 0; i < sc && i < MAX_STASH_SIZE; ++i) {
                const uint16_t sfp = stash_[i].fp.load(std::memory_order_relaxed);
                const size_t s1 = stash_[i].index1.load(std::memory_order_relaxed);
                const size_t s2 = stash_[i].index2.load(std::memory_order_relaxed);
                if (sfp == fp && (s1 == index || s2 == index)) {
                    found = true;
                    break;
                }
            }
        }

        std::atomic_thread_fence(std::memory_order_acquire);
        const uint64_t v2 = version_.load(std::memory_order_relaxed);
        if (v1 == v2) {
            return found;
        }
    }
}

bool CuckooFilterWrapper::insert(std::string_view element) {
    return insert_hash(llamashield::URLNormalizer::hash_bytes(element));
}

bool CuckooFilterWrapper::contains(std::string_view element) const noexcept {
    return contains_hash(llamashield::URLNormalizer::hash_bytes(element));
}

bool CuckooFilterWrapper::remove(std::string_view element) {
    return remove_hash(llamashield::URLNormalizer::hash_bytes(element));
}

bool CuckooFilterWrapper::insert_batch(const std::vector<std::string>& elements) {
    std::lock_guard<std::mutex> lock(write_mutex_);
    if (!initialized_) return false;

    bool all_success = true;
    for (const auto& element : elements) {
        const auto h = llamashield::URLNormalizer::hash_bytes(element);
        if (insert_unlocked(get_fingerprint(h), get_index(h))) {
            items_count_.fetch_add(1, std::memory_order_relaxed);
        } else {
            all_success = false;
        }
    }
    return all_success;
}

bool CuckooFilterWrapper::contains_batch(
    const std::vector<std::string>& elements, std::vector<bool>& results) const {
    if (!initialized_) return false;
    results.resize(elements.size());
    for (size_t i = 0; i < elements.size(); ++i) {
        results[i] = contains(elements[i]);
    }
    return true;
}

size_t CuckooFilterWrapper::get_memory_usage() const noexcept {
    return initialized_ ? (num_buckets_ * sizeof(Bucket)) : 0;
}

size_t CuckooFilterWrapper::get_count() const noexcept {
    return items_count_.load(std::memory_order_relaxed);
}

size_t CuckooFilterWrapper::get_stash_count() const noexcept {
    return stash_count_.load(std::memory_order_relaxed);
}

size_t CuckooFilterWrapper::get_kick_count() const noexcept {
    return kick_count_.load(std::memory_order_relaxed);
}

double CuckooFilterWrapper::get_load_factor() const noexcept {
    if (!initialized_ || num_buckets_ == 0) return 0.0;
    return static_cast<double>(get_count()) / static_cast<double>(num_buckets_ * SLOTS_PER_BUCKET);
}

bool CuckooFilterWrapper::save_to_file(const std::string& path) const {
    std::lock_guard<std::mutex> lock(write_mutex_);
    if (!initialized_) return false;

    std::ofstream out(path, std::ios::binary);
    if (!out) return false;

    const uint64_t magic = 0x4C53434B55303032ULL; // "LSCKU002"
    const size_t count = items_count_.load(std::memory_order_relaxed);
    const size_t sc = stash_count_.load(std::memory_order_relaxed);

    out.write(reinterpret_cast<const char*>(&magic), sizeof(magic));
    out.write(reinterpret_cast<const char*>(&capacity_), sizeof(capacity_));
    out.write(reinterpret_cast<const char*>(&false_positive_rate_), sizeof(false_positive_rate_));
    out.write(reinterpret_cast<const char*>(&num_buckets_), sizeof(num_buckets_));
    out.write(reinterpret_cast<const char*>(&count), sizeof(count));
    out.write(reinterpret_cast<const char*>(&sc), sizeof(sc));

    for (size_t i = 0; i < num_buckets_; ++i) {
        const uint64_t val = buckets_.get()[i].packed.load(std::memory_order_relaxed);
        out.write(reinterpret_cast<const char*>(&val), sizeof(val));
    }
    for (size_t i = 0; i < sc; ++i) {
        const size_t s1 = stash_[i].index1.load(std::memory_order_relaxed);
        const size_t s2 = stash_[i].index2.load(std::memory_order_relaxed);
        const uint16_t sfp = stash_[i].fp.load(std::memory_order_relaxed);
        out.write(reinterpret_cast<const char*>(&s1), sizeof(s1));
        out.write(reinterpret_cast<const char*>(&s2), sizeof(s2));
        out.write(reinterpret_cast<const char*>(&sfp), sizeof(sfp));
    }
    return out.good();
}

bool CuckooFilterWrapper::load_from_file(const std::string& path, int numa_node) {
    std::lock_guard<std::mutex> lock(write_mutex_);

    std::ifstream in(path, std::ios::binary);
    if (!in) return false;

    uint64_t magic = 0;
    size_t cap = 0, nb = 0, count = 0, sc = 0;
    double fpr = 0.0;

    in.read(reinterpret_cast<char*>(&magic), sizeof(magic));
    if (magic != 0x4C53434B55303032ULL) return false;

    in.read(reinterpret_cast<char*>(&cap), sizeof(cap));
    in.read(reinterpret_cast<char*>(&fpr), sizeof(fpr));
    in.read(reinterpret_cast<char*>(&nb), sizeof(nb));
    in.read(reinterpret_cast<char*>(&count), sizeof(count));
    in.read(reinterpret_cast<char*>(&sc), sizeof(sc));
    if (!in.good() || nb < 2 || (nb & (nb - 1)) != 0 || sc > MAX_STASH_SIZE) return false;

    void* mem = CoherentMemoryManager::allocate_numa_local(nb * sizeof(Bucket), numa_node);
    if (!mem) return false;

    auto new_buckets = std::unique_ptr<Bucket, CoherentMemoryManager::ArrayDeleter<Bucket>>(
        static_cast<Bucket*>(mem));
    for (size_t i = 0; i < nb; ++i) {
        uint64_t val = 0;
        in.read(reinterpret_cast<char*>(&val), sizeof(val));
        new_buckets.get()[i].packed.store(val, std::memory_order_relaxed);
    }
    for (size_t i = 0; i < sc; ++i) {
        size_t s1 = 0, s2 = 0;
        uint16_t sfp = 0;
        in.read(reinterpret_cast<char*>(&s1), sizeof(s1));
        in.read(reinterpret_cast<char*>(&s2), sizeof(s2));
        in.read(reinterpret_cast<char*>(&sfp), sizeof(sfp));
        stash_[i].index1.store(s1, std::memory_order_relaxed);
        stash_[i].index2.store(s2, std::memory_order_relaxed);
        stash_[i].fp.store(sfp, std::memory_order_relaxed);
    }
    if (!in.good()) return false;

    SeqlockWriteGuard seq(version_);
    capacity_ = cap;
    false_positive_rate_ = fpr;
    num_buckets_ = nb;
    bucket_mask_ = static_cast<uint64_t>(nb - 1);
    buckets_ = std::move(new_buckets);
    items_count_.store(count, std::memory_order_relaxed);
    stash_count_.store(sc, std::memory_order_relaxed);
    initialized_ = true;
    return true;
}
