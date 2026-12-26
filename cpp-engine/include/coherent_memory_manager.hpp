#pragma once

#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <type_traits>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winnt.h>
#endif

class CoherentMemoryManager {
public:
    // Deleter for single placement-new objects (properly calls ~T() before freeing)
    template <typename T>
    struct ObjectDeleter {
        void operator()(T* ptr) const noexcept {
            if (ptr) {
                ptr->~T();
                CoherentMemoryManager::free_numa_local(ptr, sizeof(T));
            }
        }
    };

    // Deleter for contiguous arrays of trivially destructible elements
    template <typename T>
    struct ArrayDeleter {
        static_assert(std::is_trivially_destructible_v<T>,
                      "ArrayDeleter requires trivially destructible T");
        void operator()(T* ptr) const noexcept {
            if (ptr) {
                CoherentMemoryManager::free_numa_local(ptr, 0);
            }
        }
    };

    // Backward-compatible alias (safely invokes ~T() when non-trivial)
    template <typename T>
    struct Deleter {
        void operator()(T* ptr) const noexcept {
            if (!ptr) return;
            if constexpr (!std::is_trivially_destructible_v<T>) {
                ptr->~T();
            }
            CoherentMemoryManager::free_numa_local(ptr, sizeof(T));
        }
    };

    static bool initialize() {
#ifdef _WIN32
        ULONG highestNodeNumber = 0;
        if (!GetNumaHighestNodeNumber(&highestNodeNumber)) {
            return false;
        }
        return true;
#else
        return false;
#endif
    }

    static int get_num_numa_nodes() {
#ifdef _WIN32
        ULONG highestNodeNumber = 0;
        if (GetNumaHighestNodeNumber(&highestNodeNumber)) {
            return static_cast<int>(highestNodeNumber + 1);
        }
#endif
        return 1;
    }

    static bool pin_thread_to_numa(int numa_node) {
#ifdef _WIN32
        if (numa_node < 0) return false;
        GROUP_AFFINITY groupAffinity = {};
        if (!GetNumaNodeProcessorMaskEx(static_cast<USHORT>(numa_node), &groupAffinity)) {
            return false;
        }
        if (groupAffinity.Mask == 0) {
            return false;
        }
        return SetThreadGroupAffinity(GetCurrentThread(), &groupAffinity, nullptr) != 0;
#else
        (void)numa_node;
        return false;
#endif
    }

    // Allocates page-aligned (>= 4KB, hence 64-byte SIMD-aligned) zeroed memory
    // on the requested NUMA node (or local node when numa_node < 0).
    static void* allocate_numa_local(size_t size, int numa_node = -1) {
        if (size == 0) size = 64;
#ifdef _WIN32
        DWORD node = (numa_node < 0) ? NUMA_NO_PREFERRED_NODE : static_cast<DWORD>(numa_node);
        void* ptr = VirtualAllocExNuma(
            GetCurrentProcess(),
            nullptr,
            size,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
            node
        );
        if (!ptr) {
            // Fallback to VirtualAlloc so VirtualFree is always valid
            ptr = VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        }
        return ptr;
#else
        (void)numa_node;
        constexpr size_t alignment = 64;
        size_t padded = ((size + alignment - 1) / alignment) * alignment;
        void* ptr = nullptr;
        if (posix_memalign(&ptr, alignment, padded) != 0) {
            return nullptr;
        }
        std::memset(ptr, 0, padded);
        return ptr;
#endif
    }

    static void free_numa_local(void* ptr, size_t size = 0) noexcept {
        (void)size;
        if (!ptr) return;
#ifdef _WIN32
        VirtualFree(ptr, 0, MEM_RELEASE);
#else
        std::free(ptr);
#endif
    }

    static int get_current_numa_node() {
#ifdef _WIN32
        PROCESSOR_NUMBER procNumber = {};
        GetCurrentProcessorNumberEx(&procNumber);
        USHORT nodeNumber = 0;
        if (GetNumaProcessorNodeEx(&procNumber, &nodeNumber)) {
            return static_cast<int>(nodeNumber);
        }
#endif
        return 0;
    }
};
