
#pragma once

#include <iostream>
#include <vector>
#include <cstring>
#include <memory>

#ifdef _WIN32
#include <windows.h>
#include <winnt.h>
#endif

class CoherentMemoryManager {
public:
    template <typename T>
    struct Deleter {
        void operator()(T* ptr) {
            CoherentMemoryManager::free_numa_local(ptr, sizeof(T));
        }
    };

    static bool initialize() {
#ifdef _WIN32
        DWORD highestNodeNumber;
        if (!GetNumaHighestNodeNumber(&highestNodeNumber)) {
            std::cout << "[NUMA] Running in single-node mode on Windows" << std::endl;
            return false;
        }
        std::cout << "[NUMA] Windows system with " << highestNodeNumber + 1 << " nodes" << std::endl;
        return true;
#else
        std::cout << "[NUMA] Running on non-Windows system, using fallback" << std::endl;
        return false;
#endif
    }

    static int get_num_numa_nodes() {
#ifdef _WIN32
        DWORD highestNodeNumber;
        if (GetNumaHighestNodeNumber(&highestNodeNumber)) {
            return highestNodeNumber + 1;
        }
#endif
        return 1;
    }

    static bool pin_thread_to_numa(int numa_node) {
#ifdef _WIN32
        GROUP_AFFINITY groupAffinity = {};
        GetThreadGroupAffinity(GetCurrentThread(), &groupAffinity);
        groupAffinity.Mask = 1ULL << numa_node;
        return SetThreadGroupAffinity(GetCurrentThread(), &groupAffinity, NULL);
#else
        (void)numa_node;
        return false;
#endif
    }

    static void* allocate_numa_local(size_t size, int numa_node) {
#ifdef _WIN32
        return VirtualAllocExNuma(GetCurrentProcess(), NULL, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, numa_node);
#else
        (void)numa_node;
        return malloc(size);
#endif
    }

    static void free_numa_local(void* ptr, size_t size) {
#ifdef _WIN32
        (void)size;
        VirtualFree(ptr, 0, MEM_RELEASE);
#else
        (void)size;
        free(ptr);
#endif
    }

    static int get_current_numa_node() {
#ifdef _WIN32
        PROCESSOR_NUMBER procNumber;
        GetCurrentProcessorNumberEx(&procNumber);
        return procNumber.Group;
#endif
        return 0;
    }
};
