
#include <iostream>
#include <vector>
#include <string>
#include <thread>
#include <chrono>
#include "numa_optimized_filter.hpp"

void test_numa_optimized_filter() {
    std::cout << "\n=== Testing NUMA Optimized Filter ===" << std::endl;

    NUMAOptimizedFilter filter;
    if (!filter.initialize(1000000)) {
        std::cerr << "Failed to initialize NUMA optimized filter" << std::endl;
        return;
    }

    std::vector<std::string> test_urls = {
        "https://example.com",
        "https://malicious.com",
        "https://phishing.net",
        "https://github.com",
        "https://malware.org",
        "https://stackoverflow.com"
    };

    std::cout << "Inserting " << test_urls.size() << " URLs..." << std::endl;
    filter.insert_batch(test_urls);

    // Give the worker threads some time to process the URLs
    std::this_thread::sleep_for(std::chrono::seconds(1));

    std::cout << "\nChecking for URLs..." << std::endl;
    for (const auto& url : test_urls) {
        bool found = filter.contains(url);
        std::cout << "[NUMAFilter] '" << url << "': " << (found ? "FOUND" : "NOT FOUND") << std::endl;
    }

    filter.print_stats();
}

int main() {
    std::cout << "🚀 [LlamaShield] C++ Engine Starting..." << std::endl;

    test_numa_optimized_filter();

    std::cout << "\n🎯 [LlamaShield] All tests completed!" << std::endl;

    return 0;
}
