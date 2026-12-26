#include <chrono>
#include <iostream>
#include <string>
#include <thread>
#include <vector>
#include "numa_optimized_filter.hpp"

int main() {
    std::cout << "[LlamaShield] C++ Engine Starting..." << std::endl;

    NUMAOptimizedFilter filter;
    if (!filter.initialize(1000000)) {
        std::cerr << "Failed to initialize NUMA optimized filter" << std::endl;
        return 1;
    }

    filter.build_allowlist({"google.com", "github.com", "stackoverflow.com"});
    filter.insert_sync("https://new-zero-day.evil/phish");

    std::vector<std::string> test_urls = {
        "https://google.com/search?q=llamashield",
        "https://MALICIOUS.COM/login",
        "https://phishing.net/",
        "https://github.com/Maxvolt15/llamaShield",
        "https://new-zero-day.evil/phish",
        "https://unknown-site.example/page"
    };

    std::cout << "\nChecking URLs:" << std::endl;
    for (const auto& url : test_urls) {
        std::string layer = filter.check_url(url);
        bool blocked = (layer != "ALLOWED" && layer != "L0_Allowlist");
        std::cout << "  " << (blocked ? "[BLOCK]" : "[ALLOW]")
                  << " " << url << " -> " << layer << std::endl;
    }

    filter.print_stats();
    return 0;
}
