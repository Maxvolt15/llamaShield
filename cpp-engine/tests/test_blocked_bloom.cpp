#include "../include/BlockedBloomFilter.hpp"
#include <iostream>

int main() {
    BlockedBloomFilter bf;
    bf.initialize(2000, 0.01);

    std::vector<std::string> keys = {
        "https://google.com",
        "https://openai.com",
        "https://example.org"
    };

    bf.build_from_keys(keys);
    bf.print_stats();

    for (const auto& k : keys) {
        std::cout << k << " -> " << (bf.contains(k) ? "Present" : "Absent") << std::endl;
    }

    std::cout << "Random test (should be false): "
              << bf.contains("https://unknownsite.io") << std::endl;

    return 0;
}
