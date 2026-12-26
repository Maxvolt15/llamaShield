#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include "xxhash.h"

namespace llamashield {

struct URLHash {
    uint64_t h1 = 0; // Low 64 bits of XXH3_128bits
    uint64_t h2 = 0; // High 64 bits of XXH3_128bits
};

struct NormalizedHashes {
    URLHash url_hash;
    URLHash host_hash;
    bool has_path = false;
    bool valid = false;
};

struct NormalizedURL {
    std::string canonical; // Lowercased host + normalized path/query (no scheme, default port, or fragment)
    std::string host;      // Lowercased host/domain only
    URLHash url_hash;      // Single XXH3_128bits hash of canonical URL
    URLHash host_hash;     // Single XXH3_128bits hash of host (equals url_hash when canonical == host)
    bool has_path = false;
};

class URLNormalizer {
public:
    static inline URLHash hash_bytes(std::string_view sv) noexcept {
        XXH128_hash_t h = XXH3_128bits(sv.data(), sv.size());
        return URLHash{h.low64, h.high64};
    }

    // Zero-allocation hot-path normalizer + XXH3_128 hasher (uses 512B stack buffer
    // for typical URLs; falls back to heap only for URLs > 512 bytes).
    static inline NormalizedHashes normalize_hashes(std::string_view raw) noexcept {
        ParsedParts p = parse_parts(raw);
        if (p.host.empty()) {
            return NormalizedHashes{};
        }

        const size_t host_len = p.host.size();
        const size_t canon_len = host_len + (p.keep_port ? (1 + p.port.size()) : 0) + p.rest.size();

        NormalizedHashes out{};
        out.valid = true;
        out.has_path = (canon_len != host_len);

        constexpr size_t STACK_CAP = 512;
        if (canon_len <= STACK_CAP) {
            char buf[STACK_CAP];
            size_t pos = 0;
            for (size_t i = 0; i < host_len; ++i) {
                unsigned char c = static_cast<unsigned char>(p.host[i]);
                buf[pos++] = static_cast<char>((c >= 'A' && c <= 'Z') ? (c | 0x20) : c);
            }
            out.host_hash = hash_bytes(std::string_view(buf, host_len));
            if (!out.has_path) {
                out.url_hash = out.host_hash;
                return out;
            }
            if (p.keep_port) {
                buf[pos++] = ':';
                std::memcpy(buf + pos, p.port.data(), p.port.size());
                pos += p.port.size();
            }
            if (!p.rest.empty()) {
                std::memcpy(buf + pos, p.rest.data(), p.rest.size());
                pos += p.rest.size();
            }
            out.url_hash = hash_bytes(std::string_view(buf, pos));
            return out;
        }

        // Rare fallback for very long URLs (> 512 chars)
        auto full = normalize(raw);
        out.host_hash = full.host_hash;
        out.url_hash = full.url_hash;
        out.has_path = full.has_path;
        return out;
    }

    static NormalizedURL normalize(std::string_view raw) {
        NormalizedURL out;
        ParsedParts p = parse_parts(raw);
        if (p.host.empty()) {
            return out;
        }

        out.host.reserve(p.host.size());
        for (char ch : p.host) {
            unsigned char c = static_cast<unsigned char>(ch);
            out.host.push_back(static_cast<char>((c >= 'A' && c <= 'Z') ? (c | 0x20) : c));
        }

        out.canonical.reserve(out.host.size() + (p.keep_port ? p.port.size() + 1 : 0) + p.rest.size());
        out.canonical.append(out.host);
        if (p.keep_port) {
            out.canonical.push_back(':');
            out.canonical.append(p.port);
        }
        if (!p.rest.empty()) {
            out.canonical.append(p.rest);
        }

        out.has_path = (out.canonical != out.host);
        out.host_hash = hash_bytes(out.host);
        out.url_hash = out.has_path ? hash_bytes(out.canonical) : out.host_hash;
        return out;
    }

private:
    struct ParsedParts {
        std::string_view host;
        std::string_view port;
        std::string_view rest;
        bool keep_port = false;
    };

    static inline bool is_ascii_space(char c) noexcept {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
    }

    static inline bool iequals(std::string_view a, std::string_view b) noexcept {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i) {
            unsigned char ca = static_cast<unsigned char>(a[i]);
            unsigned char cb = static_cast<unsigned char>(b[i]);
            if (ca >= 'A' && ca <= 'Z') ca |= 0x20;
            if (cb >= 'A' && cb <= 'Z') cb |= 0x20;
            if (ca != cb) return false;
        }
        return true;
    }

    static inline ParsedParts parse_parts(std::string_view raw) noexcept {
        ParsedParts out{};

        // 1. Trim ASCII whitespace
        size_t start = 0;
        size_t end = raw.size();
        while (start < end && is_ascii_space(raw[start])) ++start;
        while (end > start && is_ascii_space(raw[end - 1])) --end;
        std::string_view s = raw.substr(start, end - start);
        if (s.empty()) return out;

        // 2. Strip fragment (#...)
        size_t frag_pos = s.find('#');
        if (frag_pos != std::string_view::npos) {
            s = s.substr(0, frag_pos);
        }

        // 3. Detect and strip scheme
        bool is_http = false;
        bool is_https = false;
        size_t scheme_pos = s.find("://");
        if (scheme_pos != std::string_view::npos) {
            std::string_view scheme = s.substr(0, scheme_pos);
            if (iequals(scheme, "http")) {
                is_http = true;
            } else if (iequals(scheme, "https")) {
                is_https = true;
            }
            s = s.substr(scheme_pos + 3);
        }

        // 4. Separate authority from path/query
        size_t delim_pos = s.find_first_of("/?");
        std::string_view authority = (delim_pos == std::string_view::npos) ? s : s.substr(0, delim_pos);
        std::string_view rest = (delim_pos == std::string_view::npos) ? std::string_view{} : s.substr(delim_pos);

        // Strip optional userinfo
        size_t at_pos = authority.rfind('@');
        if (at_pos != std::string_view::npos) {
            authority = authority.substr(at_pos + 1);
        }

        // Separate host and optional port
        std::string_view host_sv = authority;
        std::string_view port_sv;
        if (!authority.empty() && authority.front() == '[') {
            size_t close_bracket = authority.find(']');
            if (close_bracket != std::string_view::npos) {
                host_sv = authority.substr(0, close_bracket + 1);
                if (close_bracket + 1 < authority.size() && authority[close_bracket + 1] == ':') {
                    port_sv = authority.substr(close_bracket + 2);
                }
            }
        } else {
            size_t colon_pos = authority.rfind(':');
            if (colon_pos != std::string_view::npos) {
                host_sv = authority.substr(0, colon_pos);
                port_sv = authority.substr(colon_pos + 1);
            }
        }

        // Strip trailing dot from FQDN host
        while (!host_sv.empty() && host_sv.back() == '.') {
            host_sv.remove_suffix(1);
        }

        bool keep_port = false;
        if (!port_sv.empty()) {
            if ((is_http && port_sv == "80") || (is_https && port_sv == "443")) {
                keep_port = false;
            } else if (!is_http && !is_https && (port_sv == "80" || port_sv == "443")) {
                keep_port = false;
            } else {
                keep_port = true;
            }
        }

        if (rest == "/") {
            rest = std::string_view{};
        }

        out.host = host_sv;
        out.port = port_sv;
        out.rest = rest;
        out.keep_port = keep_port;
        return out;
    }
};

} // namespace llamashield
