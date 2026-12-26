#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <pybind11/functional.h>
#include <Python.h>
#include "../include/BinaryFuseWrapper.hpp"
#include "../include/BlockedBloomFilter.hpp"
#include "../include/CuckooFilterWrapper.hpp"
#include "../include/MultiLayerFilter.hpp"
#include "../include/numa_optimized_filter.hpp"

namespace py = pybind11;

PYBIND11_MODULE(llamashield_py, m) {
    m.doc() = "LlamaShield high-performance multi-layer URL filtering engine";

    // BlockedBloomFilter binding (L0 / L1)
    py::class_<BlockedBloomFilter>(m, "BlockedBloomFilter")
        .def(py::init<>())
        .def("initialize", &BlockedBloomFilter::initialize,
             py::arg("n_hot") = 2000, py::arg("p") = 0.01, py::arg("numa_node") = -1)
        .def("build_from_keys", &BlockedBloomFilter::build_from_keys)
        .def("insert", [](BlockedBloomFilter& self, const std::string& key) { self.insert(key); })
        .def("contains", [](const BlockedBloomFilter& self, const std::string& key) {
            return self.contains(key);
        })
        .def("clear", &BlockedBloomFilter::clear)
        .def("get_memory_usage", &BlockedBloomFilter::get_memory_usage)
        .def("num_blocks", &BlockedBloomFilter::num_blocks)
        .def_static("has_avx2", &BlockedBloomFilter::has_avx2);

    // BinaryFuseWrapper binding (L3)
    py::class_<BinaryFuseWrapper>(m, "BinaryFuseWrapper")
        .def(py::init<>())
        .def("build_from_keys", &BinaryFuseWrapper::build_from_keys,
             py::arg("keys"), py::arg("numa_node") = -1)
        .def("contains", &BinaryFuseWrapper::contains)
        .def("save_to_file", &BinaryFuseWrapper::save_to_file)
        .def("load_from_file", &BinaryFuseWrapper::load_from_file,
             py::arg("path"), py::arg("numa_node") = -1)
        .def("get_memory_usage", &BinaryFuseWrapper::get_memory_usage)
        .def("is_mmapped", &BinaryFuseWrapper::is_mmapped)
        .def_static("hash_url", [](const std::string& url) {
            return BinaryFuseWrapper::hash_url(url);
        });

    // CuckooFilterWrapper binding (L2)
    py::class_<CuckooFilterWrapper>(m, "CuckooFilterWrapper")
        .def(py::init<>())
        .def("initialize", &CuckooFilterWrapper::initialize,
             py::arg("capacity"), py::arg("false_positive_rate") = 0.001, py::arg("numa_node") = -1)
        .def("insert", [](CuckooFilterWrapper& self, const std::string& el) { return self.insert(el); })
        .def("contains", [](const CuckooFilterWrapper& self, const std::string& el) { return self.contains(el); })
        .def("remove", [](CuckooFilterWrapper& self, const std::string& el) { return self.remove(el); })
        .def("insert_batch", &CuckooFilterWrapper::insert_batch)
        .def("contains_batch", [](const CuckooFilterWrapper& self, const std::vector<std::string>& els) {
            std::vector<bool> res;
            self.contains_batch(els, res);
            return res;
        })
        .def("get_count", &CuckooFilterWrapper::get_count)
        .def("get_memory_usage", &CuckooFilterWrapper::get_memory_usage)
        .def("get_load_factor", &CuckooFilterWrapper::get_load_factor)
        .def("get_stash_count", &CuckooFilterWrapper::get_stash_count)
        .def("get_kick_count", &CuckooFilterWrapper::get_kick_count)
        .def("save_to_file", &CuckooFilterWrapper::save_to_file)
        .def("load_from_file", &CuckooFilterWrapper::load_from_file,
             py::arg("path"), py::arg("numa_node") = -1);

    // FilterStats struct binding
    py::class_<MultiLayerFilter::FilterStats>(m, "FilterStats")
        .def_readonly("l0_checks", &MultiLayerFilter::FilterStats::l0_checks)
        .def_readonly("l0_hits", &MultiLayerFilter::FilterStats::l0_hits)
        .def_readonly("l1_checks", &MultiLayerFilter::FilterStats::l1_checks)
        .def_readonly("l1_hits", &MultiLayerFilter::FilterStats::l1_hits)
        .def_readonly("l2_checks", &MultiLayerFilter::FilterStats::l2_checks)
        .def_readonly("l2_hits", &MultiLayerFilter::FilterStats::l2_hits)
        .def_readonly("l3_checks", &MultiLayerFilter::FilterStats::l3_checks)
        .def_readonly("l3_hits", &MultiLayerFilter::FilterStats::l3_hits)
        .def_readonly("total_checks", &MultiLayerFilter::FilterStats::total_checks)
        .def_readonly("l2_count", &MultiLayerFilter::FilterStats::l2_count)
        .def_readonly("l1_promotions", &MultiLayerFilter::FilterStats::l1_promotions)
        .def_readonly("l0_hit_rate", &MultiLayerFilter::FilterStats::l0_hit_rate)
        .def_readonly("l1_hit_rate", &MultiLayerFilter::FilterStats::l1_hit_rate)
        .def_readonly("l2_hit_rate", &MultiLayerFilter::FilterStats::l2_hit_rate)
        .def_readonly("l3_hit_rate", &MultiLayerFilter::FilterStats::l3_hit_rate)
        .def_readonly("memory_usage", &MultiLayerFilter::FilterStats::memory_usage);

    // AllowlistMode enum binding
    py::enum_<MultiLayerFilter::AllowlistMode>(m, "AllowlistMode")
        .value("PROBABILISTIC_BLOOM", MultiLayerFilter::AllowlistMode::PROBABILISTIC_BLOOM)
        .value("EXACT_HASH", MultiLayerFilter::AllowlistMode::EXACT_HASH);

    // MultiLayerFilter binding (L0 -> L1 -> L2 -> L3)
    py::class_<MultiLayerFilter>(m, "MultiLayerFilter")
        .def(py::init<>())
        .def("initialize", &MultiLayerFilter::initialize,
             py::arg("l1_capacity") = 20000, py::arg("l1_error_rate") = 0.01,
             py::arg("l2_capacity") = 350000, py::arg("l2_error_rate") = 0.001,
             py::arg("l3_keys") = std::vector<uint64_t>{},
             py::arg("numa_node") = -1,
             py::arg("l0_capacity") = 4096, py::arg("l0_error_rate") = 0.0001)
        .def("set_allowlist_mode", &MultiLayerFilter::set_allowlist_mode)
        .def("get_allowlist_mode", &MultiLayerFilter::get_allowlist_mode)
        .def("set_layers_enabled", &MultiLayerFilter::set_layers_enabled)
        .def("load_l3_from_file", &MultiLayerFilter::load_l3_from_file,
             py::arg("path"), py::arg("numa_node") = -1)
        .def("save_l3_to_file", &MultiLayerFilter::save_l3_to_file)
        .def("build_allowlist", &MultiLayerFilter::build_allowlist)
        .def("add_allowlist_domain", [](MultiLayerFilter& self, const std::string& d) {
            self.add_allowlist_domain(d);
        })
        .def("revoke_allowlist_domain", [](MultiLayerFilter& self, const std::string& d) {
            self.revoke_allowlist_domain(d);
        })
        .def("contains", [](const MultiLayerFilter& self, const std::string& url) {
            return self.contains(url);
        })
        .def("check_url", [](const MultiLayerFilter& self, const std::string& url) {
            return self.check_url(url);
        })
        .def("check_urls_batch", [](const MultiLayerFilter& self, const std::vector<std::string>& urls) {
            std::vector<std::string> out;
            out.reserve(urls.size());
            {
                py::gil_scoped_release release;
                for (const auto& u : urls) {
                    out.push_back(self.check_url(u));
                }
            }
            return out;
        })
        .def("add_threat", [](MultiLayerFilter& self, const std::string& url, bool promote_to_l1) {
            return self.add_threat(url, promote_to_l1);
        }, py::arg("url"), py::arg("promote_to_l1") = true)
        .def("add_threats_batch", &MultiLayerFilter::add_threats_batch,
             py::arg("urls"), py::arg("promote_to_l1") = true)
        .def("remove_threat", [](MultiLayerFilter& self, const std::string& url) {
            return self.remove_threat(url);
        })
        .def("clear_l1_hot_cache", &MultiLayerFilter::clear_l1_hot_cache)
        .def("set_stats_enabled", &MultiLayerFilter::set_stats_enabled)
        .def("set_promotion_enabled", &MultiLayerFilter::set_promotion_enabled)
        .def("set_promotion_threshold", &MultiLayerFilter::set_promotion_threshold)
        .def("get_stats", &MultiLayerFilter::get_stats)
        .def("reset_stats", &MultiLayerFilter::reset_stats)
        .def("print_stats", &MultiLayerFilter::print_stats);

    // NUMAOptimizedFilter binding
    py::class_<NUMAOptimizedFilter>(m, "NUMAOptimizedFilter")
        .def(py::init<>())
        .def("initialize", &NUMAOptimizedFilter::initialize,
             py::arg("total_capacity") = 1000000,
             py::arg("l3_keys") = std::vector<uint64_t>{},
             py::arg("allowlist") = std::vector<std::string>{})
        .def("load_l3_from_file", &NUMAOptimizedFilter::load_l3_from_file)
        .def("build_allowlist", &NUMAOptimizedFilter::build_allowlist)
        .def("contains", [](const NUMAOptimizedFilter& self, const std::string& url) {
            return self.contains(url);
        })
        .def("check_url", [](const NUMAOptimizedFilter& self, const std::string& url) {
            return self.check_url(url);
        })
        .def("check_urls_batch", [](const NUMAOptimizedFilter& self, const std::vector<std::string>& urls) {
            std::vector<std::string> out;
            out.reserve(urls.size());
            {
                py::gil_scoped_release release;
                for (const auto& u : urls) {
                    out.push_back(self.check_url(u));
                }
            }
            return out;
        })
        .def("insert", &NUMAOptimizedFilter::insert)
        .def("insert_batch", &NUMAOptimizedFilter::insert_batch)
        .def("insert_sync", [](NUMAOptimizedFilter& self, const std::string& url) {
            return self.insert_sync(url);
        })
        .def("remove", [](NUMAOptimizedFilter& self, const std::string& url) {
            return self.remove(url);
        })
        .def("get_stats", &NUMAOptimizedFilter::get_stats)
        .def("print_stats", &NUMAOptimizedFilter::print_stats)
        .def("num_nodes", &NUMAOptimizedFilter::num_nodes);
}
