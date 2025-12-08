#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <pybind11/functional.h>
#include <Python.h> // Ensure Python.h is included
#include "../include/BinaryFuseWrapper.hpp"
#include "../include/CuckooFilterWrapper.hpp"
#include "../include/TinyBloomFilter.hpp"
#include "../include/MultiLayerFilter.hpp"
#include "../include/numa_optimized_filter.hpp"

namespace py = pybind11;

PYBIND11_MODULE(llamashield_py, m)
{
    m.doc() = "LlamaShield high-performance URL filtering engine";

    // BinaryFuseWrapper binding (L3)
    py::class_<BinaryFuseWrapper>(m, "BinaryFuseWrapper")
        .def(py::init<>())
        .def("build_from_keys", &BinaryFuseWrapper::build_from_keys)
        .def("contains", &BinaryFuseWrapper::contains)
        .def("save_to_file", &BinaryFuseWrapper::save_to_file)
        .def("load_from_file", &BinaryFuseWrapper::load_from_file)
        .def_static("hash_url", &BinaryFuseWrapper::hash_url);

    // CuckooFilterWrapper binding (L2)
    py::class_<CuckooFilterWrapper>(m, "CuckooFilterWrapper")
        .def(py::init<>())
        .def("initialize", &CuckooFilterWrapper::initialize)
        .def("insert", &CuckooFilterWrapper::insert)
        .def("contains", &CuckooFilterWrapper::contains)
        .def("insert_batch", &CuckooFilterWrapper::insert_batch)
        .def("contains_batch", &CuckooFilterWrapper::contains_batch)
        .def("get_count", &CuckooFilterWrapper::get_count)
        .def("get_memory_usage", &CuckooFilterWrapper::get_memory_usage)
        .def("save_to_file", &CuckooFilterWrapper::save_to_file)
        .def("load_from_file", &CuckooFilterWrapper::load_from_file);

    // NUMAOptimizedFilter binding (Legacy - for backward compatibility)
    py::class_<NUMAOptimizedFilter>(m, "NUMAOptimizedFilter")
        .def(py::init<>())
        .def("initialize", &NUMAOptimizedFilter::initialize)
        .def("contains", &NUMAOptimizedFilter::contains)
        .def("check_url", &NUMAOptimizedFilter::check_url)
        .def("insert", &NUMAOptimizedFilter::insert)
        .def("insert_batch", &NUMAOptimizedFilter::insert_batch)
        .def("print_stats", &NUMAOptimizedFilter::print_stats);

    // TinyBloomFilter binding (L1)
    // py::class_<TinyBloomFilter>(m, "TinyBloomFilter")
    //     .def(py::init<size_t, double>(), py::arg("capacity") = 100000, py::arg("error_rate") = 0.01)
    //     .def("add", &TinyBloomFilter::add)
    //     .def("contains", &TinyBloomFilter::contains)
    //     .def("get_memory_usage", &TinyBloomFilter::get_memory_usage)
    //     .def("get_hits", &TinyBloomFilter::get_hits)
    //     .def("get_misses", &TinyBloomFilter::get_misses)
    //     .def("get_false_positives", &TinyBloomFilter::get_false_positives)
    //     .def("get_false_positive_rate", &TinyBloomFilter::get_false_positive_rate)
    //     .def("get_capacity", &TinyBloomFilter::get_capacity)
    //     .def("get_error_rate", &TinyBloomFilter::get_error_rate);

    // MultiLayerFilter binding (Orchestrator)
    py::class_<MultiLayerFilter>(m, "MultiLayerFilter")
        .def(py::init<>())
       .def("initialize", &MultiLayerFilter::initialize,
           py::arg("l1_capacity") = 100000, py::arg("l1_error_rate") = 0.01,
           py::arg("l2_capacity") = 50000, py::arg("l2_error_rate") = 0.001,
           py::arg("l3_keys") = std::vector<uint64_t>(),
           py::arg("numa_node") = -1)
        .def("contains", &MultiLayerFilter::contains)
        .def("check_url", &MultiLayerFilter::check_url)
        .def("add_threat", &MultiLayerFilter::add_threat)
        .def("add_threats_batch", &MultiLayerFilter::add_threats_batch)
        .def("get_stats", &MultiLayerFilter::get_stats)
        .def("print_stats", &MultiLayerFilter::print_stats);
}