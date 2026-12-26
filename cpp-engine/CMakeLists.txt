cmake_minimum_required(VERSION 3.16)
project(llamaShieldEngine LANGUAGES CXX C)

# -------------------------
# C++ Standard & PIC (required on Linux when linking static libs into pybind11 .so)
# -------------------------
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# -------------------------
# Paths
# -------------------------
set(SRC_DIR ${CMAKE_CURRENT_SOURCE_DIR}/src)
set(INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/include)
set(VENDOR_DIR ${CMAKE_CURRENT_SOURCE_DIR}/vendor)

# -------------------------
# Find base packages
# -------------------------
find_package(Threads REQUIRED)
find_package(Numa)

# -------------------------
# Python and pybind11 setup
# -------------------------
find_package(Python REQUIRED COMPONENTS Interpreter Development.Module)

if(EXISTS "${VENDOR_DIR}/pybind11/CMakeLists.txt")
    message(STATUS "Using vendored pybind11 from ${VENDOR_DIR}/pybind11")
    add_subdirectory(${VENDOR_DIR}/pybind11)
else()
    find_package(pybind11 REQUIRED)
endif()

# -------------------------
# xxHash static library
# -------------------------
set(XXHASH_SRC ${VENDOR_DIR}/xxhash/xxhash.c)
if(NOT EXISTS "${XXHASH_SRC}")
    set(XXHASH_SRC ${VENDOR_DIR}/xxhash/src/xxhash.c)
endif()

if(NOT EXISTS "${XXHASH_SRC}")
    message(FATAL_ERROR "xxHash source not found at ${VENDOR_DIR}/xxhash")
endif()

add_library(xxhash_lib STATIC ${XXHASH_SRC})
target_include_directories(xxhash_lib PUBLIC ${VENDOR_DIR}/xxhash)

# -------------------------
# Core static library
# -------------------------
set(CORE_SOURCES
    ${SRC_DIR}/BinaryFuseWrapper.cpp
    ${SRC_DIR}/CuckooFilterWrapper.cpp
    ${SRC_DIR}/numa_optimized_filter.cpp
    ${SRC_DIR}/MultiLayerFilter.cpp
)

add_library(llamaShield_core STATIC ${CORE_SOURCES})

target_include_directories(llamaShield_core PUBLIC
    ${INCLUDE_DIR}
    ${VENDOR_DIR}/binfuse/include
    ${VENDOR_DIR}/binfuse/ext/xor_singleheader/include
    ${VENDOR_DIR}/binfuse/ext/mio/include
    ${VENDOR_DIR}/fastfilter_cpp/src
    ${VENDOR_DIR}/concurrentqueue
    ${VENDOR_DIR}/xxhash
)

# Enable AVX2 + high optimization across MSVC and GCC/Clang
if(MSVC)
    target_compile_definitions(llamaShield_core PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN)
    target_compile_options(llamaShield_core PUBLIC
        /std:c++20 /arch:AVX2 $<$<CONFIG:Release>:/O2 /Oi /Ot>
    )
    target_compile_options(xxhash_lib PRIVATE
        /arch:AVX2 $<$<CONFIG:Release>:/O2>
    )
else()
    target_compile_options(llamaShield_core PUBLIC
        -march=native $<$<CONFIG:Release>:-O3 -funroll-loops>
    )
    target_compile_options(xxhash_lib PRIVATE
        -march=native $<$<CONFIG:Release>:-O3>
    )
endif()

target_link_libraries(llamaShield_core PUBLIC Threads::Threads xxhash_lib)
if(Numa_FOUND)
    target_link_libraries(llamaShield_core PUBLIC Numa::Numa)
endif()

# -------------------------
# Standalone Demo Executable
# -------------------------
add_executable(llamaShield_engine ${SRC_DIR}/main.cpp)
target_link_libraries(llamaShield_engine PRIVATE llamaShield_core)

# -------------------------
# Unit & Correctness Tests
# -------------------------
enable_testing()

add_executable(test_blocked_bloom tests/test_blocked_bloom.cpp)
target_link_libraries(test_blocked_bloom PRIVATE llamaShield_core)
add_test(NAME BlockedBloomSmoke COMMAND test_blocked_bloom)

add_executable(test_llamashield tests/test_llamashield.cpp)
target_link_libraries(test_llamashield PRIVATE llamaShield_core)
add_test(NAME LlamaShieldFullSuite COMMAND test_llamashield)

# -------------------------
# Native C++ Benchmark Suite (Zero-API Overhead)
# -------------------------
add_executable(bench_llamashield tests/bench_llamashield.cpp)
target_link_libraries(bench_llamashield PRIVATE llamaShield_core)

add_executable(bench_real_datasets tests/bench_real_datasets.cpp)
target_link_libraries(bench_real_datasets PRIVATE llamaShield_core)
if(WIN32)
    target_link_libraries(bench_real_datasets PRIVATE psapi)
endif()

# -------------------------
# Python extension (pybind11)
# -------------------------
pybind11_add_module(llamashield_py
    ${CMAKE_CURRENT_SOURCE_DIR}/bindings/python_bindings.cpp
)
target_link_libraries(llamashield_py PRIVATE llamaShield_core)

# Copy freshly built Python extension into llamaShield/python/
if(WIN32)
    add_custom_command(TARGET llamashield_py POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            $<TARGET_FILE:llamashield_py>
            ${CMAKE_CURRENT_SOURCE_DIR}/../python/$<TARGET_FILE_NAME:llamashield_py>
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            $<TARGET_FILE:llamashield_py>
            ${CMAKE_CURRENT_SOURCE_DIR}/../python/llamashield_py.pyd
    )
else()
    add_custom_command(TARGET llamashield_py POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            $<TARGET_FILE:llamashield_py>
            ${CMAKE_CURRENT_SOURCE_DIR}/../python/$<TARGET_FILE_NAME:llamashield_py>
    )
endif()

message(STATUS "Project: ${PROJECT_NAME}")
message(STATUS "C++ standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "Python executable: ${Python_EXECUTABLE}")
