# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.20)
project(libdnsp_cpp17_examples LANGUAGES CXX)

# An ordinary external consumer: no source-tree/private Samba include paths.
find_package(LibDnsp CONFIG REQUIRED)

foreach(example local_records read_dns write_dns)
    add_executable(dnsp_cpp17_${example} ${example}.cpp)
    target_compile_features(dnsp_cpp17_${example} PRIVATE cxx_std_17)
    set_target_properties(dnsp_cpp17_${example} PROPERTIES CXX_EXTENSIONS OFF)
    target_link_libraries(dnsp_cpp17_${example} PRIVATE LibDnsp::dnsp)
endforeach()
