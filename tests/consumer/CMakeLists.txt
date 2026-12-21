# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.20)
project(libdnsp_external_consumer LANGUAGES C CXX)
find_package(LibDnsp CONFIG REQUIRED)
enable_testing()

add_executable(consumer_c ../local.c)
target_compile_features(consumer_c PRIVATE c_std_11)
target_link_libraries(consumer_c PRIVATE LibDnsp::dnsp)
add_test(NAME consumer.c COMMAND consumer_c)

add_executable(consumer_cpp ../local.cpp)
target_compile_features(consumer_cpp PRIVATE cxx_std_17)
target_link_libraries(consumer_cpp PRIVATE LibDnsp::dnsp)
add_test(NAME consumer.cpp COMMAND consumer_cpp record_types)
foreach(case IN ITEMS names zone_info zone_properties address_lists node_info record_metadata)
    add_test(NAME consumer.cpp.${case} COMMAND consumer_cpp ${case})
endforeach()
