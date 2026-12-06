cmake_minimum_required(VERSION 3.22.1)
project("asa_bridge_native" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(asa_bridge_native SHARED
    asa_bridge_core.cpp
)

target_include_directories(asa_bridge_native PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/../../../include
)

# Android 16 ARM64 mandatory 16 KB ELF page alignment
target_link_options(asa_bridge_native PRIVATE "-Wl,-z,max-page-size=16384")

find_library(log-lib log)
target_link_libraries(asa_bridge_native ${log-lib} dl)
