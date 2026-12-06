cmake_minimum_required(VERSION 3.22.1)
project("asa_vitality" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(asa_vitality SHARED
    vitality_native.cpp
)

target_include_directories(asa_vitality PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../asa-bridge-native/include"
)

# Android 16 ARM64 mandatory 16 KB ELF page alignment
target_link_options(asa_vitality PRIVATE "-Wl,-z,max-page-size=16384")

find_library(log-lib log)
target_link_libraries(asa_vitality ${log-lib})
