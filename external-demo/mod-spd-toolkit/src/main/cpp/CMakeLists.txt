cmake_minimum_required(VERSION 3.22.1)
project("asa_spd_native")

add_library(asa_spd_native SHARED spd_native_core.cpp)
target_compile_features(asa_spd_native PRIVATE cxx_std_17)
target_link_options(asa_spd_native PRIVATE "-Wl,-z,max-page-size=16384")

find_library(log-lib log)
target_link_libraries(asa_spd_native ${log-lib})
