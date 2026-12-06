cmake_minimum_required(VERSION 3.22.1)
project("sandbox_split")

add_library(sandbox_split SHARED sandbox_split.cpp)
target_link_options(sandbox_split PRIVATE "-Wl,-z,max-page-size=16384")

find_library(log-lib log)
target_link_libraries(sandbox_split ${log-lib})
