cmake_minimum_required(VERSION 3.22.1)
project("asa_hello")

add_library(asa_hello SHARED asa_hello.cpp)
target_link_options(asa_hello PRIVATE "-Wl,-z,max-page-size=16384")

find_library(log-lib log)
target_link_libraries(asa_hello ${log-lib})
