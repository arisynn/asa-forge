cmake_minimum_required(VERSION 3.22.1)
project("sandbox_lua" LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(LUA_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../third_party/lua-5.4.7")
set(ASA_ABI_INC "${CMAKE_CURRENT_SOURCE_DIR}/../../../../../asa-bridge-native/include")

file(GLOB LUA_SOURCES "${LUA_DIR}/*.c")

# Single-owner Lua 5.4.7 static library linked EXCLUSIVELY into libsandbox_lua.so (Revision #2)
add_library(lua54_host STATIC ${LUA_SOURCES})
target_include_directories(lua54_host PUBLIC "${LUA_DIR}")
target_compile_definitions(lua54_host PRIVATE LUA_USE_POSIX)

add_library(sandbox_lua SHARED
    sandbox_lua_host.cpp
)

target_include_directories(sandbox_lua PRIVATE
    "${LUA_DIR}"
    "${ASA_ABI_INC}"
)

# Android 16 ARM64 mandatory 16 KB ELF page alignment
target_link_options(sandbox_lua PRIVATE "-Wl,-z,max-page-size=16384")

find_library(log-lib log)
find_library(gles-lib GLESv2)
target_link_libraries(sandbox_lua lua54_host ${log-lib} ${gles-lib} dl m)
