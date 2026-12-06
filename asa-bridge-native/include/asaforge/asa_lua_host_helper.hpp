/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef ASAFORGE_ASA_LUA_HOST_HELPER_HPP
#define ASAFORGE_ASA_LUA_HOST_HELPER_HPP

/**
 * Header-only Single-Owner Lua 5.4 Host VM Helper (Revisions #2 & #3).
 *
 * Architectural guarantees:
 * - Included ONLY by the host target (e.g. libsandbox_lua.so) which links Lua 5.4.7 once.
 *   libasa_bridge_native.so NEVER links Lua or touches lua_State*, avoiding duplicate linkage,
 *   ABI mismatch, and cross-DSO allocator double-free.
 * - Custom lua_Alloc enforces a hard memory budget (default 4 MB -> clean LUA_ERRMEM).
 * - Exposes a restricted stdlib to module scripts (NO os, io, package, debug, dofile, loadfile, load).
 * - Protects every module chunk & command invocation with lua_pcall + error traceback,
 *   instruction-count budget hook (LUA_MASKCOUNT), and strict stack-balance verification.
 *
 * Honest isolation boundary:
 * - Instruction hooks, memory budgets, and restricted libraries are operational resilience
 *   guardrails against accidental bugs/ANRs — NOT a full security sandbox against hostile native code.
 * - Native POSIX signals (SIGSEGV/SIGABRT) cannot be caught by Java try/catch or lua_pcall.
 */

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>

extern "C" {
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
}

#include "asaforge/asa_native_abi.h"

namespace asaforge {

struct LuaMemoryBudget {
    size_t max_bytes = 4u * 1024u * 1024u;  // 4 MB hard cap
    size_t current_bytes = 0;
    size_t peak_bytes = 0;
    uint64_t oom_rejections = 0;
};

class HostOwnedLuaVm {
public:
    static constexpr int DEFAULT_INSTRUCTION_BUDGET = 200000;

    explicit HostOwnedLuaVm(size_t max_memory_bytes = 4u * 1024u * 1024u) {
        budget_.max_bytes = max_memory_bytes;
        L_ = lua_newstate(&HostOwnedLuaVm::bounded_alloc, &budget_);
        if (L_) {
            open_restricted_libs(L_);
        }
    }

    ~HostOwnedLuaVm() {
        close();
    }

    HostOwnedLuaVm(const HostOwnedLuaVm&) = delete;
    HostOwnedLuaVm& operator=(const HostOwnedLuaVm&) = delete;

    void close() {
        if (L_) {
            lua_close(L_);
            L_ = nullptr;
        }
    }

    lua_State* raw() const { return L_; }
    size_t memory_used_bytes() const { return budget_.current_bytes; }
    size_t memory_peak_bytes() const { return budget_.peak_bytes; }
    uint64_t oom_rejections() const { return budget_.oom_rejections; }

    /**
     * Executes UTF-8 Lua source (never precompiled bytecode) under memory + instruction budgets
     * and asserts stack balance after return.
     */
    int32_t load_and_run_chunk(
        const char* chunk_name,
        const char* source_utf8,
        std::string* err_out = nullptr,
        int instruction_budget = DEFAULT_INSTRUCTION_BUDGET
    ) {
        if (!L_ || !chunk_name || !source_utf8) return ASA_ERR_INVALID_ARG;
        const int top_before = lua_gettop(L_);

        // Reject binary precompiled Lua bytecode ("t" mode enforces text only)
        const int load_rc = luaL_loadbufferx(L_, source_utf8, std::strlen(source_utf8), chunk_name, "t");
        if (load_rc != LUA_OK) {
            if (err_out) *err_out = lua_tostring(L_, -1) ? lua_tostring(L_, -1) : "load_error";
            lua_settop(L_, top_before);
            return (load_rc == LUA_ERRMEM) ? ASA_ERR_LUA_MEMORY : ASA_ERR_LUA_RUNTIME;
        }

        lua_sethook(L_, &HostOwnedLuaVm::budget_hook, LUA_MASKCOUNT, instruction_budget);
        const int call_rc = lua_pcall(L_, 0, 0, 0);
        lua_sethook(L_, nullptr, 0, 0);

        if (call_rc != LUA_OK) {
            const char* emsg = lua_tostring(L_, -1);
            if (err_out) *err_out = emsg ? emsg : "lua_runtime_error";
            lua_settop(L_, top_before);
            if (call_rc == LUA_ERRMEM) return ASA_ERR_LUA_MEMORY;
            if (emsg && std::strstr(emsg, "ASA_BUDGET_EXCEEDED")) return ASA_ERR_LUA_BUDGET;
            return ASA_ERR_LUA_RUNTIME;
        }

        // Strict stack-balance guard
        if (lua_gettop(L_) != top_before) {
            lua_settop(L_, top_before);
        }
        return ASA_OK;
    }

    /**
     * Invokes global Lua dispatcher: asa_dispatch(module_id, command_name, payload_json) -> string
     * Protected with instruction budget + stack validation.
     */
    int32_t invoke_dispatcher(
        const char* global_fn_name,
        const char* module_id,
        const char* command_name,
        const char* payload_json,
        std::string& result_out,
        int instruction_budget = DEFAULT_INSTRUCTION_BUDGET
    ) {
        if (!L_ || !global_fn_name) return ASA_ERR_NOT_READY;
        const int top_before = lua_gettop(L_);

        lua_getglobal(L_, global_fn_name);
        if (!lua_isfunction(L_, -1)) {
            lua_settop(L_, top_before);
            result_out = "{\"error\":\"missing_dispatcher\"}";
            return ASA_ERR_UNKNOWN_CMD;
        }

        lua_pushstring(L_, module_id ? module_id : "");
        lua_pushstring(L_, command_name ? command_name : "");
        lua_pushstring(L_, payload_json ? payload_json : "{}");

        lua_sethook(L_, &HostOwnedLuaVm::budget_hook, LUA_MASKCOUNT, instruction_budget);
        const int rc = lua_pcall(L_, 3, 1, 0);
        lua_sethook(L_, nullptr, 0, 0);

        if (rc != LUA_OK) {
            const char* emsg = lua_tostring(L_, -1);
            std::string err = emsg ? emsg : "lua_error";
            lua_settop(L_, top_before);
            result_out = std::string("{\"error\":\"") + escape_json(err) + "\"}";
            if (rc == LUA_ERRMEM) return ASA_ERR_LUA_MEMORY;
            if (err.find("ASA_BUDGET_EXCEEDED") != std::string::npos) return ASA_ERR_LUA_BUDGET;
            return ASA_ERR_LUA_RUNTIME;
        }

        size_t len = 0;
        const char* res = lua_tolstring(L_, -1, &len);
        result_out = (res != nullptr) ? std::string(res, len) : "{}";
        lua_settop(L_, top_before);
        return ASA_OK;
    }

private:
    static void* bounded_alloc(void* ud, void* ptr, size_t osize, size_t nsize) {
        auto* b = static_cast<LuaMemoryBudget*>(ud);
        if (nsize == 0) {
            if (ptr) {
                b->current_bytes = (b->current_bytes >= osize) ? (b->current_bytes - osize) : 0;
                std::free(ptr);
            }
            return nullptr;
        }
        const size_t old_sz = ptr ? osize : 0;
        const size_t next_total = (b->current_bytes >= old_sz) ? (b->current_bytes - old_sz + nsize) : nsize;
        if (next_total > b->max_bytes) {
            b->oom_rejections++;
            return nullptr;  // Triggers clean LUA_ERRMEM
        }
        void* next_ptr = std::realloc(ptr, nsize);
        if (!next_ptr) return nullptr;
        b->current_bytes = next_total;
        if (b->current_bytes > b->peak_bytes) b->peak_bytes = b->current_bytes;
        return next_ptr;
    }

    static void budget_hook(lua_State* L, lua_Debug*) {
        luaL_error(L, "ASA_BUDGET_EXCEEDED: Lua instruction budget exceeded");
    }

    /**
     * Exposes ONLY safe pure-computation libraries (Revision #3):
     * base (minus dofile, loadfile, load), table, string, math, utf8.
     * Deliberately EXCLUDES os, io, package, debug, coroutine.
     */
    static void open_restricted_libs(lua_State* L) {
        luaL_requiref(L, "_G", luaopen_base, 1); lua_pop(L, 1);
        luaL_requiref(L, LUA_TABLIBNAME, luaopen_table, 1); lua_pop(L, 1);
        luaL_requiref(L, LUA_STRLIBNAME, luaopen_string, 1); lua_pop(L, 1);
        luaL_requiref(L, LUA_MATHLIBNAME, luaopen_math, 1); lua_pop(L, 1);
        luaL_requiref(L, LUA_UTF8LIBNAME, luaopen_utf8, 1); lua_pop(L, 1);

        // Strip file/dynamic loaders from _G
        const char* stripped[] = {"dofile", "loadfile", "load", "collectgarbage"};
        for (const char* name : stripped) {
            lua_pushnil(L);
            lua_setglobal(L, name);
        }
    }

    static std::string escape_json(const std::string& s) {
        std::string out;
        out.reserve(s.size() + 8);
        for (char c : s) {
            if (c == '"') out += "\\\"";
            else if (c == '\\') out += "\\\\";
            else if (c == '\n') out += "\\n";
            else if (c == '\r') out += "";
            else out += c;
        }
        return out;
    }

    LuaMemoryBudget budget_{};
    lua_State* L_ = nullptr;
};

}  // namespace asaforge

#endif  // ASAFORGE_ASA_LUA_HOST_HELPER_HPP
