/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef ASAFORGE_ASA_PLUGIN_HOST_HELPER_HPP
#define ASAFORGE_ASA_PLUGIN_HOST_HELPER_HPP

#include "asa_native_abi.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <string>
#include <unordered_map>

namespace asaforge {

/**
 * Clean-room header-only C++17 host adapter for authorized non-Lua native engines
 * (e.g., custom GLES/Vulkan, SDL, Godot, or Unity native plugin hosts).
 *
 * Routes bounded FrameCommandQueue commands to explicit host-registered C++ callbacks
 * on the host's simulation/render thread with zero Lua linkage and zero unauthorized hooking.
 */
class NativePluginHostAdapter {
public:
    using CommandHandler = std::function<int32_t(
        const std::string& module_id,
        const std::string& payload_json,
        std::string& out_result_json
    )>;

    void register_handler(const std::string& command_name, CommandHandler handler) {
        handlers_[command_name] = std::move(handler);
    }

    AsaLuaHostExecutor build_executor(uint64_t capability_flags) {
        AsaLuaHostExecutor exec{};
        exec.struct_size = sizeof(exec);
        exec.abi_version = ASA_NATIVE_ABI_VERSION;
        exec.lua_version_num = 0;  // Non-Lua native plugin host
        exec.capability_flags = capability_flags | ASA_CAP_FRAME_QUEUE | ASA_CAP_ENGINE_PLUGIN_BRIDGE;
        exec.host_user_data = this;
        exec.exec_command = &NativePluginHostAdapter::dispatch_trampoline;
        exec.load_script = nullptr;
        return exec;
    }

private:
    static int32_t dispatch_trampoline(
        void* user_data,
        const char* module_id,
        const char* command_name,
        const char* payload_json,
        char* out_result_buf,
        size_t out_result_cap,
        size_t* out_result_len
    ) {
        auto* self = static_cast<NativePluginHostAdapter*>(user_data);
        if (!self || !command_name) return ASA_ERR_INVALID_ARG;
        auto it = self->handlers_.find(command_name);
        if (it == self->handlers_.end()) {
            const char* err = "{\"error\":\"unknown_plugin_command\"}";
            const size_t n = std::min(std::strlen(err), out_result_cap > 0 ? out_result_cap - 1 : 0);
            if (out_result_buf && out_result_cap > 0) {
                std::memcpy(out_result_buf, err, n);
                out_result_buf[n] = '\0';
            }
            if (out_result_len) *out_result_len = n;
            return ASA_ERR_UNKNOWN_CMD;
        }
        std::string res;
        int32_t rc = it->second(
            module_id ? std::string(module_id) : std::string(),
            payload_json ? std::string(payload_json) : std::string("{}"),
            res
        );
        const size_t n = std::min(res.size(), out_result_cap > 0 ? out_result_cap - 1 : 0);
        if (out_result_buf && out_result_cap > 0) {
            std::memcpy(out_result_buf, res.data(), n);
            out_result_buf[n] = '\0';
        }
        if (out_result_len) *out_result_len = n;
        return rc;
    }

    std::unordered_map<std::string, CommandHandler> handlers_;
};

}  // namespace asaforge

#endif  // ASAFORGE_ASA_PLUGIN_HOST_HELPER_HPP
