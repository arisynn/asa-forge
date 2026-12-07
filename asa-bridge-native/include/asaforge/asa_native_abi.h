/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef ASAFORGE_ASA_NATIVE_ABI_H
#define ASAFORGE_ASA_NATIVE_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ASA_NATIVE_ABI_VERSION 1u

#if defined(__GNUC__) || defined(__clang__)
#define ASA_EXPORT __attribute__((visibility("default")))
#else
#define ASA_EXPORT
#endif

/* Status & Error Codes */
#define ASA_OK                     0
#define ASA_ERR_INVALID_ARG       -1
#define ASA_ERR_NOT_READY         -2
#define ASA_ERR_BUFFER_TOO_SMALL  -3
#define ASA_ERR_NOT_FOUND         -4
#define ASA_ERR_QUEUE_FULL        -10
#define ASA_ERR_TIMEOUT           -11
#define ASA_ERR_CANCELLED         -12
#define ASA_ERR_CAPABILITY_DENIED -13
#define ASA_ERR_LUA_RUNTIME       -14
#define ASA_ERR_LUA_BUDGET        -15
#define ASA_ERR_LUA_MEMORY        -16
#define ASA_ERR_UNKNOWN_CMD       -17
#define ASA_ERR_INTERNAL          -18

/* Log Levels */
#define ASA_LOG_DEBUG 1
#define ASA_LOG_INFO  2
#define ASA_LOG_WARN  3
#define ASA_LOG_ERROR 4

/* Capability Bitmask (aligned with AsaHostCapability.java) */
#define ASA_CAP_LOGGING       (1ULL << 0)
#define ASA_CAP_CONFIG        (1ULL << 1)
#define ASA_CAP_TICK          (1ULL << 2)
#define ASA_CAP_LUA_54        (1ULL << 3)
#define ASA_CAP_FRAME_QUEUE   (1ULL << 4)
#define ASA_CAP_OVERLAY_UI    (1ULL << 5)
#define ASA_CAP_ASSETS        (1ULL << 6)
#define ASA_CAP_ITEM_SPAWN    (1ULL << 8)
#define ASA_CAP_INVENTORY_TX  (1ULL << 9)
#define ASA_CAP_PLAYER_STATS  (1ULL << 10)
#define ASA_CAP_CRAFTING             (1ULL << 11)
#define ASA_CAP_SIM_SPEED            (1ULL << 12)
#define ASA_CAP_PREFERENCES          (1ULL << 13)
#define ASA_CAP_ENGINE_GENERIC_GL    (1ULL << 14)
#define ASA_CAP_ENGINE_PLUGIN_BRIDGE (1ULL << 15)

typedef struct AsaHostCapabilities {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t asa_api_version;
    uint32_t lua_version_num;   /* 504 if Lua 5.4 host attached, else 0 */
    uint64_t capability_flags;
    uint64_t session_generation;
} AsaHostCapabilities;

typedef struct AsaQueueBenchmarkStats {
    uint32_t struct_size;
    uint32_t pending_count;
    uint64_t total_enqueued;
    uint64_t total_drained;
    uint64_t total_dropped_full;
    uint64_t total_timed_out;
    uint64_t total_cancelled;
    uint64_t total_cap_denied;
    uint64_t latency_p50_us;
    uint64_t latency_p95_us;
    uint64_t latency_max_us;
    uint64_t active_native_modules;
} AsaQueueBenchmarkStats;

/**
 * Host API function pointer table supplied to native modules during on_init().
 */
typedef struct AsaHostApi {
    uint32_t struct_size;
    uint32_t abi_version;

    int32_t (*get_capabilities)(const struct AsaHostApi* api, AsaHostCapabilities* out_caps);
    void    (*log_message)(const struct AsaHostApi* api, int32_t level, const char* module_id, const char* message);
    void    (*report_error)(const struct AsaHostApi* api, const char* module_id, int32_t err_code, const char* message);
    int32_t (*read_config_json)(const struct AsaHostApi* api, const char* module_id, char* out_buf, size_t cap, size_t* out_len);
    int32_t (*enqueue_command)(
        const struct AsaHostApi* api,
        const char* module_id,
        const char* command_name,
        const char* payload_json,
        uint32_t timeout_ms,
        uint64_t* out_request_id
    );
    int32_t (*cancel_command)(const struct AsaHostApi* api, uint64_t request_id);
} AsaHostApi;

/**
 * Descriptor exported by an authorized native .afmod library via:
 *   ASA_EXPORT const AsaNativeModuleDescriptor* asa_native_module_entry(void);
 *
 * Isolation note: Native POSIX signals (SIGSEGV/SIGABRT/SIGBUS) inside a native module
 * CANNOT be caught by Java try/catch or lua_pcall and will terminate the target process.
 */
typedef struct AsaNativeModuleDescriptor {
    uint32_t struct_size;
    uint32_t abi_version;
    const char* module_id;

    int32_t (*on_init)(const AsaHostApi* host, const char* module_id, const char* config_json);
    void    (*on_host_ready)(const AsaHostCapabilities* caps);
    void    (*on_host_detached)(void);
    int32_t (*on_tick)(double dt_seconds, uint64_t frame_index);
    void    (*on_command_result)(uint64_t request_id, int32_t status, const char* result_json);
    void    (*on_shutdown)(void);
} AsaNativeModuleDescriptor;

typedef const AsaNativeModuleDescriptor* (*AsaNativeModuleEntryFn)(void);

/**
 * Single-Owner Lua Host Executor VTable (Revision #2):
 * ONLY the authorized host application links Lua 5.4 and accesses its lua_State*.
 * libasa_bridge_native.so never links a duplicate Lua runtime; instead it drains
 * validated commands on the host's GL/simulation thread through these callbacks.
 */
typedef int32_t (*AsaLuaExecCommandFn)(
    void* host_user_data,
    const char* module_id,
    const char* command_name,
    const char* payload_json,
    char* out_result_buf,
    size_t out_result_cap,
    size_t* out_result_len
);

typedef int32_t (*AsaLuaLoadScriptFn)(
    void* host_user_data,
    const char* module_id,
    const char* script_name,
    const char* script_source_utf8
);

typedef struct AsaLuaHostExecutor {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t lua_version_num;
    uint64_t capability_flags;
    void* host_user_data;
    AsaLuaExecCommandFn exec_command;
    AsaLuaLoadScriptFn load_script;
} AsaLuaHostExecutor;

/* Exported runtime host-coordination C entry points in libasa_bridge_native.so */
ASA_EXPORT int32_t  asa_bridge_host_attach(const AsaLuaHostExecutor* executor);
ASA_EXPORT void     asa_bridge_host_detach(void);
ASA_EXPORT int32_t  asa_bridge_register_command_cap(const char* command_name, uint64_t required_capability);
ASA_EXPORT int32_t  asa_bridge_register_module_caps(const char* module_id, uint64_t granted_capabilities);
ASA_EXPORT int32_t  asa_bridge_load_native_module(const char* module_id, const char* so_name, const char* config_json);
ASA_EXPORT int32_t  asa_bridge_load_lua_module_script(const char* module_id, const char* script_name, const char* source_utf8);
ASA_EXPORT int32_t  asa_bridge_enqueue_command(
    const char* module_id,
    const char* command_name,
    const char* payload_json,
    uint32_t timeout_ms,
    uint64_t* out_request_id
);
ASA_EXPORT int32_t  asa_bridge_cancel_command(uint64_t request_id);
ASA_EXPORT uint32_t asa_bridge_drain_frame(double dt_seconds, uint32_t max_cmds);
ASA_EXPORT int32_t  asa_bridge_get_capabilities(AsaHostCapabilities* out_caps);
ASA_EXPORT int32_t  asa_bridge_get_queue_stats(AsaQueueBenchmarkStats* out_stats);
ASA_EXPORT void     asa_bridge_shutdown_all(void);

#ifdef __cplusplus
}
#endif

#endif /* ASAFORGE_ASA_NATIVE_ABI_H */
