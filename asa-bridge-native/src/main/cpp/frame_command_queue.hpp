/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
#ifndef ASAFORGE_FRAME_COMMAND_QUEUE_HPP
#define ASAFORGE_FRAME_COMMAND_QUEUE_HPP

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

#include "asaforge/asa_native_abi.h"

namespace asaforge {

struct QueuedCommand {
    uint64_t request_id = 0;
    uint64_t generation = 0;
    int64_t enqueue_ns = 0;
    int64_t deadline_ns = 0;
    std::string module_id;
    std::string command_name;
    std::string payload_json;
};

struct DrainedOutcome {
    uint64_t request_id = 0;
    std::string module_id;
    int32_t status = ASA_OK;
    std::string result_json;
    uint64_t latency_us = 0;
};

/**
 * Bounded, thread-safe UI-to-GL command queue with:
 * - Fixed ring capacity (MAX_CAPACITY = 128) & payload size cap (16 KB)
 * - Per-command TTL timeout (ASA_ERR_TIMEOUT)
 * - Individual request cancellation & session generation invalidation (ASA_ERR_CANCELLED)
 * - Real-time latency percentile tracking (p50 / p95 / max in microseconds)
 */
class FrameCommandQueue {
public:
    static constexpr size_t MAX_CAPACITY = 128;
    static constexpr size_t MAX_CMD_LEN = 64;
    static constexpr size_t MAX_PAYLOAD_BYTES = 16 * 1024;
    static constexpr uint32_t DEFAULT_TIMEOUT_MS = 5000;
    static constexpr size_t LATENCY_WINDOW = 256;

    static int64_t monotonic_now_ns() {
        using namespace std::chrono;
        return duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
    }

    int32_t enqueue(
        const std::string& module_id,
        const std::string& command_name,
        const std::string& payload_json,
        uint32_t timeout_ms,
        uint64_t* out_request_id
    ) {
        if (module_id.empty() || command_name.empty() || command_name.size() > MAX_CMD_LEN) {
            return ASA_ERR_INVALID_ARG;
        }
        if (payload_json.size() > MAX_PAYLOAD_BYTES) {
            return ASA_ERR_INVALID_ARG;
        }

        std::lock_guard<std::mutex> lock(mu_);
        if (count_ >= MAX_CAPACITY) {
            total_dropped_full_++;
            return ASA_ERR_QUEUE_FULL;
        }

        const uint64_t req_id = ++next_request_id_;
        const int64_t now = monotonic_now_ns();
        const uint32_t ttl = (timeout_ms == 0) ? DEFAULT_TIMEOUT_MS : timeout_ms;

        QueuedCommand cmd;
        cmd.request_id = req_id;
        cmd.generation = current_generation_;
        cmd.enqueue_ns = now;
        cmd.deadline_ns = now + static_cast<int64_t>(ttl) * 1000000LL;
        cmd.module_id = module_id;
        cmd.command_name = command_name;
        cmd.payload_json = payload_json;

        ring_[tail_] = std::move(cmd);
        tail_ = (tail_ + 1) % MAX_CAPACITY;
        count_++;
        total_enqueued_++;

        if (out_request_id) *out_request_id = req_id;
        return ASA_OK;
    }

    int32_t cancel(uint64_t request_id) {
        if (request_id == 0) return ASA_ERR_INVALID_ARG;
        std::lock_guard<std::mutex> lock(mu_);
        cancelled_ids_.insert(request_id);
        return ASA_OK;
    }

    uint64_t invalidate_generation(std::vector<DrainedOutcome>* cancelled_out = nullptr) {
        std::lock_guard<std::mutex> lock(mu_);
        current_generation_++;
        while (count_ > 0) {
            QueuedCommand cmd = std::move(ring_[head_]);
            head_ = (head_ + 1) % MAX_CAPACITY;
            count_--;
            total_cancelled_++;
            cancelled_ids_.erase(cmd.request_id);
            if (cancelled_out) {
                cancelled_out->push_back(DrainedOutcome{
                    cmd.request_id,
                    std::move(cmd.module_id),
                    ASA_ERR_CANCELLED,
                    "{\"error\":\"session_invalidated\"}",
                    0
                });
            }
        }
        cancelled_ids_.clear();
        return current_generation_;
    }

    uint64_t generation() const {
        std::lock_guard<std::mutex> lock(mu_);
        return current_generation_;
    }

    /**
     * Pops up to max_cmds valid commands for execution on the GL thread,
     * separating out any expired (ASA_ERR_TIMEOUT) or cancelled (ASA_ERR_CANCELLED) commands.
     */
    void pop_batch(
        uint32_t max_cmds,
        std::vector<QueuedCommand>& ready_out,
        std::vector<DrainedOutcome>& rejected_out
    ) {
        const int64_t now = monotonic_now_ns();
        std::lock_guard<std::mutex> lock(mu_);
        uint32_t taken = 0;
        while (count_ > 0 && taken < max_cmds) {
            QueuedCommand cmd = std::move(ring_[head_]);
            head_ = (head_ + 1) % MAX_CAPACITY;
            count_--;

            const bool is_cancelled =
                (cmd.generation != current_generation_) ||
                (cancelled_ids_.erase(cmd.request_id) > 0);

            if (is_cancelled) {
                total_cancelled_++;
                rejected_out.push_back(DrainedOutcome{
                    cmd.request_id,
                    std::move(cmd.module_id),
                    ASA_ERR_CANCELLED,
                    "{\"error\":\"cancelled\"}",
                    0
                });
                continue;
            }
            if (now > cmd.deadline_ns) {
                total_timed_out_++;
                rejected_out.push_back(DrainedOutcome{
                    cmd.request_id,
                    std::move(cmd.module_id),
                    ASA_ERR_TIMEOUT,
                    "{\"error\":\"timeout\"}",
                    static_cast<uint64_t>((now - cmd.enqueue_ns) / 1000LL)
                });
                continue;
            }
            ready_out.push_back(std::move(cmd));
            taken++;
        }
    }

    void record_drained(uint64_t latency_us, bool cap_denied = false) {
        std::lock_guard<std::mutex> lock(mu_);
        total_drained_++;
        if (cap_denied) total_cap_denied_++;
        latency_samples_[latency_cursor_] = latency_us;
        latency_cursor_ = (latency_cursor_ + 1) % LATENCY_WINDOW;
        if (latency_count_ < LATENCY_WINDOW) latency_count_++;
        if (latency_us > latency_max_us_) latency_max_us_ = latency_us;
    }

    void fill_stats(AsaQueueBenchmarkStats* out, uint64_t active_modules) const {
        if (!out) return;
        std::lock_guard<std::mutex> lock(mu_);
        out->struct_size = sizeof(AsaQueueBenchmarkStats);
        out->pending_count = static_cast<uint32_t>(count_);
        out->total_enqueued = total_enqueued_;
        out->total_drained = total_drained_;
        out->total_dropped_full = total_dropped_full_;
        out->total_timed_out = total_timed_out_;
        out->total_cancelled = total_cancelled_;
        out->total_cap_denied = total_cap_denied_;
        out->latency_max_us = latency_max_us_;
        out->active_native_modules = active_modules;

        if (latency_count_ == 0) {
            out->latency_p50_us = 0;
            out->latency_p95_us = 0;
            return;
        }
        std::vector<uint64_t> sorted(latency_samples_.begin(), latency_samples_.begin() + latency_count_);
        std::sort(sorted.begin(), sorted.end());
        out->latency_p50_us = sorted[sorted.size() / 2];
        const size_t idx95 = (sorted.size() * 95) / 100;
        out->latency_p95_us = sorted[std::min(idx95, sorted.size() - 1)];
    }

private:
    mutable std::mutex mu_;
    std::array<QueuedCommand, MAX_CAPACITY> ring_{};
    size_t head_ = 0;
    size_t tail_ = 0;
    size_t count_ = 0;
    uint64_t next_request_id_ = 0;
    uint64_t current_generation_ = 1;
    std::unordered_set<uint64_t> cancelled_ids_;

    uint64_t total_enqueued_ = 0;
    uint64_t total_drained_ = 0;
    uint64_t total_dropped_full_ = 0;
    uint64_t total_timed_out_ = 0;
    uint64_t total_cancelled_ = 0;
    uint64_t total_cap_denied_ = 0;

    std::array<uint64_t, LATENCY_WINDOW> latency_samples_{};
    size_t latency_cursor_ = 0;
    size_t latency_count_ = 0;
    uint64_t latency_max_us_ = 0;
};

}  // namespace asaforge

#endif  // ASAFORGE_FRAME_COMMAND_QUEUE_HPP
