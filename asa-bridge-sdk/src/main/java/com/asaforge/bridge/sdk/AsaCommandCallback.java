/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.asaforge.bridge.sdk;

public interface AsaCommandCallback {
    void onCommandResult(long requestId, int statusCode, String resultJson);
}
