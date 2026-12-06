/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.asaforge.bridge.sdk;

public final class AsaHostInfo {
    public final int hostApiVersion;
    public final int luaVersionNum;
    public final long capabilityFlags;
    public final String hostLabel;

    public AsaHostInfo(int hostApiVersion, int luaVersionNum, long capabilityFlags, String hostLabel) {
        this.hostApiVersion = hostApiVersion;
        this.luaVersionNum = luaVersionNum;
        this.capabilityFlags = capabilityFlags;
        this.hostLabel = hostLabel != null ? hostLabel : "";
    }
}
