/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.inspector

import com.asaforge.core.model.ManifestSummary
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

/**
 * Clean-room AOSP binary Android XML (AXML) parser reading <manifest>, <uses-sdk>,
 * and <application> attributes directly from AndroidManifest.xml.
 */
object AxmlManifestParser {
    internal const val RES_STRING_POOL_TYPE = 0x0001
    internal const val RES_XML_TYPE = 0x0003
    internal const val RES_XML_START_ELEMENT_TYPE = 0x0102
    internal const val RES_XML_RESOURCE_MAP_TYPE = 0x0180

    internal const val UTF8_FLAG = 1 shl 8

    internal const val TYPE_STRING = 0x03
    internal const val TYPE_INT_DEC = 0x10
    internal const val TYPE_INT_HEX = 0x11
    internal const val TYPE_INT_BOOLEAN = 0x12

    internal const val ATTR_NAME = 0x01010003
    internal const val ATTR_VERSION_CODE = 0x0101021b
    internal const val ATTR_VERSION_NAME = 0x0101021c
    internal const val ATTR_MIN_SDK = 0x0101020c
    internal const val ATTR_TARGET_SDK = 0x01010270
    internal const val ATTR_DEBUGGABLE = 0x0101000f
    internal const val ATTR_EXTRACT_NATIVE_LIBS = 0x010104ea
    internal const val ATTR_APP_COMPONENT_FACTORY = 0x0101057a
    internal const val ATTR_VERSION_CODE_MAJOR = 0x01010576

    internal data class StringPool(
        val strings: List<String>,
        val isUtf8: Boolean,
        val flags: Int,
        val styleCount: Int,
        val stylesRawBytes: ByteArray,
        val styleOffsets: IntArray
    )

    fun parse(axmlBytes: ByteArray): ManifestSummary {
        val buf = ByteBuffer.wrap(axmlBytes).order(ByteOrder.LITTLE_ENDIAN)
        val rootType = buf.short.toInt() and 0xFFFF
        val rootHeaderSize = buf.short.toInt() and 0xFFFF
        val totalSize = buf.int
        require(rootType == RES_XML_TYPE) { "Invalid AXML root type: 0x${rootType.toString(16)}" }

        var stringPool: StringPool? = null
        var resIds = IntArray(0)

        var packageName = ""
        var versionName = ""
        var versionCodeLow = 0L
        var versionCodeMajor = 0L
        var minSdk: Int? = null
        var targetSdk: Int? = null
        var appComponentFactory: String? = null
        var applicationClassName: String? = null
        var extractNativeLibs: Boolean? = null
        var splitName: String? = null
        var debuggable = false
        val permissions = linkedSetOf<String>()
        val activities = linkedSetOf<String>()
        val services = linkedSetOf<String>()
        val receivers = linkedSetOf<String>()
        val providers = linkedSetOf<String>()

        var pos = rootHeaderSize
        val limit = minOf(totalSize, axmlBytes.size)
        while (pos + 8 <= limit) {
            val chunkType = readU16(axmlBytes, pos)
            val chunkHeaderSize = readU16(axmlBytes, pos + 2)
            val chunkSize = readI32(axmlBytes, pos + 4)
            if (chunkSize <= 0 || pos + chunkSize > limit) break

            when (chunkType) {
                RES_STRING_POOL_TYPE -> {
                    stringPool = parseStringPool(axmlBytes, pos, chunkSize)
                }
                RES_XML_RESOURCE_MAP_TYPE -> {
                    val count = (chunkSize - chunkHeaderSize) / 4
                    resIds = IntArray(count) { i -> readI32(axmlBytes, pos + chunkHeaderSize + i * 4) }
                }
                RES_XML_START_ELEMENT_TYPE -> {
                    val pool = stringPool
                    if (pool != null) {
                        val nameIdx = readI32(axmlBytes, pos + 20)
                        val elemName = pool.strings.getOrNull(nameIdx) ?: ""
                        val attrStart = readU16(axmlBytes, pos + 24)
                        val attrSize = readU16(axmlBytes, pos + 26)
                        val attrCount = readU16(axmlBytes, pos + 28)
                        val attrsBase = pos + chunkHeaderSize + attrStart

                        for (i in 0 until attrCount) {
                            val attrOff = attrsBase + i * attrSize
                            val attrNameIdx = readI32(axmlBytes, attrOff + 4)
                            val attrRawValIdx = readI32(axmlBytes, attrOff + 8)
                            val dataType = axmlBytes[attrOff + 15].toInt() and 0xFF
                            val dataVal = readI32(axmlBytes, attrOff + 16)

                            val attrName = pool.strings.getOrNull(attrNameIdx) ?: ""
                            val attrResId = if (attrNameIdx in resIds.indices) resIds[attrNameIdx] else 0

                            fun stringVal(): String? = when {
                                dataType == TYPE_STRING && dataVal in pool.strings.indices -> pool.strings[dataVal]
                                attrRawValIdx in pool.strings.indices -> pool.strings[attrRawValIdx]
                                else -> null
                            }

                            when (elemName) {
                                "manifest" -> when {
                                    attrName == "package" -> packageName = stringVal() ?: packageName
                                    attrName == "split" -> splitName = stringVal()
                                    attrResId == ATTR_VERSION_NAME || attrName == "versionName" ->
                                        versionName = stringVal() ?: versionName
                                    attrResId == ATTR_VERSION_CODE || attrName == "versionCode" ->
                                        if (dataType == TYPE_INT_DEC || dataType == TYPE_INT_HEX) {
                                            versionCodeLow = dataVal.toLong() and 0xFFFFFFFFL
                                        }
                                    attrResId == ATTR_VERSION_CODE_MAJOR || attrName == "versionCodeMajor" ->
                                        if (dataType == TYPE_INT_DEC || dataType == TYPE_INT_HEX) {
                                            versionCodeMajor = dataVal.toLong() and 0xFFFFFFFFL
                                        }
                                }
                                "uses-sdk" -> when {
                                    attrResId == ATTR_MIN_SDK || attrName == "minSdkVersion" ->
                                        if (dataType == TYPE_INT_DEC || dataType == TYPE_INT_HEX) minSdk = dataVal
                                    attrResId == ATTR_TARGET_SDK || attrName == "targetSdkVersion" ->
                                        if (dataType == TYPE_INT_DEC || dataType == TYPE_INT_HEX) targetSdk = dataVal
                                }
                                "application" -> when {
                                    attrResId == ATTR_NAME || attrName == "name" ->
                                        applicationClassName = stringVal()
                                    attrResId == ATTR_APP_COMPONENT_FACTORY || attrName == "appComponentFactory" ->
                                        appComponentFactory = stringVal()
                                    attrResId == ATTR_DEBUGGABLE || attrName == "debuggable" ->
                                        if (dataType == TYPE_INT_BOOLEAN || dataType == TYPE_INT_DEC) {
                                            debuggable = dataVal != 0
                                        }
                                    attrResId == ATTR_EXTRACT_NATIVE_LIBS || attrName == "extractNativeLibs" ->
                                        if (dataType == TYPE_INT_BOOLEAN || dataType == TYPE_INT_DEC) {
                                            extractNativeLibs = dataVal != 0
                                        }
                                }
                                "uses-permission", "uses-permission-sdk-23" -> {
                                    if (attrResId == ATTR_NAME || attrName == "name") {
                                        stringVal()?.takeIf { it.isNotBlank() }?.let { permissions += it }
                                    }
                                }
                                "activity", "activity-alias" -> {
                                    if (attrResId == ATTR_NAME || attrName == "name") {
                                        stringVal()?.takeIf { it.isNotBlank() }?.let { activities += it }
                                    }
                                }
                                "service" -> {
                                    if (attrResId == ATTR_NAME || attrName == "name") {
                                        stringVal()?.takeIf { it.isNotBlank() }?.let { services += it }
                                    }
                                }
                                "receiver" -> {
                                    if (attrResId == ATTR_NAME || attrName == "name") {
                                        stringVal()?.takeIf { it.isNotBlank() }?.let { receivers += it }
                                    }
                                }
                                "provider" -> {
                                    if (attrResId == ATTR_NAME || attrName == "name") {
                                        stringVal()?.takeIf { it.isNotBlank() }?.let { providers += it }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            pos += chunkSize
        }

        val fullVersionCode = (versionCodeMajor shl 32) or versionCodeLow
        return ManifestSummary(
            packageName = packageName,
            versionName = versionName,
            versionCode = fullVersionCode,
            minSdk = minSdk,
            targetSdk = targetSdk,
            appComponentFactory = appComponentFactory,
            splitName = splitName,
            debuggable = debuggable,
            applicationClassName = applicationClassName,
            extractNativeLibs = extractNativeLibs,
            permissions = permissions.toList().sorted(),
            activities = activities.toList().sorted(),
            services = services.toList().sorted(),
            receivers = receivers.toList().sorted(),
            providers = providers.toList().sorted()
        )
    }

    internal fun parseStringPool(bytes: ByteArray, chunkStart: Int, chunkSize: Int): StringPool {
        val headerSize = readU16(bytes, chunkStart + 2)
        val stringCount = readI32(bytes, chunkStart + 8)
        val styleCount = readI32(bytes, chunkStart + 12)
        val flags = readI32(bytes, chunkStart + 16)
        val stringsStart = readI32(bytes, chunkStart + 20)
        val stylesStart = readI32(bytes, chunkStart + 24)
        val isUtf8 = (flags and UTF8_FLAG) != 0

        val stringOffsets = IntArray(stringCount) { i ->
            readI32(bytes, chunkStart + headerSize + i * 4)
        }
        val styleOffsets = IntArray(styleCount) { i ->
            readI32(bytes, chunkStart + headerSize + stringCount * 4 + i * 4)
        }

        val stringsBase = chunkStart + stringsStart
        val strings = ArrayList<String>(stringCount)
        for (i in 0 until stringCount) {
            val off = stringsBase + stringOffsets[i]
            if (isUtf8) {
                var p = off
                val (_, charLenBytes) = readUtf8Length(bytes, p)
                p += charLenBytes
                val (byteLen, byteLenBytes) = readUtf8Length(bytes, p)
                p += byteLenBytes
                strings.add(String(bytes, p, byteLen, StandardCharsets.UTF_8))
            } else {
                var p = off
                val (charLen, charLenBytes) = readUtf16Length(bytes, p)
                p += charLenBytes
                strings.add(String(bytes, p, charLen * 2, StandardCharsets.UTF_16LE))
            }
        }

        val stylesRaw = if (styleCount > 0 && stylesStart > 0) {
            val start = chunkStart + stylesStart
            val end = chunkStart + chunkSize
            bytes.copyOfRange(start, end)
        } else {
            ByteArray(0)
        }

        return StringPool(
            strings = strings,
            isUtf8 = isUtf8,
            flags = flags,
            styleCount = styleCount,
            stylesRawBytes = stylesRaw,
            styleOffsets = styleOffsets
        )
    }

    private fun readUtf8Length(bytes: ByteArray, offset: Int): Pair<Int, Int> {
        val first = bytes[offset].toInt() and 0xFF
        return if ((first and 0x80) != 0) {
            val second = bytes[offset + 1].toInt() and 0xFF
            (((first and 0x7F) shl 8) or second) to 2
        } else {
            first to 1
        }
    }

    private fun readUtf16Length(bytes: ByteArray, offset: Int): Pair<Int, Int> {
        val first = readU16(bytes, offset)
        return if ((first and 0x8000) != 0) {
            val second = readU16(bytes, offset + 2)
            (((first and 0x7FFF) shl 16) or second) to 4
        } else {
            first to 2
        }
    }

    internal fun readU16(bytes: ByteArray, offset: Int): Int {
        return (bytes[offset].toInt() and 0xFF) or
            ((bytes[offset + 1].toInt() and 0xFF) shl 8)
    }

    internal fun readI32(bytes: ByteArray, offset: Int): Int {
        return (bytes[offset].toInt() and 0xFF) or
            ((bytes[offset + 1].toInt() and 0xFF) shl 8) or
            ((bytes[offset + 2].toInt() and 0xFF) shl 16) or
            ((bytes[offset + 3].toInt() and 0xFF) shl 24)
    }
}
