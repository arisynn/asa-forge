/*
 * Copyright (c) 2026 Karisyono <arisyn@outlook.co.id>
 * SPDX-License-Identifier: MPL-2.0
 */
package com.asaforge.core.packager

import com.asaforge.core.inspector.AxmlManifestParser
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

/**
 * Clean-room binary Android XML (AXML) editor supporting safe replacement AND insertion of
 * <application android:appComponentFactory="..."> in UTF-8 and UTF-16 string pools.
 */
object AxmlManifestEditor {
    private const val SORTED_FLAG = 1 shl 0
    private const val ANDROID_NS_URI = "http://schemas.android.com/apk/res/android"

    data class EditResult(
        val patchedBytes: ByteArray,
        val previousFactory: String?,
        val newFactory: String
    )

    /**
     * Resolves Android manifest shorthand class names (e.g. ".MyFactory" or "MyFactory")
     * against the application's manifest packageName into fully qualified class names.
     */
    fun normalizeComponentClassName(rawClassName: String?, packageName: String): String {
        val trimmed = rawClassName?.trim().orEmpty()
        if (trimmed.isEmpty()) return ""
        if (trimmed.startsWith(".")) {
            return if (packageName.isNotBlank()) packageName + trimmed else trimmed
        }
        if (!trimmed.contains('.')) {
            return if (packageName.isNotBlank()) "$packageName.$trimmed" else trimmed
        }
        return trimmed
    }

    fun replaceAppComponentFactory(axmlBytes: ByteArray, newFactoryClassName: String): EditResult {
        require(newFactoryClassName.isNotBlank()) { "newFactoryClassName must not be blank." }

        val rootType = AxmlManifestParser.readU16(axmlBytes, 0)
        val rootHeaderSize = AxmlManifestParser.readU16(axmlBytes, 2)
        val totalSize = AxmlManifestParser.readI32(axmlBytes, 4)
        require(rootType == AxmlManifestParser.RES_XML_TYPE) {
            "Invalid AXML root type: 0x${rootType.toString(16)}"
        }

        var stringPoolPos = -1
        var stringPoolSize = 0
        var resMapPos = -1
        var resMapHeaderSize = 8
        var resMapSize = 0
        var resIds = IntArray(0)
        var appElemPos = -1
        var appElemHeaderSize = 0
        var appElemSize = 0
        var targetAttrFileOffset = -1
        var previousFactory: String? = null
        var parsedPool: AxmlManifestParser.StringPool? = null

        var pos = rootHeaderSize
        val limit = minOf(totalSize, axmlBytes.size)
        while (pos + 8 <= limit) {
            val chunkType = AxmlManifestParser.readU16(axmlBytes, pos)
            val chunkHeaderSize = AxmlManifestParser.readU16(axmlBytes, pos + 2)
            val chunkSize = AxmlManifestParser.readI32(axmlBytes, pos + 4)
            if (chunkSize <= 0 || pos + chunkSize > limit) break

            when (chunkType) {
                AxmlManifestParser.RES_STRING_POOL_TYPE -> {
                    stringPoolPos = pos
                    stringPoolSize = chunkSize
                    parsedPool = AxmlManifestParser.parseStringPool(axmlBytes, pos, chunkSize)
                }
                AxmlManifestParser.RES_XML_RESOURCE_MAP_TYPE -> {
                    resMapPos = pos
                    resMapHeaderSize = chunkHeaderSize
                    resMapSize = chunkSize
                    val count = (chunkSize - chunkHeaderSize) / 4
                    resIds = IntArray(count) { i ->
                        AxmlManifestParser.readI32(axmlBytes, pos + chunkHeaderSize + i * 4)
                    }
                }
                AxmlManifestParser.RES_XML_START_ELEMENT_TYPE -> {
                    val pool = parsedPool
                    if (pool != null) {
                        val nameIdx = AxmlManifestParser.readI32(axmlBytes, pos + 20)
                        val elemName = pool.strings.getOrNull(nameIdx) ?: ""
                        if (elemName == "application" && appElemPos < 0) {
                            appElemPos = pos
                            appElemHeaderSize = chunkHeaderSize
                            appElemSize = chunkSize
                            val attrStart = AxmlManifestParser.readU16(axmlBytes, pos + 24)
                            val attrSize = AxmlManifestParser.readU16(axmlBytes, pos + 26)
                            val attrCount = AxmlManifestParser.readU16(axmlBytes, pos + 28)
                            val attrsBase = pos + chunkHeaderSize + attrStart
                            for (i in 0 until attrCount) {
                                val attrOff = attrsBase + i * attrSize
                                val attrNameIdx = AxmlManifestParser.readI32(axmlBytes, attrOff + 4)
                                val attrName = pool.strings.getOrNull(attrNameIdx) ?: ""
                                val attrResId = if (attrNameIdx in resIds.indices) resIds[attrNameIdx] else 0
                                if (attrResId == AxmlManifestParser.ATTR_APP_COMPONENT_FACTORY ||
                                    attrName == "appComponentFactory"
                                ) {
                                    targetAttrFileOffset = attrOff
                                    val dataType = axmlBytes[attrOff + 15].toInt() and 0xFF
                                    val dataVal = AxmlManifestParser.readI32(axmlBytes, attrOff + 16)
                                    val rawVal = AxmlManifestParser.readI32(axmlBytes, attrOff + 8)
                                    previousFactory = when {
                                        dataType == AxmlManifestParser.TYPE_STRING && dataVal in pool.strings.indices ->
                                            pool.strings[dataVal]
                                        rawVal in pool.strings.indices ->
                                            pool.strings[rawVal]
                                        else -> null
                                    }
                                    break
                                }
                            }
                        }
                    }
                }
            }
            pos += chunkSize
        }

        val pool = requireNotNull(parsedPool) { "String pool chunk missing in AndroidManifest.xml." }
        require(stringPoolPos == rootHeaderSize) { "Unexpected string pool chunk position: $stringPoolPos" }
        require(appElemPos >= 0) { "Target AndroidManifest.xml does not contain an <application> element." }

        // Fast path: replace existing android:appComponentFactory attribute in place
        if (targetAttrFileOffset >= 0) {
            val updatedStrings = pool.strings.toMutableList()
            val newStringIdx = updatedStrings.size
            updatedStrings.add(newFactoryClassName)

            val newStringPoolChunk = buildStringPoolChunk(
                strings = updatedStrings,
                isUtf8 = pool.isUtf8,
                originalFlags = pool.flags and SORTED_FLAG.inv(),
                styleCount = pool.styleCount,
                styleOffsets = pool.styleOffsets,
                stylesRawBytes = pool.stylesRawBytes
            )

            val tailStart = stringPoolPos + stringPoolSize
            val tailBytes = axmlBytes.copyOfRange(tailStart, limit)

            val relativeAttrOff = targetAttrFileOffset - tailStart
            writeI32(tailBytes, relativeAttrOff + 8, newStringIdx)
            writeU16(tailBytes, relativeAttrOff + 12, 8)
            tailBytes[relativeAttrOff + 14] = 0
            tailBytes[relativeAttrOff + 15] = AxmlManifestParser.TYPE_STRING.toByte()
            writeI32(tailBytes, relativeAttrOff + 16, newStringIdx)

            val newTotalSize = rootHeaderSize + newStringPoolChunk.size + tailBytes.size
            val out = ByteArray(newTotalSize)
            writeU16(out, 0, AxmlManifestParser.RES_XML_TYPE)
            writeU16(out, 2, rootHeaderSize)
            writeI32(out, 4, newTotalSize)
            System.arraycopy(newStringPoolChunk, 0, out, rootHeaderSize, newStringPoolChunk.size)
            System.arraycopy(tailBytes, 0, out, rootHeaderSize + newStringPoolChunk.size, tailBytes.size)

            return EditResult(
                patchedBytes = out,
                previousFactory = previousFactory,
                newFactory = newFactoryClassName
            )
        }

        // Insertion path: ordinary Android app whose <application> does not declare android:appComponentFactory yet
        val androidNsIdx = pool.strings.indexOf(ANDROID_NS_URI)
        require(androidNsIdx >= 0) {
            "Android XML namespace '$ANDROID_NS_URI' not found in target AndroidManifest.xml."
        }

        val updatedStrings = pool.strings.toMutableList()
        val existingAttrIdx = resIds.indexOfFirst { it == AxmlManifestParser.ATTR_APP_COMPONENT_FACTORY }
        val attrNameIdx: Int
        val newResMapChunk: ByteArray
        if (existingAttrIdx >= 0 && existingAttrIdx in updatedStrings.indices) {
            attrNameIdx = existingAttrIdx
            newResMapChunk = buildResourceMapChunk(resIds)
        } else {
            attrNameIdx = updatedStrings.size
            updatedStrings.add("appComponentFactory")
            val expandedResIds = IntArray(attrNameIdx + 1)
            System.arraycopy(resIds, 0, expandedResIds, 0, minOf(resIds.size, expandedResIds.size))
            expandedResIds[attrNameIdx] = AxmlManifestParser.ATTR_APP_COMPONENT_FACTORY
            newResMapChunk = buildResourceMapChunk(expandedResIds)
        }
        val newValueIdx = updatedStrings.size
        updatedStrings.add(newFactoryClassName)

        val newStringPoolChunk = buildStringPoolChunk(
            strings = updatedStrings,
            isUtf8 = pool.isUtf8,
            originalFlags = pool.flags and SORTED_FLAG.inv(),
            styleCount = pool.styleCount,
            styleOffsets = pool.styleOffsets,
            stylesRawBytes = pool.stylesRawBytes
        )

        // Expand <application> start-element chunk by inserting a 20-byte ResXMLTree_attribute in resId order
        val attrStart = AxmlManifestParser.readU16(axmlBytes, appElemPos + 24)
        val attrSize = AxmlManifestParser.readU16(axmlBytes, appElemPos + 26)
        val attrCount = AxmlManifestParser.readU16(axmlBytes, appElemPos + 28)
        require(attrSize == 20) { "Unsupported AXML attribute size: $attrSize" }
        val attrsRelBase = appElemHeaderSize + attrStart

        var insertIndex = attrCount
        for (i in 0 until attrCount) {
            val attrOff = appElemPos + attrsRelBase + i * attrSize
            val existingNameIdx = AxmlManifestParser.readI32(axmlBytes, attrOff + 4)
            val existingResId = if (existingNameIdx in resIds.indices) resIds[existingNameIdx] else 0
            if (existingResId == 0 || Integer.compareUnsigned(existingResId, AxmlManifestParser.ATTR_APP_COMPONENT_FACTORY) > 0) {
                insertIndex = i
                break
            }
        }

        val newAttrBytes = ByteArray(20)
        writeI32(newAttrBytes, 0, androidNsIdx)
        writeI32(newAttrBytes, 4, attrNameIdx)
        writeI32(newAttrBytes, 8, newValueIdx)
        writeU16(newAttrBytes, 12, 8)
        newAttrBytes[14] = 0
        newAttrBytes[15] = AxmlManifestParser.TYPE_STRING.toByte()
        writeI32(newAttrBytes, 16, newValueIdx)

        val insertRelOff = attrsRelBase + insertIndex * attrSize
        val newAppElemChunk = ByteArray(appElemSize + 20)
        System.arraycopy(axmlBytes, appElemPos, newAppElemChunk, 0, insertRelOff)
        System.arraycopy(newAttrBytes, 0, newAppElemChunk, insertRelOff, 20)
        System.arraycopy(
            axmlBytes,
            appElemPos + insertRelOff,
            newAppElemChunk,
            insertRelOff + 20,
            appElemSize - insertRelOff
        )
        writeI32(newAppElemChunk, 4, appElemSize + 20)
        writeU16(newAppElemChunk, 28, attrCount + 1)
        // Adjust 1-based idIndex / classIndex / styleIndex if shifted by insertion
        for (idxOff in intArrayOf(30, 32, 34)) {
            val oneBased = AxmlManifestParser.readU16(newAppElemChunk, idxOff)
            if (oneBased > 0 && oneBased - 1 >= insertIndex) {
                writeU16(newAppElemChunk, idxOff, oneBased + 1)
            }
        }

        // Reassemble full AXML binary cleanly
        val bodyOut = ByteArrayOutputStream()
        bodyOut.write(newStringPoolChunk)

        val afterPool = stringPoolPos + stringPoolSize
        if (resMapPos >= 0) {
            // Preserve any chunks between string pool and resMap (normally 0 bytes)
            if (resMapPos > afterPool) {
                bodyOut.write(axmlBytes, afterPool, resMapPos - afterPool)
            }
            bodyOut.write(newResMapChunk)
            val afterResMap = resMapPos + resMapSize
            bodyOut.write(axmlBytes, afterResMap, appElemPos - afterResMap)
        } else {
            // Manifest had no resource map chunk at all; emit immediately after string pool
            bodyOut.write(newResMapChunk)
            bodyOut.write(axmlBytes, afterPool, appElemPos - afterPool)
        }
        bodyOut.write(newAppElemChunk)
        val afterAppElem = appElemPos + appElemSize
        if (afterAppElem < limit) {
            bodyOut.write(axmlBytes, afterAppElem, limit - afterAppElem)
        }

        val bodyBytes = bodyOut.toByteArray()
        val newTotalSize = rootHeaderSize + bodyBytes.size
        val out = ByteArray(newTotalSize)
        writeU16(out, 0, AxmlManifestParser.RES_XML_TYPE)
        writeU16(out, 2, rootHeaderSize)
        writeI32(out, 4, newTotalSize)
        System.arraycopy(bodyBytes, 0, out, rootHeaderSize, bodyBytes.size)

        return EditResult(
            patchedBytes = out,
            previousFactory = null,
            newFactory = newFactoryClassName
        )
    }

    private fun buildResourceMapChunk(resIds: IntArray): ByteArray {
        val headerSize = 8
        val totalSize = headerSize + resIds.size * 4
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(AxmlManifestParser.RES_XML_RESOURCE_MAP_TYPE.toShort())
        buf.putShort(headerSize.toShort())
        buf.putInt(totalSize)
        for (id in resIds) buf.putInt(id)
        return buf.array()
    }

    private fun buildStringPoolChunk(
        strings: List<String>,
        isUtf8: Boolean,
        originalFlags: Int,
        styleCount: Int,
        styleOffsets: IntArray,
        stylesRawBytes: ByteArray
    ): ByteArray {
        val headerSize = 28
        val offsets = IntArray(strings.size)
        val dataOut = ByteArrayOutputStream()

        for (i in strings.indices) {
            offsets[i] = dataOut.size()
            val s = strings[i]
            if (isUtf8) {
                val utf8 = s.toByteArray(StandardCharsets.UTF_8)
                writeUtf8Length(dataOut, s.length)
                writeUtf8Length(dataOut, utf8.size)
                dataOut.write(utf8)
                dataOut.write(0)
            } else {
                val utf16 = s.toByteArray(StandardCharsets.UTF_16LE)
                writeUtf16Length(dataOut, s.length)
                dataOut.write(utf16)
                dataOut.write(0)
                dataOut.write(0)
            }
        }
        while (dataOut.size() % 4 != 0) dataOut.write(0)
        val stringData = dataOut.toByteArray()

        val stringsStart = headerSize + strings.size * 4 + styleCount * 4
        val stylesStart = if (styleCount > 0) stringsStart + stringData.size else 0
        val paddedStylesSize = ((stylesRawBytes.size + 3) / 4) * 4
        val totalChunkSize = stringsStart + stringData.size + if (styleCount > 0) paddedStylesSize else 0

        val buf = ByteBuffer.allocate(totalChunkSize).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(AxmlManifestParser.RES_STRING_POOL_TYPE.toShort())
        buf.putShort(headerSize.toShort())
        buf.putInt(totalChunkSize)
        buf.putInt(strings.size)
        buf.putInt(styleCount)
        buf.putInt(originalFlags)
        buf.putInt(stringsStart)
        buf.putInt(stylesStart)
        for (off in offsets) buf.putInt(off)
        for (sOff in styleOffsets) buf.putInt(sOff)
        buf.put(stringData)
        if (styleCount > 0 && stylesRawBytes.isNotEmpty()) {
            buf.put(stylesRawBytes)
            repeat(paddedStylesSize - stylesRawBytes.size) { buf.put(0) }
        }
        return buf.array()
    }

    private fun writeUtf8Length(out: ByteArrayOutputStream, len: Int) {
        if (len >= 0x80) {
            out.write(((len shr 8) and 0x7F) or 0x80)
            out.write(len and 0xFF)
        } else {
            out.write(len and 0x7F)
        }
    }

    private fun writeUtf16Length(out: ByteArrayOutputStream, len: Int) {
        if (len >= 0x8000) {
            val hi = ((len shr 16) and 0x7FFF) or 0x8000
            val lo = len and 0xFFFF
            out.write(hi and 0xFF)
            out.write((hi shr 8) and 0xFF)
            out.write(lo and 0xFF)
            out.write((lo shr 8) and 0xFF)
        } else {
            out.write(len and 0xFF)
            out.write((len shr 8) and 0xFF)
        }
    }

    private fun writeU16(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = (value and 0xFF).toByte()
        bytes[offset + 1] = ((value shr 8) and 0xFF).toByte()
    }

    private fun writeI32(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = (value and 0xFF).toByte()
        bytes[offset + 1] = ((value shr 8) and 0xFF).toByte()
        bytes[offset + 2] = ((value shr 16) and 0xFF).toByte()
        bytes[offset + 3] = ((value shr 24) and 0xFF).toByte()
    }
}
