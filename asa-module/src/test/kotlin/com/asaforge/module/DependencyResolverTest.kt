package com.asaforge.module

import com.asaforge.module.deps.DependencyResolver
import com.asaforge.module.deps.ModuleDependencyException
import com.asaforge.module.model.AsaModulePayload
import com.asaforge.module.model.ModuleDependency
import org.junit.Assert.assertEquals
import org.junit.Test

class DependencyResolverTest {

    private fun mod(
        id: String,
        vc: Int = 100,
        deps: List<ModuleDependency> = emptyList(),
        libs: Map<String, ByteArray> = emptyMap()
    ) = AsaModulePayload(
        moduleId = id,
        name = id,
        version = "1.0.0",
        versionCode = vc,
        targetPackage = "com.asaforge.sandbox.basic",
        entryClassName = "com.example.$id",
        dexBytes = ByteArray(16),
        nativeLibsArm64 = libs,
        dependencies = deps
    )

    @Test
    fun ordersDependenciesBeforeDependents() {
        val modB = mod("mod.b", deps = listOf(ModuleDependency("mod.a")))
        val modA = mod("mod.a")
        val ordered = DependencyResolver.resolveLoadOrder(listOf(modB, modA))
        assertEquals(listOf("mod.a", "mod.b"), ordered.map { it.moduleId })
    }

    @Test(expected = ModuleDependencyException::class)
    fun detectsCircularDependency() {
        val a = mod("mod.a", deps = listOf(ModuleDependency("mod.b")))
        val b = mod("mod.b", deps = listOf(ModuleDependency("mod.a")))
        DependencyResolver.resolveLoadOrder(listOf(a, b))
    }

    @Test(expected = ModuleDependencyException::class)
    fun detectsNativeLibraryCollision() {
        val a = mod("mod.a", libs = mapOf("libshared.so" to ByteArray(8)))
        val b = mod("mod.b", libs = mapOf("libshared.so" to ByteArray(8)))
        DependencyResolver.resolveLoadOrder(listOf(a, b))
    }
}
