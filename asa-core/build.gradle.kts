plugins {
    id("org.jetbrains.kotlin.jvm")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    api(project(":asa-guard"))
    api(project(":asa-module"))
    implementation("com.android.tools.build:apksig:8.9.1")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.79")
    implementation("org.bouncycastle:bcprov-jdk18on:1.79")
    testImplementation("junit:junit:4.13.2")
}

tasks.register<JavaExec>("runCli") {
    group = "application"
    description = "Run Asa Forge CLI for CI inspection, module verification, and authorized target patching"
    classpath = sourceSets["main"].runtimeClasspath
    mainClass.set("com.asaforge.core.cli.AsaForgeCliKt")
}
