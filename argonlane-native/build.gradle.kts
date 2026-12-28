/*
 * Copyright 2026 Nikan Radan
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import java.security.MessageDigest
import java.util.*

plugins { base }

val platform = when {
    System.getProperty("os.name").startsWith("Windows") -> "windows"
    System.getProperty("os.name").startsWith("Mac") -> "macos"
    System.getProperty("os.name").startsWith("FreeBSD") -> "freebsd"
    else -> "linux"
}
val cpu = when (System.getProperty("os.arch")) {
    "amd64", "x86_64" -> "x64"
    "aarch64", "arm64" -> "arm64"
    else -> error("Unsupported architecture")
}
// The Rust toolchain determines the host artifact. Universal builds can consume
// prebuilt artifacts on a Linux packaging host without a Rust installation.
val host = if (platform == "linux" && !providers.gradleProperty("universal").isPresent && providers.exec {
    commandLine("rustc", "-vV")
}.standardOutput.asText.get().lineSequence().any { it.startsWith("host: ") && it.endsWith("-linux-musl") })
    "linux-musl-$cpu" else "$platform-$cpu"
val fileName: String = System.mapLibraryName("argonlane")
val targetDir = layout.buildDirectory.dir("cargo")
// Exec can retain its configuration-time environment on a configuration-cache hit.
// Refresh it in the task action and keep Cargo's own incremental build directory.
fun Exec.useCargoEnvironment(outputPath: String) {
    doFirst {
        setEnvironment(System.getenv())
        val bin = File(System.getProperty("user.home"), ".cargo/bin")
        if (File.separatorChar == '\\' && bin.resolve("rustc.exe").isFile) {
            environment("PATH", bin.absolutePath + File.pathSeparator + System.getenv("PATH"))
        }
        environment("CARGO_TARGET_DIR", outputPath)
    }
}
val cross = providers.gradleProperty("cross").isPresent
val universal = providers.gradleProperty("universal").isPresent
val publishing = gradle.startParameter.taskNames.any { it.contains("Central", true) || it.contains("Nmcp", true) }
check(!cross || (!universal && !publishing)) { "-Pcross is for local use. Release builds require the attested -Puniversal bundle." }
val rustupBin = file(System.getProperty("user.home") + "/.cargo/bin")
val compiler: String = if (platform == "windows" && rustupBin.resolve("rustc.exe").isFile)
    rustupBin.resolve("rustc.exe").absolutePath else "rustc"
val bootstrapFlags = if (platform == "windows") listOf("-Clinker=lld-link", "-Clink-arg=/Brepro")
    else listOf("-Clinker=clang", "-Clink-arg=-fuse-ld=lld")
val nativeTool = layout.buildDirectory.file("tools/native_build" + if (platform == "windows") ".exe" else "")
val compileNativeBuildTool = tasks.register<Exec>("compileNativeBuildTool") {
    group = "build"
    description = "Compile the host-only Rust path remapping and verification tool."
    inputs.files("tools/native_build.rs", "tools/llvm.rs", "tools/apple_sdk.rs")
    inputs.property("host", host)
    outputs.file(nativeTool)
    commandLine(compiler, "--edition=2024", *bootstrapFlags.toTypedArray(), "tools/native_build.rs", "-o", nativeTool.get().asFile)
}
val explicitSdk = gradle.startParameter.taskNames.any { it.substringAfterLast(':') == "extractMacosSdk" }
val extractMacosSdk = tasks.register<Exec>("extractMacosSdk") {
    group = "build"
    description = "Prepare a local macOS linker SDK from the first Command Line Tools DMG in the project root."
    dependsOn(compileNativeBuildTool)
    inputs.file(nativeTool)
    useCargoEnvironment(targetDir.get().asFile.absolutePath)
    commandLine(nativeTool.get().asFile, if (explicitSdk) "extract-sdk" else "prepare-sdk")
    val requested = explicitSdk
    onlyIf {
        requested || (System.getenv("ARGONLANE_MACOS_SDK") == null &&
            listOf("X64", "ARM64").any { System.getenv("ARGONLANE_SYSROOT_MACOS_$it") == null })
    }
}
tasks.register<Exec>("testSdkExtractor") {
    group = "verification"
    description = "Run the host-only Rust SDK extractor tests without an Apple disk image."
    dependsOn(compileNativeBuildTool)
    inputs.file(nativeTool)
    useCargoEnvironment(targetDir.get().asFile.absolutePath)
    commandLine(nativeTool.get().asFile, "test-sdk")
}
val releaseBinary = targetDir.get().file("remapped/release/$fileName")
val compileNatives = tasks.register<Exec>("compileNatives") {
    group = "build"
    description = "Build the host RustCrypto bridge using the locked dependency graph."
    inputs.files("Cargo.toml", "Cargo.lock", fileTree("src"))
    inputs.property("host", host)
    dependsOn(compileNativeBuildTool)
    inputs.file(nativeTool)
    outputs.file(releaseBinary)
    // Let Cargo check the compiler, flags and profile even when the sources are unchanged.
    outputs.upToDateWhen { false }
    useCargoEnvironment(targetDir.get().asFile.absolutePath)
    commandLine(nativeTool.get().asFile, "build")
}
// Each task emits exactly one verified target library. Local cross builds are
// deliberately separate from the attested release bundle at the repository root.
val crossRoot = layout.buildDirectory.dir("cross")
val crossBundle = crossRoot.map { it.dir("native-bundle") }
val systems = listOf("linux", "linux-musl", "macos", "windows", "freebsd")
val targets = systems.flatMap { os ->
    listOf("x64", "arm64").map { arch -> "$os-$arch" }
}
val crossTasks = targets.associateWith { id ->
    val taskSuffix = id.split('-').joinToString("") { it.replaceFirstChar(Char::uppercaseChar) }
    val binary = when (id.substringBefore('-')) {
        "windows" -> "argonlane.dll"
        "macos" -> "libargonlane.dylib"
        else -> "libargonlane.so"
    }
    tasks.register<Exec>("cross$taskSuffix") {
        group = "build"
        description = "Build the $id bridge using Rust, LLVM and the target system libraries."
        dependsOn(compileNativeBuildTool)
        inputs.files(nativeTool, "Cargo.toml", "Cargo.lock", fileTree("src"))
        outputs.file(targetDir.map { it.file("remapped/cross/$id/$binary") })
        outputs.upToDateWhen { false }
        if (id.startsWith("macos-")) dependsOn(extractMacosSdk)
        useCargoEnvironment(targetDir.get().asFile.absolutePath)
        commandLine(nativeTool.get().asFile, "build", id)
    }
}
val crossAll = tasks.register<Sync>("crossAll") {
    group = "build"
    description = "Build all ten LLVM targets and write a local SHA-256 manifest."
    into(crossBundle)
    crossTasks.forEach { (id, task) -> from(task) { into(id) } }
    val bundleRoot = crossBundle.get().asFile
    val expected = targets.toSet()
    doLast {
        val libraries = bundleRoot.walkTopDown().filter { it.isFile && it.parentFile != bundleRoot }.toList()
        check(libraries.size == expected.size && libraries.map { it.parentFile.name }.toSet() == expected)
        val sums = libraries.map { file ->
            val hash = MessageDigest.getInstance("SHA-256").digest(file.readBytes())
            HexFormat.of().formatHex(hash) + "  " + file.relativeTo(bundleRoot).invariantSeparatorsPath
        }.sorted()
        bundleRoot.resolve("SHA256SUMS").writeText(sums.joinToString("\n", postfix = "\n"))
    }
}
tasks.register<Exec>("checkAllTargets") {
    group = "verification"
    description = "Check all ten Rust targets without linking or running foreign binaries."
    dependsOn(compileNativeBuildTool)
    useCargoEnvironment(targetDir.get().asFile.absolutePath)
    commandLine(nativeTool.get().asFile, "check-all")
}
tasks.register<Exec>("checkReproducible") {
    group = "verification"
    description = "Compare two independent host release builds byte for byte."
    dependsOn(compileNativeBuildTool)
    useCargoEnvironment(targetDir.get().asFile.absolutePath)
    commandLine(nativeTool.get().asFile, "reproduce")
}
val verifyNativeBundle = tasks.register("verifyNativeBundle") {
    group = "verification"
    description = "Require each native target before assembling a universal JAR."
    val bundle = rootProject.layout.projectDirectory.dir("native-bundle")
    val expectedSystems = systems
    doLast {
        val checksums = mutableListOf<String>()
        for (os in expectedSystems) {
            val library = when (os) {
                "windows" -> "argonlane.dll"
                "macos" -> "libargonlane.dylib"
                else -> "libargonlane.so"
            }
            for (arch in listOf("x64", "arm64")) {
                val entry = "$os-$arch/$library"
                val report = "$os-$arch/rustc.txt"
                for (relative in listOf(entry, report)) {
                    val artifact = bundle.file(relative).asFile
                    check(artifact.isFile && artifact.length() > 0) { "Missing native-bundle/$relative" }
                    val digest = MessageDigest.getInstance("SHA-256").digest(artifact.readBytes())
                    checksums += HexFormat.of().formatHex(digest) + "  " + relative
                }
                val lines = bundle.file(report).asFile.readLines()
                val cpuName = if (arch == "arm64") "aarch64" else "x86_64"
                val system = when (os) {
                    "macos" -> "apple-darwin"
                    "linux" -> "unknown-linux-gnu"
                    "linux-musl" -> "unknown-linux-musl"
                    "windows" -> "pc-windows-msvc"
                    else -> "unknown-freebsd"
                }
                val triple = lines.single { it.startsWith("host: ") }.removePrefix("host: ")
                check(triple == "$cpuName-$system" &&
                        lines.any { it.startsWith("release: ") && it.length > 9 }) { "Invalid $report" }
            }
        }
        val manifest = bundle.file("SHA256SUMS").asFile
        check(manifest.readLines().sorted() == checksums.sorted()) { "Native bundle checksum mismatch" }
    }
}

val verifyNativeProvenance = tasks.register("verifyNativeProvenance") {
    group = "verification"
    description = "Verify the CI bundle attestation against the release workflow and current Git commit."
    dependsOn(verifyNativeBundle)
    val root = rootProject.layout.projectDirectory.asFile
    doLast {
        fun git(vararg args: String): String {
            val child = ProcessBuilder("git", *args).directory(root).redirectError(ProcessBuilder.Redirect.INHERIT).start()
            val result = child.inputStream.bufferedReader().use { it.readText() }.trim()
            check(child.waitFor() == 0) { "Cannot identify the release checkout" }
            return result
        }
        val revision = git("rev-parse", "--verify", "HEAD")
        check(git("status", "--porcelain", "--untracked-files=normal").isEmpty()) {
            "Verify provenance from a clean release checkout."
        }
        val repository = "SmushyTaco/ArgonLane"
        val verification = ProcessBuilder("gh", "attestation", "verify", "native-bundle/SHA256SUMS",
            "--repo", repository, "--signer-workflow", "$repository/.github/workflows/build.yml",
            "--source-digest", revision).directory(root).inheritIO().start()
        check(verification.waitFor() == 0) { "Native bundle provenance verification failed for $revision" }
    }
}

val packageNatives = tasks.register<Sync>("packageNatives") {
    group = "build"
    description = "Bundle host or CI native libraries and a SHA-256 manifest."
    val destination = layout.buildDirectory.dir("bundle")
    into(destination)
    if (cross) {
        dependsOn(crossAll)
        from(crossBundle) {
            exclude("SHA256SUMS")
            into("META-INF/argonlane")
        }
    } else if (universal) {
        dependsOn(if (publishing) verifyNativeProvenance else verifyNativeBundle)
        from(rootProject.layout.projectDirectory.dir("native-bundle")) {
            include("*/libargonlane.so", "*/libargonlane.dylib", "*/argonlane.dll")
            into("META-INF/argonlane")
        }
    } else {
        dependsOn(compileNatives)
        from(releaseBinary) { into("META-INF/argonlane/$host") }
    }
    val abiVersion = libs.versions.bridgeAbi.get()
    val rustCrypto = file("Cargo.toml").readLines().first { it.startsWith("argon2 = ") }.substringAfter("\"=").substringBefore('"')
    inputs.property("rustCrypto", rustCrypto)
    inputs.property("abiVersion", abiVersion)
    val count = if (universal || cross) targets.size else 1
    doLast {
        val root = destination.get().dir("META-INF/argonlane").asFile
        val entries = root.walkTopDown().filter { it.isFile && it.parentFile != root }.map {
            val hash = MessageDigest.getInstance("SHA-256").digest(it.readBytes())
            it.relativeTo(root).invariantSeparatorsPath + "=" + HexFormat.of().formatHex(hash)
        }.sorted().toList()
        check(entries.size == count) { "Missing platform artifacts" }
        root.resolve("versions.properties").writeText("abi=$abiVersion\nrustcrypto=$rustCrypto\n")
        root.resolve("digests").writeText(entries.joinToString("\n", postfix = "\n"))
    }
}
tasks.assemble { dependsOn(packageNatives) }
tasks.register<Exec>("rustTest") {
    group = "verification"
    description = "Run Rust tests with the pinned bridge dependencies."
    useCargoEnvironment(targetDir.get().asFile.absolutePath)
    dependsOn(compileNativeBuildTool)
    commandLine(nativeTool.get().asFile, "debug-test")
    enabled = !universal
}
tasks.check { dependsOn("rustTest") }
