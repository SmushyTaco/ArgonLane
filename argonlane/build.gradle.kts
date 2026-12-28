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

import java.nio.file.Files

plugins {
    `java-library`
    alias(libs.plugins.dokka)
    `maven-publish`
    signing
}
dependencies {
    testImplementation(libs.awaitility)
    testImplementation(libs.bc)
    constraints {
        testImplementation(libs.hamcrest) {
            because("The shared platform test bundle must use the same Hamcrest version as the Spring Boot tests")
        }
    }
}

// Compile the expected revision independently of the runtime metadata being verified.
val generateBridgeAbi = tasks.register<Sync>("generateBridgeAbi") {
    group = "build"
    description = "Generate the Java bridge revision from the native ABI declaration."
    val revision = libs.versions.bridgeAbi.get()
    inputs.property("revision", revision)
    from("src/version/BridgeAbi.java.in") {
        into("com/smushytaco/argonlane/internal/ffm")
        rename { it.removeSuffix(".in") }
        expand("revision" to revision)
    }
    into(layout.buildDirectory.dir("generated/sources/bridgeAbi/main/java"))
}
sourceSets.main { java.srcDir(generateBridgeAbi) }

// Share the bridge contract with Rust tests without adding it to the library JAR.
sourceSets.test {
    resources.srcDir(project(":argonlane-native").layout.projectDirectory.dir("tests/fixtures"))
}
val nativeBuild = project(":argonlane-native").layout.buildDirectory
tasks.processResources {
    dependsOn(":argonlane-native:packageNatives")
    from(nativeBuild.dir("bundle"))
    from("../THIRD-PARTY.md") { into("META-INF") }
}

// Let doclint resolve implementation types without publishing them as API pages.
val javaSourcePath = sourceSets.main.map { it.java.sourceDirectories.asPath }
tasks.javadoc {
    exclude("**/argonlane/internal/**")
    (options as StandardJavadocDocletOptions).addStringOption("sourcepath", javaSourcePath.get())
}

tasks.named<Jar>("sourcesJar") {
    from("../argonlane-native") {
        include("Cargo.toml", "Cargo.lock", "src/**/*.rs", "src/abi.txt")
        into("native")
    }
}

// Use the packaged core JAR in a fresh VM so startup events and optional JPMS linkage are tested.
val smokeClasspath = files(sourceSets.test.get().output, tasks.jar)
val smokeClass = "com.smushytaco.argonlane.jfr.NativeImageSmoke"
val jfrSettings = rootProject.layout.projectDirectory.file("docs/argonlane.jfc")
val smokeRecording = layout.buildDirectory.file("reports/jfr/argonlane.jfr")
val recordJfr = tasks.register<JavaExec>("recordJfr") {
    group = "verification"
    description = "Record a deterministic ArgonLane workload including native initialization."
    classpath = smokeClasspath
    mainClass.set(smokeClass)
    inputs.file(jfrSettings)
    outputs.file(smokeRecording)
    // Startup recordings need a fresh destination on repeated verification runs.
    doFirst { Files.deleteIfExists(outputs.files.singleFile.toPath()) }
    jvmArgs("--enable-native-access=ALL-UNNAMED",
        "-XX:StartFlightRecording=settings=${jfrSettings.asFile},filename=${smokeRecording.get().asFile},dumponexit=true")
}
val checkJfr = tasks.register<JavaExec>("checkJfr") {
    group = "verification"
    description = "Check the six ArgonLane events, their safe payloads and event counts."
    dependsOn(recordJfr)
    classpath = smokeClasspath
    mainClass.set("com.smushytaco.argonlane.jfr.NativeImageRecording")
    inputs.file(smokeRecording)
    args(smokeRecording.get().asFile)
}
val checkWithoutJfr = tasks.register<JavaExec>("checkWithoutJfr") {
    group = "verification"
    description = "Exercise the same workload in a JVM with only java.base visible."
    classpath = smokeClasspath
    mainClass.set(smokeClass)
    jvmArgs("--limit-modules=java.base", "--enable-native-access=ALL-UNNAMED")
}
tasks.check { dependsOn(checkJfr, checkWithoutJfr) }
rootProject.tasks.named<Sync>("preparePlatformTests") {
    from(jfrSettings)
}
