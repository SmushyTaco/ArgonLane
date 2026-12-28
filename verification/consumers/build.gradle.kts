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

import java.util.*

plugins {
    java
    alias(libs.plugins.kotlin.jvm) apply false
}

val release: String = Properties().apply {
    providers.fileContents(layout.projectDirectory.file("../../gradle.properties")).asText.get()
        .reader().use { load(it) }
}.getProperty("version")?.takeIf { it.isNotBlank() }
    ?: error("Set a nonblank version in the repository root's gradle.properties.")
val jdk = libs.versions.java.get().toInt()

// Keep the BOM and libraries on the staging repository even in an IDE composite.
// Explicit project dependencies between the consumer applications still work.
allprojects {
    pluginManager.withPlugin("java") {
        extensions.configure<JavaPluginExtension> {
            toolchain.languageVersion.set(JavaLanguageVersion.of(jdk))
            toolchain.vendor.set(JvmVendorSpec.ADOPTIUM)
        }
    }
    configurations.configureEach {
        resolutionStrategy.useGlobalDependencySubstitutionRules.set(false)
    }
}

dependencies {
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.jspecify)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.processTestResources {
    val properties = mapOf("release" to release)
    inputs.properties(properties)
    filesMatching("argonlane-version.txt") { expand(properties) }
}

// Collect the packaged clients and their staged runtime dependencies, never the JUnit classpath.
val linkedModules = files()
val springModules = files()
val bundle = layout.buildDirectory.dir("graalvm-consumers")
val prepareGraalvmConsumers = tasks.register<Sync>("prepareGraalvmConsumers") {
    group = "verification"
    description = "Package the JPMS tests and staged module paths for the GraalVM JVM matrix."
    into(bundle)
    from(sourceSets.test.get().output) { into("tests") }
    from(linkedModules) { into("modules") }
    from(springModules) { into("spring") }
}

tasks.test {
    useJUnitPlatform()
    dependsOn(prepareGraalvmConsumers)
    inputs.dir(bundle).withPathSensitivity(PathSensitivity.RELATIVE)
    systemProperty("consumer.bundle", bundle.get().asFile.absolutePath)
}

project(":module-client") {
    pluginManager.withPlugin("application") {
        tasks.named<JavaExec>("run") { args(release) }
    }
}

subprojects {
    pluginManager.withPlugin("application") {
        dependencies {
            add("implementation", platform("com.smushytaco:argonlane-bom:$release"))
        }
        val modules = when (project.name) {
            "module-client", "kotlin-module-client" -> linkedModules
            "spring-module-client" -> springModules
            else -> null
        }
        modules?.from(tasks.named("jar"), configurations.named("runtimeClasspath"))
        val clientCheck = tasks.named("check") { dependsOn("run") }
        rootProject.tasks.named("check") { dependsOn(clientCheck) }
    }
}
