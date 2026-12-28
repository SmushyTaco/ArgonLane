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

plugins {
    application
    kotlin("jvm")
}
// Keep the two editions of the same BC packages in separate benchmark processes.
val regularProvider = configurations.create("regularProvider") { isCanBeConsumed = false }
dependencies {
    add("regularProvider", libs.bcRegular)
    implementation(libs.argonJvm)
    implementation(project(":argonlane"))
    implementation(project(":argonlane-jca"))
    implementation(project(":argonlane-kotlin"))
    implementation(project(":argonlane-spring-security"))
    implementation(project(":argonlane-spring-boot-autoconfigure"))
    implementation(libs.micrometer)
    implementation(libs.jmh)
    implementation(libs.serialization.json)
    implementation(libs.commonsMath)
    implementation(libs.bc)
    compileOnly(libs.jspecify)
    annotationProcessor(libs.jmh.processor)
    testCompileOnly(libs.jspecify)
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.launcher)
}

val stageRegularProvider = tasks.register<Sync>("stageRegularProvider") {
    group = "benchmark"
    description = "Stage the regular Bouncy Castle edition outside the LTS classpath."
    from(regularProvider)
    into(layout.buildDirectory.dir("providers"))
}

tasks.register<JavaExec>("compareLibraries") {
    group = "benchmark"
    description = "Compare ArgonLane, argon2-jvm and both Bouncy Castle editions in isolated JVMs."
    dependsOn(stageRegularProvider)
    classpath = sourceSets.main.get().runtimeClasspath
    javaLauncher.set(javaToolchains.launcherFor(java.toolchain))
    mainClass.set("com.smushytaco.argonlane.bench.comparison.LibraryComparison")
    val regular = libs.versions.bcRegular.get()
    val reports = layout.buildDirectory.dir("reports/comparison")
    args(reports.get().asFile, layout.buildDirectory.file("providers/bcprov-jdk18on-$regular.jar").get().asFile,
        libs.versions.argonJvm.get(), regular, libs.versions.bc.get())
    outputs.dir(reports)
    outputs.upToDateWhen { false }
}

// Track guide edits as test inputs without adding the guide to the JMH distribution.
tasks.processTestResources {
    from(rootProject.file("docs/benchmarks.md"))
}

tasks.test {
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED")
}

application {
    mainClass.set("com.smushytaco.argonlane.bench.comparison.BenchmarkRunner")
    applicationDefaultJvmArgs = listOf("--enable-native-access=ALL-UNNAMED")
}

tasks.run {
    providers.gradleProperty("jmhBaseline").orNull?.let {
        environment("ARGONLANE_JMH_BASELINE", rootProject.file(it).absolutePath)
    }
}

tasks.withType<Javadoc>().configureEach { exclude("**/jmh_generated/**") }

val allocationMode = providers.gradleProperty("allocationMode").orElse("fresh")
val allocationMemory = providers.gradleProperty("allocationMiB").orElse("64")
val allocationReport = layout.buildDirectory.file(allocationMode.zip(allocationMemory) { mode, mib ->
    require(mode in listOf("fresh", "pooled", "pooled_untimed", "workspace", "peppered", "segments", "sustained", "boundary", "overflow",
        "protected", "protected_segments", "protected_peppered", "concurrent", "concurrent_pooled", "concurrent_pooled_untimed",
        "concurrent_sustained", "concurrent_segments", "concurrent_protected", "concurrent_protected_segments")) { "Unknown allocation mode" }
    "reports/allocations-$mode-${mib.toInt()}.csv"
})

tasks.register<JavaExec>("derivationAllocations") {
    group = "benchmark"
    description = "Measure raw derivation heap allocation separately from warmup and shutdown."
    classpath = sourceSets.main.get().runtimeClasspath
    javaLauncher.set(javaToolchains.launcherFor(java.toolchain))
    mainClass.set("com.smushytaco.argonlane.bench.comparison.DerivationAllocations")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    args(allocationReport.get().asFile, allocationMode.get(), allocationMemory.get(),
        providers.gradleProperty("allocationWarmup").orElse("180").get(),
        providers.gradleProperty("allocationCalls").orElse("25").get())
    outputs.file(allocationReport)
    outputs.upToDateWhen { false }
}

val schedulingWorkers = providers.gradleProperty("schedulingWorkers").orElse("4")
val schedulingRounds = providers.gradleProperty("schedulingRounds").orElse("2")
val schedulingSeconds = providers.gradleProperty("schedulingSeconds").orElse("5")
val schedulingReport = layout.buildDirectory.file(providers.gradleProperty("schedulingReport")
    .orElse(schedulingWorkers.map { "reports/scheduling-${it.toInt()}.csv" }))
val schedulingBaseline = providers.gradleProperty("schedulingBaseline").map { rootProject.file(it) } // path from the repository root

tasks.register<JavaExec>("schedulingComparison") {
    group = "benchmark"
    description = "Compare shared and isolated verification in alternating order with one-client controls."
    classpath = sourceSets.main.get().runtimeClasspath
    javaLauncher.set(javaToolchains.launcherFor(java.toolchain))
    mainClass.set("com.smushytaco.argonlane.bench.comparison.SchedulingComparison")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    args(schedulingReport.get().asFile, schedulingWorkers.get(), schedulingRounds.get(), schedulingSeconds.get())
    schedulingBaseline.orNull?.let { baseline ->
        inputs.file(baseline)
        args(baseline)
    }
    outputs.file(schedulingReport)
    outputs.file(schedulingReport.map { it.asFile.resolveSibling(it.asFile.name + ".properties") })
    outputs.upToDateWhen { false }
}

val mixedReport = layout.buildDirectory.file(providers.gradleProperty("mixedReport").orElse("reports/mixed.csv"))
val mixedBaseline = providers.gradleProperty("mixedBaseline").map { rootProject.file(it) }
val mixedReferenceJar = providers.gradleProperty("mixedReferenceJar").map { rootProject.file(it) }

tasks.register<JavaExec>("mixedWorkspaceComparison") {
    group = "benchmark"
    description = "Measure mixed workspace latency and cache activity at 80 or 256 MiB."
    classpath = sourceSets.main.get().runtimeClasspath
    javaLauncher.set(javaToolchains.launcherFor(java.toolchain))
    mainClass.set("com.smushytaco.argonlane.bench.comparison.MixedWorkspaceComparison")
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    args(mixedReport.get().asFile, providers.gradleProperty("mixedRounds").orElse("2").get(),
        providers.gradleProperty("mixedSeconds").orElse("10").get())
    systemProperty("mixed.profiles", providers.gradleProperty("mixedProfiles").orElse("admission").get())
    systemProperty("mixed.starts", providers.gradleProperty("mixedStarts").orElse("grouped,staggered,free").get())
    systemProperty("mixed.observed", providers.gradleProperty("mixedObserved").orElse("false").get())
    val raw = providers.gradleProperty("mixedRaw").orElse("false").get().toBooleanStrict()
    systemProperty("mixed.raw", raw)
    systemProperty("mixed.scheduling", providers.gradleProperty("mixedScheduling").orElse("shared").get())
    if (!mixedReferenceJar.isPresent) {
        outputs.file(mixedReport.map { it.asFile.resolveSibling(it.asFile.name + ".tails.csv") })
        if (raw) outputs.file(mixedReport.map { it.asFile.resolveSibling(it.asFile.name + ".samples.csv") })
    }
    mixedReferenceJar.orNull?.let { reference ->
        require(!mixedBaseline.isPresent) { "Choose either mixedReferenceJar or mixedBaseline." }
        inputs.file(reference)
        systemProperty("mixed.reference", reference.absolutePath)
        outputs.dir(mixedReport.map { it.asFile.resolveSibling(it.asFile.name + ".runs") })
    }
    mixedBaseline.orNull?.let { baseline ->
        inputs.file(baseline)
        args(baseline)
    }
    outputs.file(mixedReport)
    outputs.file(mixedReport.map { it.asFile.resolveSibling(it.asFile.name + ".properties") })
    outputs.upToDateWhen { false }
}
