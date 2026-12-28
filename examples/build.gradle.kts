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
    java
    kotlin("jvm")
    alias(libs.plugins.springBoot)
}

dependencies {
    implementation(project(":argonlane-kotlin"))
    implementation(project(":argonlane-jca"))
    implementation(project(":argonlane-spring-boot-starter"))
    compileOnly(libs.jspecify)
}

springBoot { mainClass.set("example.BootExample") }

val exampleLauncher = javaToolchains.launcherFor(java.toolchain)

fun registerExample(
    name: String,
    entryPoint: String,
    summary: String,
    runtime: FileCollection = sourceSets.main.get().runtimeClasspath,
) = tasks.register<JavaExec>(name) {
    group = "verification"
    description = summary
    classpath(runtime)
    mainClass.set(entryPoint)
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    javaLauncher.set(exampleLauncher)
}

val exampleTasks = listOf(
    registerExample("javaHashExample", "example.HashExample", "Run the Java password and migration example."),
    registerExample("kotlinHashExample", "example.HashExampleKt", "Run the Kotlin workspace and key example."),
    registerExample("jcaExample", "example.JcaExample", "Run the JCA key derivation example."),
    registerExample("springSecurityExample", "example.SpringSecurityExample", "Run the Spring Security encoder example."),
    registerExample(
        "bootExample",
        "org.springframework.boot.loader.launch.JarLauncher",
        "Run the Spring Boot example from a nested executable archive.",
        files(tasks.bootJar),
    ),
)

tasks.javadoc {
    (options as StandardJavadocDocletOptions).apply {
        addBooleanOption("Xdoclint:all", true)
        addBooleanOption("Werror", true)
    }
}

tasks.check { dependsOn(exampleTasks, tasks.javadoc) }
