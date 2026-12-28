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
    `java-library`
    alias(libs.plugins.dokka)
    `maven-publish`
    signing
}
dependencies {
    api(project(":argonlane-spring-security"))
    api(platform(libs.boot.bom))
    api(libs.boot.auto)
    compileOnly(libs.micrometer)
    annotationProcessor(platform(libs.boot.bom))
    annotationProcessor(libs.boot.processor)
    testImplementation(libs.awaitility)
    testImplementation(libs.micrometer)
    testImplementation(libs.boot.test)
    testImplementation(libs.assertj)
    testImplementation(libs.servlet)
    testImplementation(libs.spring.mvc)
    testImplementation(libs.spring.reactive)
    testImplementation(libs.spring.test)
    testRuntimeOnly(libs.snakeyaml)
}

// Include the guide in local and packaged tests only.
tasks.processTestResources {
    from(rootProject.file("docs/spring-boot.md")) { into("docs") }
}

// The Boot processor needs the properties source to preserve Javadoc in generated
// configuration metadata, even when only a listener changed since the last build.
tasks.compileJava {
    // Merge IDE completion hints with the generated configuration metadata.
    inputs.files(tasks.processResources)
    options.isIncremental = false
    // Boot binds the noncanonical runtime constructor by parameter name.
    options.compilerArgs.add("-parameters")
}
