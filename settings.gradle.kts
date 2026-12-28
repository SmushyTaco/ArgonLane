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

pluginManagement {
    repositories { mavenCentral(); gradlePluginPortal() }
    plugins {
        id("org.gradle.toolchains.foojay-resolver-convention") version providers.gradleProperty("foojay_resolver_version").get()
        id("com.gradleup.nmcp.settings") version providers.gradleProperty("nmcp_version").get()
        id("com.smushytaco.dotenv.settings") version providers.gradleProperty("dotenv_version").get()
    }
}
plugins {
    id("org.gradle.toolchains.foojay-resolver-convention")
    id("com.gradleup.nmcp.settings")
    id("com.smushytaco.dotenv.settings")
}
// Cargo includes this literal directly. All Gradle projects use the same validated revision.
val bridgeRevision = providers.fileContents(layout.settingsDirectory.file("argonlane-native/src/abi.txt"))
    .asText.get().trim()
require(bridgeRevision.toIntOrNull()?.let { it > 0 && it.toString() == bridgeRevision } == true) {
    "argonlane-native/src/abi.txt must contain a positive decimal Int without leading zeros."
}
dependencyResolutionManagement {
    versionCatalogs {
        create("libs") { version("bridgeAbi", bridgeRevision) }
    }
}
rootProject.name = "argonlane-parent"
include("argonlane-spring-security", "argonlane-spring-boot-autoconfigure", "argonlane-spring-boot-starter",
    "argonlane", "argonlane-kotlin", "argonlane-jca",
    "argonlane-bom", "argonlane-native", "benchmarks", "api-verification", "examples")
project(":api-verification").projectDir = file("verification/api")
includeBuild("verification/consumers") {
    name = "argonlane-consumers"
}
nmcpSettings {
    centralPortal {
        username = providers.environmentVariable("USERNAME_TOKEN").orElse(env.fetch("USERNAME_TOKEN")).getOrElse("")
        password = providers.environmentVariable("PASSWORD_TOKEN").orElse(env.fetch("PASSWORD_TOKEN")).getOrElse("")
        publishingType = providers.gradleProperty("publishing_strategy")
    }
}
