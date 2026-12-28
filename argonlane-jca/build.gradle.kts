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
    api(project(":argonlane"))
}

val generateProviderVersion = tasks.register<Sync>("generateProviderVersion") {
    group = "build"
    description = "Generates the JCA provider version from the ArgonLane release version."
    val providerVersion = project.version.toString()
    inputs.property("providerVersion", providerVersion)
    from("src/version/ProviderVersion.java.in") {
        into("com/smushytaco/argonlane/jca")
        rename { it.removeSuffix(".in") }
        expand("providerVersion" to providerVersion)
    }
    into(layout.buildDirectory.dir("generated/sources/providerVersion/main/java"))
}

sourceSets.main { java.srcDir(generateProviderVersion) }

// JCE code signing precedes Maven publication and the detached OpenPGP signature.
val jceSigning = providers.gradleProperty("signJce").isPresent
tasks.jar { inputs.property("signJce", jceSigning) }
if (jceSigning) {
    val signingJdk = javaToolchains.launcherFor(java.toolchain)
    val verifier = configurations.create("jceVerifier") { isCanBeConsumed = false }
    dependencies { add(verifier.name, project(":api-verification")) }
    val verifierFiles = verifier.incoming.files
    val archive = tasks.jar.flatMap { it.archiveFile }
    val staged = rootProject.layout.buildDirectory.file(
        "staging/${project.group.toString().replace('.', '/')}/${project.name}/${project.version}/${project.name}-${project.version}.jar")
    tasks.jar {
        dependsOn(verifier)
        outputs.upToDateWhen { false }
        outputs.doNotCacheIf("Signing uses an external private key") { true }
        val output = archiveFile
        doLast {
            val process = ProcessBuilder(signingJdk.get().executablePath.asFile.absolutePath,
                "-cp", verifierFiles.asPath, "com.smushytaco.argonlane.verification.JceSignatures",
                "sign", output.get().asFile.absolutePath).inheritIO().start()
            check(process.waitFor() == 0) { "JCE signing or strict verification failed" }
        }
    }
    tasks.named("publishMavenPublicationToStagingRepository") {
        outputs.upToDateWhen { false }
        doLast {
            check(Files.mismatch(archive.get().asFile.toPath(), staged.get().asFile.toPath()) == -1L) {
                "Staged JCE provider differs from the signed provider"
            }
            val process = ProcessBuilder(signingJdk.get().executablePath.asFile.absolutePath,
                "-cp", verifierFiles.asPath, "com.smushytaco.argonlane.verification.JceSignatures",
                "verify", staged.get().asFile.absolutePath).inheritIO().start()
            check(process.waitFor() == 0) { "Staged JCE provider verification failed" }
        }
    }

    val core = rootProject.layout.buildDirectory.file(
        "staging/${project.group.toString().replace('.', '/')}/argonlane/${project.version}/argonlane-${project.version}.jar")
    val oracleHome = providers.environmentVariable("ARGONLANE_ORACLE_JAVA_HOME")
    val testClasses = sourceSets.test.get().output.classesDirs
    val external = configurations.testRuntimeClasspath.get().incoming.artifactView {
        componentFilter { it is ModuleComponentIdentifier }
    }.files
    val smokeClasspath = files(testClasses, staged, core, external)
    tasks.register<Exec>("verifySignedJceProvider") {
        group = "verification"
        description = "Exercise both JCE services on Oracle JDK 25 using the exact staged JARs."
        dependsOn(tasks.testClasses, "publishMavenPublicationToStagingRepository",
            ":argonlane:publishMavenPublicationToStagingRepository")
        inputs.files(smokeClasspath)
        val binary = if (System.mapLibraryName("x").endsWith(".dll")) "java.exe" else "java"
        doFirst {
            val home = checkNotNull(oracleHome.orNull) { "Set ARGONLANE_ORACLE_JAVA_HOME to Oracle JDK 25." }
            commandLine(File(home, "bin/$binary"), "--enable-native-access=ALL-UNNAMED",
                "-cp", smokeClasspath.asPath, "com.smushytaco.argonlane.jca.ProviderTest",
                staged.get().asFile, core.get().asFile)
        }
    }
}
