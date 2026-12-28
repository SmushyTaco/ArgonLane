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

import dev.yumi.gradle.licenser.api.comment.CStyleHeaderComment
import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.tasks.testing.logging.TestExceptionFormat
import org.jetbrains.dokka.gradle.DokkaExtension

plugins {
    base
    `jvm-toolchains`
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.dokka)
    alias(libs.plugins.yumiGradleLicenser)
    alias(libs.plugins.dotenv)
}

tasks.named<UpdateDaemonJvm>("updateDaemonJvm") {
    languageVersion = libs.versions.gradleJava.map { JavaLanguageVersion.of(it.toInt()) }
    vendor = JvmVendorSpec.ADOPTIUM
    // A standalone -p verification/consumers invocation reads its own daemon criteria.
    val generated = propertiesFile
    val consumerCriteria = layout.projectDirectory.file("verification/consumers/gradle/gradle-daemon-jvm.properties")
    outputs.file(consumerCriteria)
    doLast { generated.get().asFile.copyTo(consumerCriteria.asFile, overwrite = true) }
}

// A single tree also covers native code, examples and the independent consumer build.
license {
    headerCommentManager.register("rs", CStyleHeaderComment.INSTANCE)
    rule(file("HEADER"))
    projectCreationYear.set(2026)
    include("**/*.java", "**/*.kt", "**/*.kts", "**/*.rs")
    exclude("**/build/**", "**/.gradle/**", "**/.kotlin/**", "**/.idea/**", "**/out/**", "**/target/**")
    registerTasks("repository", fileTree(projectDir).matching(asPatternFilterable()))
}

// Local builds apply headers before reading sources. CI and standalone checks only verify.
val applyHeaders = tasks.named("applyLicenses")
if (!providers.environmentVariable("CI").isPresent) {
    tasks.assemble { dependsOn(applyHeaders) }
}
tasks.named("checkLicenseRepository") { mustRunAfter(applyHeaders) }
subprojects {
    tasks.matching { it.name.startsWith("compile") || it.name in setOf("sourcesJar", "rustTest") }.configureEach {
        mustRunAfter(applyHeaders)
    }
}

repositories { mavenCentral() }

// Public API modules contribute to the combined Pages site.
dependencies {
    dokka(project(":argonlane-spring-security"))
    dokka(project(":argonlane-spring-boot-autoconfigure"))
    dokka(project(":argonlane"))
    dokka(project(":argonlane-jca"))
    dokka(project(":argonlane-kotlin"))
}
dokka {
    moduleName.set("ArgonLane")
    dokkaPublications.html { failOnWarning.set(true) }
}
tasks.check { dependsOn(tasks.dokkaGenerateHtml) }

nmcpAggregation { publishAllChecksums = true }
val catalog = libs
val javaLevel = libs.versions.java.get().toInt()
val centralBuild = gradle.startParameter.taskNames.any { it.contains("Central", true) || it.substringAfterLast(':').startsWith("sign", true) || it.contains("Nmcp", true) }
// A detached Central signature and a JCE provider signature serve different purposes.
fun releaseFlag(name: String): Boolean {
    val value = providers.gradleProperty(name).orNull ?: return false
    check(value.isEmpty() || value == "true") { "Use -P$name without a value, or omit it." }
    return true
}
val signedJce = releaseFlag("signJce")
val unsignedJce = releaseFlag("unsignedJce")
check(!(signedJce && unsignedJce)) { "Choose only one JCE release mode." }
val releaseModeMessage = "Choose -PsignJce for Oracle JCE support or explicitly acknowledge -PunsignedJce."
val releaseModeChosen = signedJce || unsignedJce
if (gradle.startParameter.taskNames.any { it.endsWith("ToCentralPortal", ignoreCase = true) }) {
    check(releaseModeChosen) { releaseModeMessage }
}
val checkJceReleaseMode = tasks.register("checkJceReleaseMode") {
    group = "verification"
    description = "Require an explicit provider distribution decision before Central publication."
    val chosen = releaseModeChosen
    val message = releaseModeMessage
    doLast { check(chosen) { message } }
}
val passphrase = providers.environmentVariable("PASSPHRASE").orElse(env.fetch("PASSPHRASE"))
val keyFile = layout.projectDirectory.file("private-key.asc")
val licenseFile = layout.projectDirectory.file("LICENSE")
val releaseMetadata = listOf("developer_id", "developer_name", "developer_email", "url", "license_name",
    "license_url", "license_distribution").associateWith { providers.gradleProperty(it).get() }
// Ordinary builds and local staging need no credentials. Reject unsigned Central uploads.
if (!keyFile.asFile.exists() && centralBuild) {
    allprojects {
        tasks.matching { it.name.contains("Publish", ignoreCase = true) && it.name.contains("ToCentral") }
            .configureEach {
                doFirst { throw GradleException("Signing requires private-key.asc in the repository root.") }
            }
    }
}
// FreeBSD and Windows ARM64 run the packaged libraries and JUnit suite without Gradle.
val testConsole = configurations.create("testConsole") {
    isCanBeConsumed = false
}
dependencies { add(testConsole.name, libs.junit.console) }
// One manifest enumerates the expected graphs. Never discover inputs by scanning old build directories.
val inventoryFiles = files()
val inventoryGraphs = objects.mapProperty(String::class.java, String::class.java)
val platformArtifacts = objects.listProperty(String::class.java)

fun Project.registerInventory(names: List<String>) {
    val inventory = tasks.register("writeAdvisoryInventory") {
        group = "verification"
        description = "List resolved JVM component versions for the advisory workflow."
        val graphs = names.map { name ->
            configurations.named(name).get().incoming.resolutionResult.rootComponent
        }
        val output = layout.buildDirectory.file("advisories/maven.txt")
        val coordinates = providers.provider {
            val visited = mutableSetOf<ComponentIdentifier>()
            val modules = sortedSetOf<String>()
            fun visit(node: ResolvedComponentResult) {
                val id = node.id
                if (!visited.add(id)) return
                if (id is ModuleComponentIdentifier)
                    modules += "${id.group}:${id.module}:${id.version}"
                node.dependencies.forEach { dependency ->
                    check(dependency is ResolvedDependencyResult) {
                        "Unresolved advisory input: ${dependency.requested}"
                    }
                    visit(dependency.selected)
                }
            }
            graphs.forEach { visited.clear(); visit(it.get()) }
            check(modules.isNotEmpty()) { "Empty advisory inventory for $names" }
            modules.toList()
        }
        inputs.property("coordinates", coordinates)
        outputs.file(output)
        doLast { output.get().asFile.writeText(coordinates.get().joinToString("\n")) }
    }
    inventoryFiles.from(inventory)
    val path = layout.buildDirectory.file("advisories/maven.txt").get().asFile.relativeTo(rootDir)
    inventoryGraphs.put(path.invariantSeparatorsPath, names.joinToString(","))
}

fun includePlatformArtifacts(configuration: Configuration) {
    val external = configuration.incoming.artifactView {
        componentFilter { it is ModuleComponentIdentifier }
    }
    platformArtifacts.addAll(external.artifacts.resolvedArtifacts.map { artifacts ->
        artifacts.map {
            val id = it.id.componentIdentifier as ModuleComponentIdentifier
            "${it.file.name}\t${id.group}:${id.module}:${id.version}"
        }
    })
}

registerInventory(listOf(testConsole.name))
includePlatformArtifacts(testConsole)
val advisoryManifest = layout.buildDirectory.file("advisories/manifest.json")
val advisoryInputs = tasks.register("advisoryInputs") {
    group = "verification"
    description = "Check platform test dependencies and enumerate the inventories required by the OSV scan."
    val files = inventoryFiles
    val graphs = inventoryGraphs
    val artifacts = platformArtifacts
    val output = advisoryManifest
    val base = layout.projectDirectory.asFile
    inputs.files(files)
    inputs.property("graphs", graphs)
    inputs.property("artifacts", artifacts)
    outputs.file(output)
    doLast {
        val components = mutableSetOf<String>()
        val inventories = graphs.get().toSortedMap().map { (path, names) ->
            val lines = base.resolve(path).readLines()
            check(lines.isNotEmpty()) { "Missing coordinates for $path" }
            components.addAll(lines)
            mapOf("path" to path, "graphs" to names.split(','), "count" to lines.size)
        }
        val jars = sortedMapOf<String, String>()
        val stagedVersions = mutableMapOf<String, String>()
        for (entry in artifacts.get().distinct()) {
            val (file, coordinate) = entry.split('\t')
            check(coordinate in components) { "Unscanned platform artifact: $file ($coordinate)" }
            val module = coordinate.substringBeforeLast(':')
            val previous = stagedVersions.put(module, coordinate)
            check(previous == null || previous == coordinate) {
                "Conflicting platform test versions: $previous and $coordinate"
            }
            check(jars.put(file, coordinate) == null) { "Conflicting platform artifacts: $file" }
        }
        check(jars.isNotEmpty()) { "Empty platform classpath" }
        output.get().asFile.writeText(JsonOutput.toJson(mapOf("inventories" to inventories, "jars" to jars)))
    }
}

val preparePlatformTests = tasks.register<Sync>("preparePlatformTests") {
    group = "verification"
    description = "Stage the compiled tests, production JARs and JUnit console for platform tests."
    into(layout.buildDirectory.dir("platform-tests"))
    from(testConsole) { into("lib") }
    // Multiple test suites use the same dependency JARs.
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
}

val apiJars = files()
val verifyPlatformInventory = tasks.register("verifyPlatformInventory") {
    group = "verification"
    description = "Compare every staged platform test JAR with the advisory manifest and project outputs."
    dependsOn(preparePlatformTests, advisoryInputs)
    val libraries = apiJars
    val manifest = advisoryManifest
    val lib = layout.buildDirectory.dir("platform-tests/lib")
    inputs.files(libraries)
    inputs.file(manifest)
    inputs.dir(lib)
    doLast {
        val inventory = JsonSlurper().parse(manifest.get().asFile) as Map<*, *>
        val expected = (inventory["jars"] as Map<*, *>).keys + libraries.files.map { it.name }
        val actual = lib.get().asFile.listFiles().orEmpty().map { it.name }.toSet()
        check(expected == actual) { "Untracked JARs: ${actual - expected}, missing JARs: ${expected - actual}" }
    }
}
tasks.check { dependsOn(verifyPlatformInventory) }

val releaseJars = files()
val staging = layout.buildDirectory.dir("staging")

// IntelliJ's Kotlin importer discovers this task even on the first sync, before it
// requests the consumer classpaths. Keep ordinary builds and CI staging independent.
val prepareKotlinIdeaImport = tasks.register("prepareKotlinIdeaImport") {
    group = "ide"
    description = "Stage ArgonLane's Maven publications for the IntelliJ consumer import."
}

subprojects {
    group = rootProject.group
    version = rootProject.version
    repositories { mavenCentral() }
    val artifactName = name
    val bom = artifactName == "argonlane-bom"
    val kotlinModule = artifactName == "argonlane-kotlin"

    pluginManager.withPlugin("java") {
        registerInventory(listOf("compileClasspath", "runtimeClasspath", "testCompileClasspath",
            "testRuntimeClasspath", "annotationProcessor", "testAnnotationProcessor"))
        extensions.configure<JavaPluginExtension> {
            toolchain.languageVersion.set(JavaLanguageVersion.of(javaLevel))
            toolchain.vendor.set(JvmVendorSpec.ADOPTIUM)
        }
    }

    pluginManager.withPlugin("java-library") {
        extensions.configure<JavaPluginExtension> {
            withSourcesJar()
            if (!kotlinModule) withJavadocJar()
        }
        dependencies {
            add("compileOnlyApi", catalog.jspecify)
            add("testImplementation", catalog.jspecify)
            add("testImplementation", platform(catalog.junit.bom))
            add("testImplementation", catalog.junit.jupiter)
            add("testRuntimeOnly", catalog.junit.launcher)
        }
        if (artifactName != "benchmarks") {
            val tests = extensions.getByType<SourceSetContainer>().named("test")
            val library = tasks.named<Jar>("jar")
            apiJars.from(library)
            val dependencies = configurations.named("testRuntimeClasspath")
            includePlatformArtifacts(dependencies.get())
            preparePlatformTests.configure {
                from(tests.map { it.output }) { into("tests") }
                into("lib") { from(library, dependencies) }
            }
        }
        tasks.withType<JavaCompile>().configureEach {
            options.encoding = "UTF-8"
            options.release.set(javaLevel)
        }
        tasks.withType<Test>().configureEach {
            useJUnitPlatform()
            jvmArgs("--enable-native-access=ALL-UNNAMED")
            testLogging {
                events("failed", "skipped")
                exceptionFormat = TestExceptionFormat.FULL
            }
        }
        tasks.withType<Javadoc>().configureEach {
            options.encoding = "UTF-8"
            (options as StandardJavadocDocletOptions).apply {
                addBooleanOption("Xdoclint:all", true)
                addBooleanOption("Werror", true)
            }
        }
        tasks.withType<Jar>().configureEach { from(licenseFile) { into("META-INF") } }
    }

    pluginManager.withPlugin("org.jetbrains.dokka") {
        if (!kotlinModule) {
            dependencies { add("dokkaPlugin", catalog.dokkaJavaPlugin) }
            tasks.named("check") { dependsOn("javadoc") }
        }
        val moduleIntro = layout.projectDirectory.file("Module.md")
        extensions.configure<DokkaExtension> {
            dokkaSourceSets.configureEach {
                includes.from(moduleIntro)
                perPackageOption {
                    matchingRegex.set("""com\.smushytaco\.argonlane\.internal(\..*)?""")
                    suppress.set(true)
                }
                reportUndocumented.set(true)
                jdkVersion.set(javaLevel)
                enableJdkDocumentationLink.set(false)
                enableKotlinStdLibDocumentationLink.set(false)
            }
            dokkaPublications.html { failOnWarning.set(true) }
        }
        val docsDir = layout.buildDirectory.dir("dokka/html")
        val dokkaJar = tasks.register<Jar>("dokkaJar") {
            group = JavaBasePlugin.DOCUMENTATION_GROUP
            description = "Packages this module's Dokka HTML documentation."
            dependsOn("dokkaGenerateHtml")
            archiveClassifier.set(if (kotlinModule) "javadoc" else "dokka")
            from(docsDir)
        }
        tasks.named("assemble") { dependsOn(dokkaJar) }
        pluginManager.withPlugin("maven-publish") {
            extensions.getByType<PublishingExtension>().publications.withType<MavenPublication>().configureEach {
                artifact(dokkaJar)
            }
        }
    }

    pluginManager.withPlugin("maven-publish") {
        val component = components[if (bom) "javaPlatform" else "java"]
        if (!bom) releaseJars.from(tasks.withType<Jar>())
        tasks.withType<AbstractPublishToMaven>().configureEach {
            dependsOn(":checkReleaseJars")
        }
        val summary = when (artifactName) {
            "argonlane-spring-security" -> "ArgonLane Spring Security password encoder"
            "argonlane-spring-boot-starter" -> "ArgonLane Spring Boot starter"
            "argonlane-spring-boot-autoconfigure" -> "ArgonLane Spring Boot auto-configuration"
            "argonlane-jca" -> "JCA Argon2 secret key factories and KDFs"
            "argonlane-kotlin" -> "Kotlin extensions for ArgonLane"
            "argonlane-bom" -> "Version constraints for ArgonLane"
            else -> "RustCrypto Argon2 bindings for Java via FFM"
        }
        extensions.configure<PublishingExtension> {
            repositories { maven { name = "staging"; url = staging.get().asFile.toURI() } }
            publications.create<MavenPublication>("maven") {
                from(component)
                pom {
                    name.set(artifactName)
                    description.set(summary)
                    url.set(releaseMetadata.getValue("url"))
                    licenses { license {
                        name.set(releaseMetadata.getValue("license_name"))
                        url.set(releaseMetadata.getValue("license_url"))
                        distribution.set(releaseMetadata.getValue("license_distribution"))
                    } }
                    developers { developer {
                        id.set(releaseMetadata.getValue("developer_id"))
                        name.set(releaseMetadata.getValue("developer_name"))
                        email.set(releaseMetadata.getValue("developer_email"))
                    } }
                    scm {
                        url.set(releaseMetadata.getValue("url"))
                        connection.set("scm:git:" + releaseMetadata.getValue("url") + ".git")
                        developerConnection.set(connection.get())
                    }
                }
            }
        }
        // Gradle already tracks the publication files as inputs. Each module owns a
        // separate local output directory, so a missing or changed artifact restages it.
        val moduleDir = staging.get().dir("${group.toString().replace('.', '/')}/$artifactName")
        val stagePublication = tasks.named("publishMavenPublicationToStagingRepository") {
            outputs.dir(moduleDir)
        }
        prepareKotlinIdeaImport.configure { dependsOn(stagePublication) }

        pluginManager.withPlugin("signing") {
            if (keyFile.asFile.exists() && centralBuild) {
                val publications = extensions.getByType<PublishingExtension>().publications
                extensions.configure<SigningExtension> {
                    useInMemoryPgpKeys(providers.fileContents(keyFile).asText.get(), passphrase.getOrElse(""))
                    sign(publications)
                }
            }
        }
    }
}

// Verify the public Java surface using the same JDK as the library. Kotlin uses its own ABI dump.
val apiTool = configurations.create("apiTool") {
    isCanBeConsumed = false
}
dependencies { add(apiTool.name, project(":api-verification")) }
val apiJdk = javaToolchains.launcherFor {
    languageVersion.set(JavaLanguageVersion.of(javaLevel))
    vendor.set(JvmVendorSpec.ADOPTIUM)
}
val checkReleaseJars = tasks.register<JavaExec>("checkReleaseJars") {
    group = "verification"
    description = "Verify native files and GraalVM metadata and exclude CI diagnostics from release JARs."
    javaLauncher.set(apiJdk)
    classpath = apiTool
    mainClass.set("com.smushytaco.argonlane.verification.ReleaseJars")
    inputs.files(releaseJars)
    val universal = centralBuild || providers.gradleProperty("universal").isPresent
    val cross = providers.gradleProperty("cross").isPresent
    if (cross) {
        val local = project(":argonlane-native").layout.buildDirectory.dir("cross")
        dependsOn(":argonlane-native:crossAll")
        workingDir(local.get().asFile)
        inputs.file(local.map { it.file("native-bundle/SHA256SUMS") })
    } else if (universal) inputs.file(layout.projectDirectory.file("native-bundle/SHA256SUMS"))
    args(if (universal || cross) "universal" else "local", libs.versions.bridgeAbi.get())
    val jars = releaseJars
    argumentProviders.add(CommandLineArgumentProvider { jars.files.map { it.absolutePath }.sorted() })
}
tasks.check { dependsOn(checkReleaseJars) }
tasks.matching { it.name.contains("ToCentralPortal", ignoreCase = true) }.configureEach {
    dependsOn(checkJceReleaseMode, checkReleaseJars, ":argonlane-native:verifyNativeProvenance")
    if (signedJce) dependsOn(":argonlane-jca:verifySignedJceProvider")
    doFirst {
        check(centralBuild && keyFile.asFile.exists()) { "Central publishing requires a signed universal build." }
    }
}

for (mode in listOf("check", "update")) {
    val apiTask = tasks.register<JavaExec>("${mode}JavaApi") {
        group = "verification"
        description = if (mode == "check") "Verify the Java API baselines." else "Regenerate the Java API baselines."
        javaLauncher.set(apiJdk)
        inputs.files(apiJars)
        classpath = apiTool
        mainClass.set("com.smushytaco.argonlane.verification.JavaApi")
        args(mode)
        val jars = apiJars
        argumentProviders.add(CommandLineArgumentProvider { jars.files.map { it.absolutePath }.sorted() })
    }
    if (mode == "check") tasks.check { dependsOn(apiTask) }
}
