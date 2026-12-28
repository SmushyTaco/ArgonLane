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

package verification;

import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.lang.classfile.Attributes;
import java.lang.classfile.ClassFile;
import java.lang.module.ModuleDescriptor;
import java.lang.module.ModuleDescriptor.Requires.Modifier;
import java.lang.module.ModuleFinder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static java.lang.module.ModuleDescriptor.Requires.Modifier.*;
import static org.junit.jupiter.api.Assertions.*;

/** Checks staged JARs in isolated JVMs using the JDK running the test suite. */
@NullMarked
final class ModuleIntegrationTest {
    private static final String CORE = "com.smushytaco.argonlane";
    private static final String JCA = CORE + ".jca";
    private static final String KOTLIN = CORE + ".kotlin";
    private static final String SPRING = CORE + ".spring";
    private static final String BOOT = CORE + ".boot";
    private static final String STARTER = CORE + ".starter";
    private static final Path JDK = Path.of(Objects.requireNonNull(System.getProperty("java.home")));
    private static final Path BUNDLE = Path.of(Objects.requireNonNull(System.getProperty("consumer.bundle")));
    private static final Path MODULES = BUNDLE.resolve("modules");
    private static final Path SPRING_MODULES = BUNDLE.resolve("spring");
    private static final String NATIVE = "--enable-native-access=" + CORE;
    private static final String JAVA_MAIN = "consumer/consumer.Main";
    private static final String KOTLIN_MAIN = "sample.kotlin/sample.KotlinConsumer";
    private static final String SPRING_MAIN = "consumer.spring/consumer.spring.Main";

    /** Checks all six public descriptors independently of the source tree and API snapshots. */
    @Test
    void publishedDescriptors() throws IOException {
        var modules = ModuleFinder.of(MODULES);
        checkDescriptor(modules, CORE, Set.of(CORE, CORE + ".config", CORE + ".exception",
                CORE + ".listener", CORE + ".lowlevel", CORE + ".memory", CORE + ".migration", CORE + ".password",
                CORE + ".platform", CORE + ".report"), Map.of("jdk.jfr", Set.of(STATIC)));
        checkDescriptor(modules, JCA, Set.of(JCA), Map.of(CORE, Set.of(TRANSITIVE)));
        checkDescriptor(modules, KOTLIN, Set.of(KOTLIN), Map.of(CORE, Set.of(TRANSITIVE),
                "kotlin.stdlib", Set.of(TRANSITIVE), SPRING, Set.of(STATIC)));

        var spring = ModuleFinder.of(SPRING_MODULES);
        checkDescriptor(spring, SPRING, Set.of(SPRING, SPRING + ".exception"),
                Map.of(CORE, Set.of(TRANSITIVE), "org.apache.commons.logging", Set.of(),
                        "spring.security.crypto", Set.of(TRANSITIVE), "spring.security.core", Set.of(TRANSITIVE)));
        checkDescriptor(spring, BOOT, Set.of(BOOT), Map.of(SPRING, Set.of(TRANSITIVE),
                "spring.boot", Set.of(TRANSITIVE), "spring.boot.autoconfigure", Set.of(),
                "spring.context", Set.of(), "spring.core", Set.of(), "spring.beans", Set.of(), "micrometer.core", Set.of(STATIC)));
        checkDescriptor(spring, STARTER, Set.of(), Map.of(BOOT, Set.of(TRANSITIVE)));
    }

    /** Checks encapsulation, dependency modifiers, service declarations and explicit null marking. */
    private static void checkDescriptor(ModuleFinder finder, String name, Set<String> exports,
            Map<String, Set<Modifier>> dependencies) throws IOException {
        var module = finder.find(name).orElseThrow(() -> new AssertionError("Missing module " + name));
        var descriptor = module.descriptor();
        assertFalse(descriptor.isAutomatic(), name);
        assertFalse(descriptor.isOpen(), name);
        var qualified = descriptor.exports().stream().filter(ModuleDescriptor.Exports::isQualified)
                .collect(Collectors.toMap(ModuleDescriptor.Exports::source, ModuleDescriptor.Exports::targets));
        assertEquals(name.equals(CORE)
                ? Map.of(CORE + ".internal.defaults", Set.of(KOTLIN),
                        CORE + ".internal.migration.bridge", Set.of(SPRING)) : Map.of(), qualified, name);
        assertEquals(exports, descriptor.exports().stream().filter(export -> !export.isQualified())
                .map(ModuleDescriptor.Exports::source).collect(Collectors.toSet()), name);
        var opens = descriptor.opens().stream().collect(Collectors.toMap(
                ModuleDescriptor.Opens::source, ModuleDescriptor.Opens::targets));
        assertEquals(name.equals(BOOT)
                ? Map.of(BOOT, Set.of("spring.core", "spring.beans", "spring.context", "spring.boot"))
                : Map.of(), opens, name);
        var requires = descriptor.requires().stream().collect(Collectors.toMap(
                ModuleDescriptor.Requires::name, ModuleDescriptor.Requires::modifiers));
        assertEquals(Set.of(MANDATED), requires.remove("java.base"), name);
        assertEquals(Set.of(STATIC), requires.remove("org.jspecify"), name);
        assertEquals(dependencies, requires, name);
        assertTrue(descriptor.uses().isEmpty(), name);
        var services = descriptor.provides().stream().collect(Collectors.toMap(
                ModuleDescriptor.Provides::service, ModuleDescriptor.Provides::providers));
        assertEquals(name.equals(JCA)
                ? Map.of("java.security.Provider", List.of(JCA + ".ArgonLaneProvider"))
                : Map.of(), services, name);
        try (var reader = module.open();
                var input = reader.open("module-info.class").orElseThrow()) {
            var annotations = ClassFile.of().parse(input.readAllBytes())
                    .findAttribute(Attributes.runtimeVisibleAnnotations()).orElseThrow();
            assertTrue(annotations.annotations().stream().anyMatch(annotation ->
                    annotation.className().equalsString("Lorg/jspecify/annotations/NullMarked;")), name);
        }
    }

    /** Discovers the provider through ServiceLoader and exercises the native binding. */
    @Test
    void javaProvider() throws Exception {
        run(JDK, "java", NATIVE, "--module-path", MODULES.toString(), "-m", JAVA_MAIN, release());
    }

    /** Exercises the Kotlin API without Spring on its module path. */
    @Test
    void kotlinConsumer() throws Exception {
        run(JDK, "java", NATIVE, "--module-path", MODULES.toString(), "-m", KOTLIN_MAIN);
    }

    /** Exercises Boot startup, authentication and migration through the modular starter. */
    @Test
    void springConsumer() throws Exception {
        run(JDK, "java", NATIVE, "--module-path", SPRING_MODULES.toString(), "-m", SPRING_MAIN);
    }

    /**
     * Links only core and the JDK modules used by the non-web Boot client. The original
     * Spring JARs stay external, including the framework's automatic modules.
     *
     * @param directory temporary deployment directory for the image and external JARs
     * @throws Exception if linking, module placement, authentication or migration fails
     */
    @Test
    void hybridSpringRuntime(@TempDir Path directory) throws Exception {
        var core = ModuleFinder.of(SPRING_MODULES).find(CORE).orElseThrow();
        var coreJar = Path.of(core.location().orElseThrow());
        var image = directory.resolve("runtime");
        run(JDK, "jlink", "--module-path", coreJar.toString(), "--add-modules",
                CORE + ",java.desktop,java.management,java.naming,java.sql,java.instrument,jdk.unsupported",
                "--output", image.toString());

        // Deploy the same staged dependencies as the ordinary module-path test, without a fallback core JAR.
        var external = Files.createDirectory(directory.resolve("lib"));
        try (var jars = Files.list(SPRING_MODULES)) {
            for (var jar : jars.toList()) {
                if (!Files.isSameFile(jar, coreJar)) Files.copy(jar, external.resolve(jar.getFileName()));
            }
        }
        assertTrue(ModuleFinder.of(external).find(CORE).isEmpty(), "Core must come from the image");
        run(image, "java", NATIVE, "--module-path", external.toString(), "-m", SPRING_MAIN, "--hybrid");
    }

    /** Links and runs both applications without external JARs or optional modules. */
    @Test
    void linkedRuntime(@TempDir Path directory) throws Exception {
        var image = directory.resolve("image");
        run(JDK, "jlink", "--module-path", MODULES.toString(), "--add-modules", "consumer,sample.kotlin",
                "--output", image.toString());
        var metadata = Files.readString(image.resolve("release"));
        assertTrue(metadata.contains("MODULES="), metadata);
        for (var optional : List.of("jdk.jfr", "org.jspecify", SPRING)) {
            assertFalse(metadata.contains(optional), optional + " must stay optional");
        }
        run(image, "java", NATIVE, "-m", JAVA_MAIN, release());
        run(image, "java", NATIVE, "-m", KOTLIN_MAIN);
    }

    /** Reads the independently configured release expected by the provider consumer. */
    private static String release() throws IOException {
        return Files.readString(BUNDLE.resolve("tests/argonlane-version.txt")).strip();
    }

    /** Runs a JDK tool with a timeout, forwarding its diagnostics to the test runner. */
    private static void run(Path home, String tool, String... arguments) throws Exception {
        String executable = File.separatorChar == '\\' ? tool + ".exe" : tool;
        var command = new ProcessBuilder(home.resolve("bin").resolve(executable).toString());
        command.command().addAll(List.of(arguments));
        command.environment().remove("CLASSPATH");
        var process = command.inheritIO().start();
        try {
            assertTrue(process.waitFor(2, TimeUnit.MINUTES), () -> "Timed out " + command.command());
            assertEquals(0, process.exitValue(), () -> "Failed " + command.command());
        } finally {
            if (process.isAlive()) process.destroyForcibly().waitFor();
        }
    }
}
