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

package com.smushytaco.argonlane.verification;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.classfile.*;
import java.lang.module.ModuleDescriptor;
import java.lang.reflect.AccessFlag;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.jar.JarFile;
import java.util.spi.ToolProvider;
import java.util.stream.Collectors;

/**
 * Captures public module declarations, types, constants, generic signatures JVM descriptors, sealed hierarchies and JSpecify contracts.
 */
final class JavaApi {
    private JavaApi() {}

    private static void annotation(Set<String> lines, String location, Annotation value) {
        String descriptor = value.className().stringValue();
        if (descriptor.startsWith("Lorg/jspecify/annotations/"))
            lines.add("nullness " + location + " @" +
                    descriptor.substring(descriptor.lastIndexOf('/') + 1, descriptor.length() - 1));
    }

    private static void typeUse(Set<String> lines, String location, TypeAnnotation value) {
        var target = value.targetInfo();
        var index = switch (target) {
            case TypeAnnotation.FormalParameterTarget t -> ":" + t.formalParameterIndex();
            case TypeAnnotation.TypeParameterTarget t -> ":" + t.typeParameterIndex();
            case TypeAnnotation.TypeParameterBoundTarget t ->
                    ":" + t.typeParameterIndex() + ":" + t.boundIndex();
            case TypeAnnotation.ThrowsTarget t -> ":" + t.throwsTargetIndex();
            case TypeAnnotation.SupertypeTarget t -> ":" + t.supertypeIndex();
            default -> "";
        };
        var path = new StringBuilder(location).append(' ').append(target.targetType()).append(index);
        for (var component : value.targetPath())
            path.append('/').append(component.typePathKind()).append(':').append(component.typeArgumentIndex());
        annotation(lines, path.toString(), value.annotation());
    }

    private static void inspect(Set<String> lines, String name, AttributedElement element) {
        element.findAttribute(Attributes.runtimeVisibleAnnotations())
                .ifPresent(a -> a.annotations().forEach(v -> annotation(lines, name, v)));
        element.findAttribute(Attributes.runtimeInvisibleAnnotations())
                .ifPresent(a -> a.annotations().forEach(v -> annotation(lines, name, v)));
        element.findAttribute(Attributes.runtimeVisibleTypeAnnotations())
                .ifPresent(a -> a.annotations().forEach(v -> typeUse(lines, name, v)));
        element.findAttribute(Attributes.runtimeInvisibleTypeAnnotations())
                .ifPresent(a -> a.annotations().forEach(v -> typeUse(lines, name, v)));
    }

    /**
     * Collects contracts that are absent from the public JVM descriptors.
     *
     * @param lines destination for stable, location-specific entries
     * @param name exported binary class name
     * @param type parsed class file
     */
    static void contracts(Set<String> lines, String name, ClassModel type) {
        inspect(lines, name, type);
        type.findAttribute(Attributes.permittedSubclasses()).ifPresent(a ->
                a.permittedSubclasses().forEach(c -> lines.add("permits " + name + " " +
                        c.asInternalName().replace('/', '.'))));
        type.findAttribute(Attributes.record()).ifPresent(a -> a.components().forEach(c ->
                inspect(lines, name + " component " + c.name().stringValue(), c)));
        for (var f : type.fields())
            if (f.flags().has(AccessFlag.PUBLIC) || f.flags().has(AccessFlag.PROTECTED))
                inspect(lines, name + "." + f.fieldName().stringValue(), f);
        for (var m : type.methods())
            if (m.flags().has(AccessFlag.PUBLIC) || m.flags().has(AccessFlag.PROTECTED))
                inspect(lines, name + "." + m.methodName().stringValue() + m.methodType().stringValue(), m);
    }

    /**
     * Formats module accessibility and service contracts in deterministic order.
     *
     * @param module descriptor to inspect
     * @param output destination for the baseline
     */
    static void moduleContracts(ModuleDescriptor module, StringWriter output) {
        if (module.isOpen()) output.write("open module\n");
        module.opens().stream().sorted().forEach(x -> output.write("opens " + x.source()
                + (x.isQualified() ? " to " + String.join(",", x.targets().stream().sorted().toList()) : "")
                + "\n"));
        module.uses().stream().sorted().forEach(x -> output.write("uses " + x + "\n"));
        module.exports().stream().sorted().forEach(x -> output.write("exports " + x.source()
                + (x.isQualified() ? " to " + String.join(",", x.targets().stream().sorted().toList()) : "")
                + "\n"));
    }

    private static String snapshot(String file) throws Exception {
        var names = new ArrayList<String>();
        var contracts = new TreeSet<String>();
        var output = new StringWriter();
        try (var jar = new JarFile(file)) {
            var module =
                    ModuleDescriptor.read(jar.getInputStream(jar.getJarEntry("module-info.class")));
            output.write("module " + module.name() + "\n");
            moduleContracts(module, output);
            module.requires().stream()
                    .sorted()
                    .forEach(
                            x ->
                                    output.write(
                                            "requires "
                                                    + x.modifiers().stream().sorted().toList()
                                                    + " "
                                                    + x.name()
                                                    + "\n"));
            module.provides().stream().sorted().forEach(x -> output.write("provides " + x + "\n"));
            for (var entry : jar.stream().toList()) {
                if (!entry.getName().endsWith(".class")) continue;
                var type = ClassFile.of().parse(jar.getInputStream(entry).readAllBytes());
                String name = type.thisClass().asInternalName().replace('/', '.');
                if (name.equals("module-info")) {
                    inspect(contracts, name, type);
                    continue;
                }
                // Kotlin declarations have their own ABI dump. Guard the module descriptor here.
                if (module.name().equals("com.smushytaco.argonlane.kotlin")) continue;
                String packageName = name.substring(0, name.lastIndexOf('.'));
                if (module.exports().stream().noneMatch(export ->
                        !export.isQualified() && export.source().equals(packageName))) continue;
                if (name.endsWith(".package-info")) inspect(contracts, name, type);
                else if (type.flags().has(AccessFlag.PUBLIC)) {
                    names.add(name);
                    contracts(contracts, name, type);
                }
            }
            contracts.forEach(line -> output.write(line + "\n"));
        }
        names.sort(null);
        var args =
                new ArrayList<>(
                        List.of("-classpath", file, "-protected", "-s", "-constants"));
        args.addAll(names);
        var javap = ToolProvider.findFirst("javap").orElseThrow();
        var writer = new PrintWriter(output);
        if (!names.isEmpty() && javap.run(writer, writer, args.toArray(String[]::new)) != 0)
            throw new IllegalStateException(output.toString());
        String api = output.toString();
        // Only these exact qualified exports are allowed. Public signatures must remain independent.
        var internalExports = Set.of(
                "exports com.smushytaco.argonlane.internal.defaults to com.smushytaco.argonlane.kotlin",
                "exports com.smushytaco.argonlane.internal.migration.bridge to com.smushytaco.argonlane.spring");
        if (api.lines().anyMatch(line -> !internalExports.contains(line)
                && (line.contains("com.smushytaco.argonlane.internal.")
                || line.contains("com/smushytaco/argonlane/internal/")))) {
            throw new IllegalStateException("An implementation type leaked into the exported API");
        }
        return api.lines()
                .filter(line -> !line.startsWith("Compiled from "))
                .map(String::stripTrailing)
                .collect(Collectors.joining("\n", "", "\n"));
    }

    /**
     * Compares compiled JARs with the reviewed baselines or deliberately updates them.
     *
     * @param args check or update mode followed by library JAR paths
     * @throws Exception if API inspection or baseline processing fails
     */
    static void main(String[] args) throws Exception {
        Locale.setDefault(Locale.ROOT);
        boolean update = args[0].equals("update");
        for (int i = 1; i < args.length; i++) {
            String content = snapshot(args[i]);
            String name = content.lines().findFirst().orElseThrow().substring("module ".length());
            Path baseline = Path.of("verification", "api", name + ".api");
            if (update) {
                Files.writeString(baseline, content);
            } else if (!Files.exists(baseline)
                    || !Files.readString(baseline).replace("\r\n", "\n").equals(content)) {
                Path actual = Path.of("build", "api", name + ".actual");
                Files.createDirectories(actual.getParent());
                Files.writeString(actual, content);
                throw new IllegalStateException(
                        "Java API changed. Compare "
                                + baseline
                                + " with "
                                + actual
                                + " and run updateJavaApi only after review.");
            }
        }
    }
}
