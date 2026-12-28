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

import org.jspecify.annotations.NullMarked;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;
import java.util.jar.JarFile;
import java.util.regex.Pattern;

/** Verifies the exact runtime payload before staging or publishing. */
@NullMarked
final class ReleaseJars {
    // The original roots are checked on each builder. These signatures also work
    // when inspecting prebuilt libraries on a different operating system.
    private static final Pattern BUILD_PATH = Pattern.compile(
            "[a-z]:/(?:a|actions-runner/_work)/|/(?:users|home|root|github/workspace|private/var/folders|var/folders|tmp/cargo-target)/",
            Pattern.CASE_INSENSITIVE);

    /**
     * Rejects common absolute builder paths without echoing a user's path in diagnostics.
     *
     * @param name native entry relative to the bridge resource directory
     * @param bytes complete library image
     * @throws IllegalStateException if an original path marker survives packaging
     */
    static void checkBuildPaths(String name, byte[] bytes) {
        // Retain ASCII path markers in both UTF-8 and Windows wide strings.
        String text = new String(bytes, StandardCharsets.ISO_8859_1).replace("\0", "").replace('\\', '/');
        if (BUILD_PATH.matcher(text).find())
            throw new IllegalStateException("Unmapped build path in " + name);
    }

    private ReleaseJars() {}

    /**
     * Checks the object format, CPU and Linux C library against the resource directory.
     * @param name platform-relative library path
     * @param bytes packaged native file
     * @return whether the file matches the requested target
     */
    static boolean matchesTarget(String name, byte[] bytes) {
        if (bytes.length < 1024) return false;
        var header = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        boolean arm = name.contains("-arm64/");
        if (name.startsWith("windows-")) {
            int pe = header.getInt(0x3c);
            return header.getShort(0) == 0x5a4d
                    && pe >= 64
                    && pe <= bytes.length - 6
                    && header.getInt(pe) == 0x4550
                    && Short.toUnsignedInt(header.getShort(pe + 4)) == (arm ? 0xaa64 : 0x8664);
        }
        if (name.startsWith("macos-"))
            return header.getInt(0) == 0xfeedfacf
                    && header.getInt(4) == (arm ? 0x0100000c : 0x01000007);
        if (name.startsWith("linux-")) {
            String strings = new String(bytes, StandardCharsets.ISO_8859_1);
            String musl = "libc.musl-" + (arm ? "aarch64" : "x86_64") + ".so.1\0";
            boolean alpine = name.startsWith("linux-musl-");
            if (strings.contains(musl) != alpine || strings.contains("libc.so.6\0") == alpine) return false;
        }
        return header.getInt(0) == 0x464c457f
                && header.get(4) == 2
                && header.get(5) == 1
                && header.getShort(18) == (arm ? 183 : 62);
    }

    /**
     * Checks the specified JAR files.
     *
     * @param args packaging mode, expected bridge revision and JAR paths
     * @throws Exception if validation fails
     */
    @SuppressWarnings("ExtractMethodRecommender")
    static void main(String[] args) throws Exception {
        boolean universal = args[0].equals("universal");
        String expectedAbi = args[1];
        var bundle = universal
                ? Files.readAllLines(Path.of("native-bundle", "SHA256SUMS"))
                : List.<String>of();
        var targets = new HashSet<String>();
        for (String os : List.of("windows", "linux", "linux-musl", "macos", "freebsd")) {
            for (String arch : List.of("x64", "arm64")) {
                targets.add(
                        os
                                + "-"
                                + arch
                                + "/"
                                + switch (os) {
                                    case "windows" -> "argonlane.dll";
                                    case "macos" -> "libargonlane.dylib";
                                    default -> "libargonlane.so";
                                });
            }
        }
        boolean checked = false;
        String prefix = "META-INF/argonlane/";
        for (int i = 2; i < args.length; i++)
            try (var jar = new JarFile(Path.of(args[i]).toFile())) {
                for (var file : jar.stream().toList()) {
                    String name = file.getName();
                    if (name.endsWith("/rustc.txt") || name.endsWith("SHA256SUMS") || name.endsWith(".asc")
                            || name.endsWith(".env")
                            || name.contains("/argonlane/jfr/NativeImage")
                            || name.endsWith("Benchmark.class")
                            || name.endsWith("Test.class"))
                        throw new IllegalStateException("Unwanted release file " + name);
                }
                if (jar.getEntry("com/smushytaco/argonlane/Argon2.class") == null) continue;
                checked = true;
                var versions = new Properties();
                versions.load(jar.getInputStream(jar.getJarEntry(prefix + "versions.properties")));
                if (!expectedAbi.equals(versions.getProperty("abi"))
                        || !"0.6.0".equals(versions.getProperty("rustcrypto")))
                    throw new IllegalStateException("Unrecognized bridge version");
                var props = new Properties();
                props.load(jar.getInputStream(jar.getJarEntry(prefix + "digests")));
                if (!targets.containsAll(props.stringPropertyNames())
                        || props.size() != (universal ? targets.size() : 1))
                    throw new IllegalStateException("Unexpected native payload " + props.keySet());
                for (String name : props.stringPropertyNames()) {
                    byte[] bytes =
                            jar.getInputStream(jar.getJarEntry(prefix + name)).readAllBytes();
                    checkBuildPaths(name, bytes);
                    if (universal && !bundle.contains(props.getProperty(name) + "  " + name))
                        throw new IllegalStateException("JAR differs from CI manifest for " + name);
                    if (!matchesTarget(name, bytes)
                            || !HexFormat.of()
                                    .formatHex(MessageDigest.getInstance("SHA-256").digest(bytes))
                                    .equals(props.getProperty(name)))
                        throw new IllegalStateException("Invalid native payload " + name);
                }
                for (String file : List.of("native-image.properties", "reachability-metadata.json"))
                    Objects.requireNonNull(
                            jar.getEntry("META-INF/native-image/com.smushytaco/argonlane/" + file));
            }
        if (!checked) throw new IllegalStateException("Core JAR missing");
    }
}
