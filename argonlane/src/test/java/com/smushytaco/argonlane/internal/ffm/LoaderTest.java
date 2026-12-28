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

package com.smushytaco.argonlane.internal.ffm;

import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.exception.NativeLibraryVersionException;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.platform.FailureReason;
import jdk.jfr.Recording;
import jdk.jfr.consumer.RecordingFile;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.reflect.InvocationTargetException;
import java.net.URI;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Verifies that a rejected native library produces one classified failure per load attempt, including diagnostics. */
@NullMarked
class LoaderTest {
    /** The architecture-specific CI suite must load its own binary from the universal JAR. */
    @Test
    @SuppressWarnings({"MisorderedAssertEqualsArguments", "java:S3415"})
    void selectedPlatformMatchesRunner() {
        String expected = System.getProperty("argonlane.test.platform");
        if (expected != null) assertEquals(expected, Native.PLATFORM);
        assertTrue(Native.platformSupported());
    }

    /** The JVM loader takes precedence even if the host has compatibility packages. */
    @Test
    void linuxSelectionUsesLoadedInterpreterAndFallsBackToRelease(@TempDir Path dir) throws IOException {
        Path maps = dir.resolve("maps");
        Path release = dir.resolve("release");
        assertEquals("linux", Native.linuxSystem(maps, dir::toString));
        Files.writeString(release, "LIBC=\"musl\"\n");
        assertEquals("linux-musl", Native.linuxSystem(maps, dir::toString));
        Files.writeString(maps, "1000 r-xp /opt/ld-musl-test/app\n2000 r-xp /lib64/ld-linux-x86-64.so.2\n");
        assertEquals("linux", Native.linuxSystem(maps, dir::toString));
        Files.writeString(release, "LIBC=\"gnu\"\n");
        for (String arch : new String[]{"x86_64", "aarch64"}) {
            Files.writeString(maps, "1000 r-xp /lib/ld-musl-" + arch + ".so.1\n");
            assertEquals("linux-musl", Native.linuxSystem(maps, dir::toString));
        }
    }

    /** Native Image can identify either interpreter without consulting a Java installation. */
    @Test
    void linuxSelectionSkipsJavaHomeForRecognizedInterpreters(@TempDir Path dir) throws IOException {
        Path maps = dir.resolve("maps");
        Files.writeString(maps, "1000 r-xp /lib/ld-musl-aarch64.so.1\n");
        assertEquals("linux-musl", Native.linuxSystem(maps, () -> fail("Unexpected java.home lookup")));
        Files.writeString(maps, "1000 r-xp /lib64/ld-linux-x86-64.so.2\n");
        assertEquals("linux", Native.linuxSystem(maps, () -> fail("Unexpected java.home lookup")));
    }

    /** A missing Java home leaves the mapped interpreter or the default glibc selection in effect. */
    @Test
    void linuxSelectionWithoutJavaHome(@TempDir Path dir) throws IOException {
        Path maps = dir.resolve("maps");
        assertEquals("linux", Native.linuxSystem(maps, () -> null));
        assertEquals("linux", Native.linuxSystem(maps, () -> ""));
        Files.writeString(maps, "1000 r-xp /opt/app\n");
        assertEquals("linux", Native.linuxSystem(maps, () -> null));
        Files.writeString(maps, "1000 r-xp /lib/ld-musl-x86_64.so.1\n");
        assertEquals("linux-musl", Native.linuxSystem(maps, () -> null));
    }

    @Test
    void streamingDigestIncludesEveryByteAndClosesTheFile(@TempDir Path directory) throws Exception {
        var file = directory.resolve("test.bin");
        var reference = MessageDigest.getInstance("SHA-256");
        for (int length : new int[]{0, 1, 16383, 16384, 16385, 98317}) {
            byte[] data = new byte[length];
            for (int i = 0; i < length; i++) data[i] = (byte) (i * 31 + 3);
            Files.write(file, data);
            assertEquals(HexFormat.of().formatHex(reference.digest(data)), Native.libraryDigest(file));
            Files.delete(file);
        }
        assertThrows(IOException.class, () -> Native.libraryDigest(file));
    }

    /** Each native failure must map to its exact reason, including the panic sentinel. */
    @Test
    void mappedBridgeStatusCodes() throws IOException {
        var codes = new HashSet<Integer>();
        var reasons = EnumSet.noneOf(FailureReason.class);
        try (var stream = Objects.requireNonNull(LoaderTest.class.getResourceAsStream("/argonlane-status.txt"))) {
            for (var row : new String(stream.readAllBytes(), StandardCharsets.UTF_8).lines().toList()) {
                var fields = row.split(" ");
                assertEquals(2, fields.length, row);
                int code = Integer.parseInt(fields[0]);
                var reason = FailureReason.valueOf(fields[1]);
                assertTrue(codes.add(code), row);
                assertTrue(reasons.add(reason), row);
                assertEquals(reason, Native.reason(code), row);
            }
        }
        for (int code = 1; code <= 18; code++) assertTrue(codes.contains(code));
        assertTrue(codes.contains(99));
        assertEquals(19, codes.size());
    }

    /** Unrecognized bridge errors retain the generic native-call classification. */
    @Test
    void unknownBridgeStatusCodes() {
        for (int code : new int[]{Integer.MIN_VALUE, -1, 19, 98, 100, Integer.MAX_VALUE})
            assertEquals(FailureReason.NATIVE_CALL, Native.reason(code));
    }

    @Test
    void rejectBrokenResourcesBeforeLoading(@TempDir Path directory) throws Exception {
        String load = "com.smushytaco.argonlane.NativeLoad";
        String failure = "com.smushytaco.argonlane.Failure";
        var file = directory.resolve("load.jfr");
        try (var recording = new Recording()) {
            recording.enable(load).withoutThreshold();
            recording.enable(failure);
            recording.start();
            checkFailure("digests", null, FailureReason.TARGET_MISSING);
            checkFailure("versions.properties", new byte[0], FailureReason.ABI_MISMATCH);
            checkFailure(System.mapLibraryName("argonlane"), new byte[2], FailureReason.DIGEST_MISMATCH);
            recording.stop();
            recording.dump(file);
        }
        int attempts = 0;
        var expected = EnumSet.of(FailureReason.TARGET_MISSING, FailureReason.ABI_MISMATCH,
                FailureReason.DIGEST_MISMATCH);
        var diagnostics = expected.clone();
        for (var event : RecordingFile.readAllEvents(file)) {
            var type = event.getEventType().getName();
            if (type.equals(load)) {
                attempts++;
                assertEquals(Native.ABI, event.getInt("abiVersion"));
                assertFalse(event.getBoolean("success"));
            } else if (type.equals(failure)) {
                assertEquals("LOAD", event.getString("stage"));
                var reason = FailureReason.valueOf(event.getString("reason"));
                assertTrue(expected.remove(reason) || diagnostics.remove(reason));
            }
        }
        assertEquals(6, attempts);
        assertTrue(expected.isEmpty());
        assertTrue(diagnostics.isEmpty());
    }

    /** A rejected bridge must not prevent standalone native buffer cleanup. */
    @Test
    void missingBridgeStillWipesWithoutLoadingForHeap() throws Exception {
        var url = Argon2Runtime.class.getProtectionDomain().getCodeSource().getLocation();
        var attempts = new AtomicInteger();
        try (var loader = new URLClassLoader(new URL[]{url}, ClassLoader.getPlatformClassLoader()) {
            @Override
            public @Nullable InputStream getResourceAsStream(String name) {
                if (name.endsWith("/versions.properties")) {
                    attempts.incrementAndGet();
                    return null;
                }
                return super.getResourceAsStream(name);
            }
        }; var arena = Arena.ofConfined()) {
            var wipe = loader.loadClass("com.smushytaco.argonlane.password.PasswordBuffers")
                    .getMethod("wipe", MemorySegment.class);
            byte[] bytes = {1, 2};
            wipe.invoke(null, MemorySegment.ofArray(bytes));
            assertArrayEquals(new byte[2], bytes);
            assertEquals(0, attempts.get());
            var memory = arena.allocate(8).fill((byte) 7);
            wipe.invoke(null, memory);
            assertEquals(1, attempts.get());
            assertArrayEquals(new byte[8], memory.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    /** Resolve classes and resources in both Gradle output directories and packaged test runs. */
    private static URL[] bridgeUrls() throws IOException {
        URL location = Argon2Runtime.class.getProtectionDomain().getCodeSource().getLocation();
        String resource = "META-INF/argonlane/digests";
        String path = Objects.requireNonNull(Argon2Runtime.class.getResource("/" + resource)).toExternalForm();
        return new URL[]{location, URI.create(path.substring(0, path.length() - resource.length())).toURL()};
    }

    /** A failed first load must leave the constant handle available for a later successful retry. */
    @Test
    void concurrentDirectWipesRetryOnceAfterTransientLoadFailure() throws Exception {
        var attempts = new AtomicInteger();
        try (var loader = new URLClassLoader(bridgeUrls(), ClassLoader.getPlatformClassLoader()) {
            @Override
            public @Nullable InputStream getResourceAsStream(String name) {
                if (name.endsWith("/versions.properties") && attempts.getAndIncrement() == 0) return null;
                return super.getResourceAsStream(name);
            }
        }) {
            var wipe = loader.loadClass("com.smushytaco.argonlane.password.PasswordBuffers")
                    .getMethod("wipe", ByteBuffer.class);
            var first = ByteBuffer.allocateDirect(8).putLong(0, -1L);
            wipe.invoke(null, first);
            assertEquals(0L, first.getLong(0));
            assertEquals(1, attempts.get());

            int callers = 8;
            var ready = new CyclicBarrier(callers);
            try (var pool = Executors.newFixedThreadPool(callers)) {
                var tasks = new Future<?>[callers];
                for (int i = 0; i < callers; i++) {
                    tasks[i] = pool.submit(() -> {
                        var bytes = ByteBuffer.allocateDirect(16);
                        ready.await(10, TimeUnit.SECONDS);
                        for (int offset = 1; offset <= 8; offset++) {
                            bytes.clear().putLong(-1L).putLong(-1L);
                            bytes.position(offset).mark().limit(offset + 5);
                            wipe.invoke(null, bytes);
                            assertEquals(offset, bytes.position());
                            assertEquals(offset, bytes.reset().position());
                            assertEquals(offset + 5, bytes.limit());
                            bytes.clear();
                            for (int j = 0; j < bytes.capacity(); j++)
                                assertEquals(j >= offset && j < offset + 5 ? 0 : -1, bytes.get(j));
                        }
                        return null;
                    });
                }
                for (var task : tasks) task.get(20, TimeUnit.SECONDS);
            }
            assertEquals(2, attempts.get(), "Expected a single retry shared by every caller");
            var runtime = loader.loadClass(Argon2Runtime.class.getName());
            var report = runtime.getMethod("diagnostics").invoke(null);
            assertEquals(true, report.getClass().getMethod("available").invoke(report));
            assertEquals(2, attempts.get(), "Diagnostics must reuse the verified bridge");
        }
    }

    /** A matching revision and a matching alignment are both required from the loaded bridge. */
    @Test
    void packedAbiRequiresBothRevisionAndAlignment() {
        long revision = (long) Native.ABI << 32;
        long alignment = Argon2Blocks.BLOCK_ALIGNMENT;
        long otherRevision = (Native.ABI + 1L) << 32;
        Native.requireAbi(revision | alignment);
        assertThrows(NativeLibraryVersionException.class, () -> Native.requireAbi(otherRevision | alignment));
        assertThrows(NativeLibraryVersionException.class, () -> Native.requireAbi(revision | (alignment << 1)));
        assertThrows(NativeLibraryVersionException.class, () -> Native.requireAbi(alignment));
    }

    /** A matching RustCrypto version cannot compensate for a stale bridge revision. */
    @Test
    void mismatchedRevisionInMetadataIsRejected() throws Exception {
        String metadata = "abi=" + (Native.ABI + 1L) + "\nrustcrypto=" + Native.RUST_CRYPTO + "\n";
        checkFailure("versions.properties", metadata.getBytes(StandardCharsets.US_ASCII), FailureReason.ABI_MISMATCH);
    }

    /** Missing, empty and malformed property tables must retain their distinct load errors. */
    @Test
    void propertyTableFailuresRemainClassified() throws Exception {
        checkFailure("versions.properties", null, FailureReason.TARGET_MISSING);
        checkFailure("digests", new byte[0], FailureReason.TARGET_MISSING);
        var malformed = "entry=\\uZZZZ".getBytes(StandardCharsets.US_ASCII);
        checkFailure("versions.properties", malformed, FailureReason.LOADING_FAILED);
        checkFailure("digests", malformed, FailureReason.LOADING_FAILED);
    }

    private static void checkFailure(
            String leaf, byte @Nullable [] replacement, FailureReason reason) throws Exception {
        var openStreams = new AtomicInteger();
        try (var loader =
                new URLClassLoader(
                        bridgeUrls(), ClassLoader.getPlatformClassLoader()) {
                    @Override
                    public @Nullable InputStream getResourceAsStream(String name) {
                        if (!name.startsWith("META-INF/argonlane/") || !name.endsWith("/" + leaf))
                            return super.getResourceAsStream(name);
                        if (replacement == null) return null;
                        openStreams.incrementAndGet();
                        return new ByteArrayInputStream(replacement) {
                            @Override public void close() {
                                openStreams.decrementAndGet();
                            }
                        };
                    }
                }) {
            var type = loader.loadClass(Argon2Runtime.class.getName());
            var report = type.getMethod("diagnostics").invoke(null);
            assertEquals(0, openStreams.get(), leaf);
            var reportType = report.getClass();
            assertEquals(false, reportType.getMethod("available").invoke(report));
            assertEquals(true, reportType.getMethod("platformSupported").invoke(report));
            assertEquals(false, reportType.getMethod("memoryLockAvailable").invoke(report));
            var cause = (Optional<?>) reportType.getMethod("failureReason").invoke(report);
            assertEquals(reason.name(), cause.orElseThrow().toString());
            var method = type.getMethod("shared");
            var failed = assertThrows(InvocationTargetException.class, () -> method.invoke(null));
            assertEquals(0, openStreams.get(), leaf);
            var failure = failed.getCause();
            assertEquals(
                    reason.name(),
                    failure.getClass().getMethod("reason").invoke(failure).toString());
        }
    }
}
