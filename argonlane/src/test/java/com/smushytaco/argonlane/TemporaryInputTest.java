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

package com.smushytaco.argonlane;

import com.smushytaco.argonlane.config.AssociatedData;
import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.internal.Buffers;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.password.PasswordBuffers;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.nio.charset.Charset;
import java.util.concurrent.atomic.AtomicReference;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.nio.charset.StandardCharsets.*;
import static org.junit.jupiter.api.Assertions.*;

/** Verifies ordinary temporary inputs against JDK encodings and checks their lifetime. */
@NullMarked
class TemporaryInputTest {
    /** Deliberately retain the borrowed view in tests to check cleanup after the callback. */
    private static void checkEncoding(Argon2Runtime runtime, String value, Charset charset) {
        var chars = value.toCharArray();
        var expected = value.getBytes(charset);
        var view = Buffers.encoded(runtime.temporaryAccount(), chars, charset, expected.length, input -> {
            assertArrayEquals(expected, input.toArray(JAVA_BYTE));
            return input;
        }, () -> fail("Exact limit refused"), () -> fail("Encoding refused"));
        assertReleased(view);
    }

    /** Native scopes must be revoked and reachable heap views must be zeroed. */
    private static void assertReleased(MemorySegment view) {
        if (view.isNative()) assertFalse(view.scope().isAlive());
        else assertArrayEquals(new byte[Math.toIntExact(view.byteSize())], view.toArray(JAVA_BYTE));
    }

    @Test
    void everyUnicodeScalarMatchesTheJdk() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            var chunk = new StringBuilder(1024);
            for (int cp = 0; cp <= Character.MAX_CODE_POINT; cp++) {
                if (cp >= Character.MIN_SURROGATE && cp <= Character.MAX_SURROGATE) continue;
                chunk.appendCodePoint(cp);
                if (chunk.length() >= 1024 || cp == Character.MAX_CODE_POINT) {
                    checkEncoding(runtime, chunk.toString(), UTF_8);
                    chunk.setLength(0);
                }
            }
        }
    }

    @Test
    @SuppressWarnings("UnnecessaryUnicodeEscape")
    void exactLimitsByteOrderMarksAndFallbacksMatchTheJdk() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            for (var charset : new Charset[]{UTF_8, UTF_16, UTF_16LE, UTF_16BE}) {
                for (int count : new int[]{0, 1, 511, 512, 1023, 1024, 2047, 2048, 4096, 4097}) {
                    checkEncoding(runtime, "a".repeat(count), charset);
                }
                String sample = "\u0000\u007f\u0080\u07ff\u0800\ufeff\ud83c\udf31";
                checkEncoding(runtime, sample, charset);
                var value = sample.repeat(140);
                checkEncoding(runtime, value, charset);
                assertEquals("length", Buffers.encoded(runtime.temporaryAccount(), value.toCharArray(),
                        charset, value.getBytes(charset).length - 1, ignored -> fail(),
                        () -> "length", Assertions::fail));
            }
            assertFalse(Buffers.encoded(runtime.temporaryAccount(), new char[]{'☃'}, ISO_8859_1, 1,
                    ignored -> fail(), Assertions::fail, () -> false));
        }
    }

    @Test
    void invalidUnicodeNeverReachesTheOperation() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            var account = runtime.temporaryAccount();
            for (var charset : new Charset[]{UTF_8, UTF_16, UTF_16LE, UTF_16BE}) {
                for (var invalid : new String[]{"\ud800", "\udc00", "\ud800a"}) {
                    var chars = ("a".repeat(1024) + invalid).toCharArray();
                    assertThrows(MalformedPasswordException.class, () -> Buffers.encoded(
                            account, chars, charset, 4096, ignored -> fail(), Assertions::fail, Assertions::fail));
                }
            }
        }
    }

    @Test
    void nativeSnapshotIsBorrowedWithoutRestagingAndSurvivesInnerCleanup() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).workspacePooling(true).build()) {
            var password = new byte[2048];
            password[0] = 42;
            var salt = MemorySegment.ofArray(new byte[16]);
            var borrowed = Buffers.snapshot(runtime.temporaryAccount(), password, input -> {
                assertTrue(input.isNative());
                try (var staging = new Buffers(null, input, salt, AssociatedData.empty(), 32)) {
                    assertSame(input, staging.stage(input));
                    assertTrue(staging.stage(salt).isNative());
                }
                assertArrayEquals(password, input.toArray(JAVA_BYTE));
                return input;
            });
            assertReleased(borrowed);
        }
    }

    @Test
    void trueReplacementsAndRawDerivationUseTheSameBytesAsTheJdk() {
        for (var lock : new MemoryLock[]{MemoryLock.OFF, MemoryLock.BEST_EFFORT}) {
            try (var runtime = Argon2Runtime.builder().workerThreads(1).temporaryMemoryLock(lock).build()) {
                var old = Argon2.builder().runtime(runtime).parameters(SensitiveFixture.PROFILE)
                        .parallelism(1).iterations(1).outputLength(16).build();
                var target = old.toBuilder().iterations(2).outputLength(32).build();
                var salt = new byte[16];
                var text = "abcé\ud83c\udf31".repeat(240);
                for (var charset : new Charset[]{UTF_8, UTF_16, UTF_16LE, UTF_16BE}) {
                    var bytes = text.getBytes(charset);
                    var chars = text.toCharArray();
                    var stored = old.hashParsed(bytes, salt);
                    var fromText = target.verifyAndRehash(chars, charset, stored).replacement().orElseThrow();
                    var fromBytes = target.verifyAndRehash(bytes, stored).replacement().orElseThrow();
                    assertTrue(target.verify(bytes, fromText));
                    assertTrue(target.verify(chars, charset, fromBytes));
                    assertArrayEquals(target.deriveKey(bytes, salt, 32), target.deriveKey(chars, charset, salt, 32));
                    assertArrayEquals(text.toCharArray(), chars);
                    assertArrayEquals(text.getBytes(charset), bytes);
                }
                assertTrue(runtime.temporaryMemoryStats().reservedMemory().isZero());
            }
        }
    }

    @Test
    void publicEncodedCallbackStillGetsAnExactArrayErasedOnFailure() {
        String text = "abcé\ud83c\udf31".repeat(240);
        for (var charset : new Charset[]{UTF_8, UTF_16, UTF_16LE, UTF_16BE}) {
            var seen = new AtomicReference<byte[]>();
            var expected = text.getBytes(charset);
            var chars = text.toCharArray();
            var failure = new IllegalArgumentException();
            assertSame(failure, assertThrows(IllegalArgumentException.class,
                    () -> PasswordBuffers.withEncoded(chars, charset, bytes -> {
                        assertArrayEquals(expected, bytes);
                        seen.set(bytes);
                        throw failure;
                    })));
            assertArrayEquals(new byte[expected.length], seen.get());
        }
    }

    @Test
    void unpooledBinaryAndLargeAsciiKeepThePackedPath() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).workspacePooling(false).build()) {
            var account = runtime.temporaryAccount();
            var copy = Buffers.snapshot(account, new byte[4096], input -> input);
            assertFalse(copy.isNative());
            assertReleased(copy);
            var text = Buffers.encoded(account, "a".repeat(4096).toCharArray(), UTF_8, 4096,
                    input -> input, Assertions::fail, Assertions::fail);
            assertFalse(text.isNative());
            assertReleased(text);
        }
    }

    @Test
    void snapshotsAreIndependentAndExceptionsReleaseTheInput() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).workspacePooling(true).build()) {
            var account = runtime.temporaryAccount();
            for (int size : new int[]{0, 1, 1023, 1024, 4096, 4097}) {
                byte[] source = new byte[size];
                var copy = Buffers.snapshot(account, source, input -> {
                    if (size > 0) source[0] = 1;
                    assertArrayEquals(new byte[size], input.toArray(JAVA_BYTE));
                    return input;
                });
                assertEquals(size >= 1024 && size <= 4096, copy.isNative());
                assertReleased(copy);
                var seen = new AtomicReference<@Nullable MemorySegment>();
                var failure = new IllegalStateException();
                var chars = (size < 2 ? "b".repeat(size) : "é" + "b".repeat(size - 2)).toCharArray();
                assertSame(failure, assertThrows(IllegalStateException.class,
                        () -> Buffers.encodedSnapshot(account, chars, UTF_8, size, size, input -> {
                            assertEquals(copy.isNative(), input.isNative());
                            seen.set(input);
                            throw failure;
                        }, Assertions::fail)));
                var captured = seen.get();
                assertNotNull(captured, "Expected the callback to receive an encoded snapshot");
                assertReleased(captured);
            }
            assertTrue(runtime.temporaryMemoryStats().reservedMemory().isZero());
        }
    }
}
