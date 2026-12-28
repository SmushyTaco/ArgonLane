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

import com.smushytaco.argonlane.config.Algorithm;
import com.smushytaco.argonlane.config.AssociatedData;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.exception.MemoryAllocationException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.internal.ffm.Native;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.OperationReport;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Checks array staging against the segment route, including rollback before and after derivation. */
@NullMarked
@Timeout(30)
class PackedDerivationTest {
    private static Argon2 engine(Argon2Runtime runtime) {
        return Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).iterations(1).parallelism(2).build();
    }

    /** Cross the two-tag packing boundary without changing the raw or stored comparison result. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void verificationUsesOneAdmissionAndPreservesBorrowedInputs(boolean pooled) {
        try (var runtime = Argon2Runtime.builder().workspacePooling(pooled).build()) {
            var salt = new byte[16];
            for (var algorithm : Algorithm.values()) {
                var e = engine(runtime).toBuilder().algorithm(algorithm).build();
                for (int n : new int[]{0, 47, 48, 128}) {
                    var password = new byte[n];
                    Arrays.fill(password, (byte) 37);
                    var saved = password.clone();
                    var expected = e.deriveKey(password, salt, 32);
                    var original = expected.clone();
                    long before = runtime.statistics().completedOperations();
                    assertTrue(e.verifyRaw(password, salt, expected));
                    for (int index : new int[]{0, 15, 31}) {
                        expected[index] ^= 1;
                        assertFalse(e.verifyRaw(password, salt, expected));
                        expected[index] ^= 1;
                    }
                    assertEquals(before + 4, runtime.statistics().completedOperations());
                    assertArrayEquals(original, expected);
                    assertArrayEquals(saved, password);
                    assertArrayEquals(new byte[16], salt);
                }
            }
            var e = engine(runtime);
            for (int length : new int[]{47, 48}) {
                var chars = "x".repeat(length).toCharArray();
                var passwordHash = e.hashParsed(chars, salt);
                var text = passwordHash.encode();
                assertTrue(e.verify(chars, passwordHash));
                assertTrue(e.verify(chars, text));
                chars[length - 1] = 'y';
                assertFalse(e.verify(chars, passwordHash));
                assertEquals(text, passwordHash.encode());
            }
            assertEquals(0, runtime.statistics().activeOperations());
            assertEquals(0, runtime.statistics().failedOperations());
        }
    }

    /** Private comparison storage participates in the same temporary page budget as derivation. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void comparisonHonorsTemporaryLocking(boolean pooled) {
        try (var runtime = Argon2Runtime.builder().workspacePooling(pooled)
                .temporaryMemoryLock(MemoryLock.BEST_EFFORT).build()) {
            var e = engine(runtime);
            var salt = new byte[16];
            var input = new byte[47];
            var tag = e.deriveKey(input, salt, 32);
            assertTrue(e.verifyRaw(input, salt, tag));
            tag[31] ^= 1;
            assertFalse(e.verifyRaw(input, salt, tag));
            var stats = runtime.temporaryMemoryStats();
            assertEquals(3, stats.successfulLocks() + stats.failedLocks());
            assertTrue(stats.reservedMemory().isZero());
            assertEquals(3, runtime.statistics().completedOperations());
        }
    }

    /** A full page of protected input and candidate must not require a second locked page for the stored tag. */
    @Test
    void referenceDoesNotIncreaseLockBudget() {
        long page = Native.get().pageSize();
        try (var runtime = Argon2Runtime.builder().temporaryMemoryLock(MemoryLock.BEST_EFFORT)
                .temporaryMemoryBudget(MemorySize.ofBytes(page)).build()) {
            var e = engine(runtime);
            var password = new byte[Math.toIntExact(page) - 49];
            var salt = new byte[16];
            var expected = e.deriveKey(password, salt, 32);
            assertTrue(e.verifyRaw(password, salt, expected));
            expected[0] ^= 1;
            assertFalse(e.verifyRaw(password, salt, expected));
            var stats = runtime.temporaryMemoryStats();
            assertEquals(3, stats.successfulLocks() + stats.failedLocks());
            assertTrue(stats.reservedMemory().isZero());
        }
    }

    /** Both layouts preserve nonstandard tag lengths and handle a mismatch at either end. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void nativeVerificationWithContextAndLargeTags(boolean pooled) {
        try (var runtime = Argon2Runtime.builder().workspacePooling(pooled).build();
                var secret = Secret.copyOf(new byte[16])) {
            var plain = engine(runtime);
            var contextual = plain.toBuilder().associatedData(AssociatedData.of(new byte[]{1, 2})).build();
            var password = new byte[257];
            var salt = new byte[16];
            for (var selected : new Argon2[]{plain, contextual, plain.withSecret(secret), contextual.withSecret(secret)}) {
                for (int length : new int[]{4, 33, 129, 4097}) {
                    var expected = selected.deriveKey(password, salt, length);
                    assertTrue(selected.verifyRaw(password, salt, expected));
                    for (int offset : new int[]{0, length / 2, length - 1}) {
                        expected[offset] ^= 1;
                        assertFalse(selected.verifyRaw(password, salt, expected));
                        expected[offset] ^= 1;
                    }
                    assertTrue(selected.verifyRaw(password, salt, expected));
                }
            }
            if (!pooled) assertTrue(runtime.statistics().chargedMemory().isZero());
            assertEquals(0, runtime.statistics().failedOperations());
        }
    }

    /** Mismatches and successful checks erase both tags before a late disposal error propagates. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    @SuppressWarnings("resource")
    void comparisonCannotHideCleanupFailure(boolean mismatch) {
        var salt = new byte[16];
        var input = new byte[]{3, 2, 1};
        byte[] expected;
        try (var reference = Argon2Runtime.builder().build()) {
            expected = engine(reference).deriveKey(input, salt, 32);
        }
        if (mismatch) expected[31] ^= 1;
        var saved = expected.clone();
        var arena = new InspectingArena(2);
        try (var runtime = new Argon2Runtime(Argon2Runtime.builder(), () -> arena)) {
            var e = engine(runtime);
            var failure = assertThrows(IllegalStateException.class, () -> e.verifyRaw(input, salt, expected));
            assertEquals("test close", failure.getMessage());
            assertFalse(arena.scope().isAlive());
            assertArrayEquals(saved, expected);
            assertEquals(1, runtime.statistics().failedOperations());
            assertTrue(runtime.statistics().chargedMemory().isZero());
        }
    }

    /** Exercise both sides of the staging boundary and the empty-input sentinel. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void allAlgorithmsAndRevisionsMatchSegments(boolean pooled) {
        try (var runtime = Argon2Runtime.builder().workspacePooling(pooled).build()) {
            var base = engine(runtime);
            try (var space = runtime.allocateWorkspace(base.parameters())) {
                for (var algorithm : Algorithm.values()) for (var version : Version.values()) {
                    var e = base.toBuilder().algorithm(algorithm).version(version).build();
                    for (int length : new int[]{4, 32, 64}) {
                        int limit = 128 - 16 - length - 1;
                        for (int size : new int[]{0, 1, limit - 1, limit, limit + 1, 200}) {
                            byte[] password = new byte[size];
                            byte[] salt = new byte[16];
                            Arrays.fill(password, (byte) 15);
                            Arrays.fill(salt, (byte) 42);
                            var before = password.clone();
                            var originalSalt = salt.clone();
                            byte[] expected = new byte[length];
                            e.deriveKeyInto(MemorySegment.ofArray(password), MemorySegment.ofArray(salt),
                                    MemorySegment.ofArray(expected));
                            assertArrayEquals(expected, e.deriveKey(password, salt, length));
                            byte[] actual = new byte[length];
                            e.lowLevel().hashPasswordIntoWithMemory(password, salt, actual, space);
                            assertArrayEquals(expected, actual);
                            assertArrayEquals(before, password);
                            assertArrayEquals(originalSalt, salt);
                        }
                    }
                }
            }
        }
    }

    /** Mix exact fits and overflow requests under contention, keeping each caller's result independent. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void concurrentLayoutsAreIsolated(boolean pooled) throws Exception {
        int clients = 4;
        try (var runtime = Argon2Runtime.builder().workspacePooling(pooled)
                .maxConcurrentOperations(2).maxQueuedOperations(clients).build();
                var executor = Executors.newFixedThreadPool(clients)) {
            var e = engine(runtime);
            var start = new CyclicBarrier(clients);
            var jobs = new ArrayList<Callable<@Nullable Void>>();
            for (int client = 0; client < clients; client++) {
                var salt = new byte[16];
                Arrays.fill(salt, (byte) (client + 1));
                var input = new byte[client % 2 == 0 ? 79 : 80];
                Arrays.fill(input, (byte) (client + 7));
                var expected = new byte[32];
                e.deriveKeyInto(MemorySegment.ofArray(input), MemorySegment.ofArray(salt),
                        MemorySegment.ofArray(expected));
                jobs.add(() -> {
                    start.await(10, TimeUnit.SECONDS);
                    for (int i = 0; i < 32; i++)
                        assertArrayEquals(expected, e.deriveKey(input, salt, expected.length));
                    return null;
                });
            }
            for (var result : executor.invokeAll(jobs)) result.get();
            var stats = runtime.statistics();
            assertEquals(clients * 33, stats.completedOperations());
            assertEquals(0, stats.activeOperations());
            assertEquals(0, stats.queuedOperations());
            assertEquals(0, stats.failedOperations());
        }
    }

    /** Aliased inputs are legal, but output aliasing and foreign reservations fail before admission. */
    @Test
    void validatesAliasingAndOwnershipBeforeWriting() {
        try (var runtime = Argon2Runtime.builder().build();
                var other = Argon2Runtime.builder().build()) {
            var e = engine(runtime);
            var bytes = new byte[16];
            Arrays.fill(bytes, (byte) 17);
            var before = bytes.clone();
            var output = bytes.clone();
            var salt = new byte[16];
            try (var foreign = other.allocateWorkspace(e.parameters())) {
                assertThrows(IllegalArgumentException.class, () -> e.deriveKeyInto(bytes, salt, output, foreign));
                assertThrows(IllegalArgumentException.class, () -> e.deriveKeyInto(bytes, salt, bytes));
                assertThrows(IllegalArgumentException.class, () -> e.deriveKeyInto(salt, bytes, bytes));
                assertEquals(0, runtime.statistics().completedOperations());
                assertArrayEquals(before, bytes);
                assertArrayEquals(before, output);
                e.deriveKeyInto(bytes, bytes, output);
                assertArrayEquals(e.deriveKey(bytes, before, 16), output);
            }
        }
    }

    /** Only ordinary unlocked scratch can share storage with unprotected packed inputs. */
    @Test
    void scratchEligibilityIsIndependentOfTemporaryProtectionAndContext() {
        for (int mode = 0; mode < 5; mode++) {
            var settings = Argon2Runtime.builder();
            if (mode == 0) settings.workspacePooling(true);
            if (mode == 1) settings.workspaceMemoryLock(MemoryLock.BEST_EFFORT);
            if (mode == 2) settings.temporaryMemoryLock(MemoryLock.BEST_EFFORT);
            var allocated = new ArrayList<InspectingArena>();
            try (var runtime = new Argon2Runtime(settings, () -> {
                    var arena = new InspectingArena(-1);
                    allocated.add(arena);
                    return arena;
                });
                    var key = Secret.copyOf(new byte[16])) {
                var e = engine(runtime);
                if (mode == 3) e = e.withSecret(key);
                if (mode == 4) e = e.toBuilder().associatedData(AssociatedData.of(new byte[]{1})).build();
                var expected = new byte[32];
                var password = new byte[]{1, 2};
                var salt = new byte[16];
                e.deriveKeyInto(MemorySegment.ofArray(password), MemorySegment.ofArray(salt),
                        MemorySegment.ofArray(expected));
                assertArrayEquals(expected, e.deriveKey(password, salt, expected.length));
                var stats = runtime.temporaryMemoryStats();
                assertTrue(stats.reservedMemory().isZero());
                assertEquals(mode == 2 ? 2 : 0, stats.successfulLocks() + stats.failedLocks());
                assertEquals(mode < 2 ? 0 : 2, allocated.size());
                for (var arena : allocated) {
                    assertEquals(1, arena.blocks.size());
                    assertEquals(64 * 1024L, arena.blocks.getFirst().byteSize());
                    assertFalse(arena.scope().isAlive());
                }
            }
        }
    }

    /** Check that all native storage has been wiped before release, even when close itself fails. */
    @SuppressWarnings("java:S6665")
    private static final class InspectingArena implements Arena {
        private final Arena arena = Arena.ofConfined();
        private final ArrayList<MemorySegment> blocks = new ArrayList<>();
        private final int failure;
        private long closeNanos;

        InspectingArena(int failure) { this.failure = failure; }

        @Override public MemorySegment allocate(long bytes, long alignment) {
            if (blocks.size() == failure) throw new OutOfMemoryError("test allocation");
            var block = arena.allocate(bytes, alignment);
            blocks.add(block);
            return block;
        }

        @Override public MemorySegment.Scope scope() { return arena.scope(); }

        @Override public void close() {
            long start = System.nanoTime();
            try {
                for (var block : blocks) {
                    if (block.mismatch(MemorySegment.ofArray(new byte[Math.toIntExact(block.byteSize())])) != -1)
                        fail("Unwiped block of " + block.byteSize() + " bytes");
                }
            } finally {
                arena.close();
                closeNanos = System.nanoTime() - start;
            }
            if (failure == 2) throw new IllegalStateException("test close");
        }
    }

    /** Check the single allocation, its failure and post-copy failure, including accounting and erasure. */
    @ParameterizedTest
    @ValueSource(ints = {0, 1, 2})
    @SuppressWarnings("resource")
    void failureReleasesScratchAndOnlyErasesPublishedOutput(int failure) {
        var arena = new InspectingArena(failure);
        var calls = new AtomicInteger();
        try (var runtime = new Argon2Runtime(Argon2Runtime.builder().maxConcurrentOperations(1),
                () -> calls.getAndIncrement() == 0 ? arena : new InspectingArena(-1))) {
            var e = engine(runtime);
            var password = new byte[]{1, 2};
            var salt = new byte[16];
            var out = new byte[32];
            Arrays.fill(out, (byte) 17);
            var before = out.clone();
            if (failure == 1) {
                // A second allocation would fail. Both regions must share one erased allocation.
                e.deriveKeyInto(password, salt, out);
                assertEquals(1, arena.blocks.size());
                assertEquals(64 * 1024L + 128, arena.blocks.getFirst().byteSize());
                assertFalse(arena.scope().isAlive());
                assertEquals(0, runtime.statistics().activeOperations());
                assertTrue(runtime.statistics().chargedMemory().isZero());
                assertEquals(0, runtime.statistics().failedOperations());
                assertEquals(1, runtime.statistics().completedOperations());
                return;
            }
            if (failure == 2) {
                var error = assertThrows(IllegalStateException.class, () -> e.deriveKeyInto(password, salt, out));
                assertEquals("test close", error.getMessage());
                assertArrayEquals(new byte[32], out);
            } else {
                assertThrows(MemoryAllocationException.class, () -> e.deriveKeyInto(password, salt, out));
                assertArrayEquals(before, out);
            }
            assertFalse(arena.scope().isAlive());
            assertEquals(0, runtime.statistics().activeOperations());
            assertTrue(runtime.statistics().chargedMemory().isZero());
            assertEquals(1, runtime.statistics().failedOperations());
            e.deriveKeyInto(password, salt, out);
            assertEquals(2, calls.get());
            assertEquals(1, runtime.statistics().completedOperations());
        }
    }

    /** Compare sliced and native layouts with a mixed-layout reference that uses the general binding. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void slicedAndNativeInputsRespectBoundsAndProtection(boolean pooled) {
        for (var lock : new MemoryLock[]{MemoryLock.OFF, MemoryLock.BEST_EFFORT}) {
            try (var runtime = Argon2Runtime.builder().workspacePooling(pooled).temporaryMemoryLock(lock).build();
                    var arena = Arena.ofConfined()) {
                var e = engine(runtime);
                var salt = MemorySegment.ofArray(new byte[22]).asSlice(3, 16).fill((byte) 42).asReadOnly();
                var nativeSalt = arena.allocate(16).copyFrom(salt).asReadOnly();
                try (var workspace = runtime.allocateWorkspace(e.parameters())) {
                    for (int length : new int[]{0, 1, 79, 80, 180}) {
                        var input = MemorySegment.ofArray(new byte[length + 9]).asSlice(4, length)
                                .fill((byte) 33).asReadOnly();
                        var expected = MemorySegment.ofArray(new byte[32]);
                        e.deriveKeyInto(input, nativeSalt, expected);
                        var direct = arena.allocate(length + 1).asSlice(1, length).copyFrom(input).asReadOnly();
                        for (boolean nativeViews : new boolean[]{false, true}) {
                            var password = nativeViews ? direct : input;
                            var selectedSalt = nativeViews ? nativeSalt : salt;
                            var storage = nativeViews ? arena.allocate(34) : MemorySegment.ofArray(new byte[34]);
                            var output = storage.asSlice(1, 32);
                            for (boolean supplied : new boolean[]{false, true}) {
                                storage.fill((byte) 55);
                                if (supplied) e.deriveKeyInto(password, selectedSalt, output, workspace);
                                else e.deriveKeyInto(password, selectedSalt, output);
                                assertEquals(-1, output.mismatch(expected));
                                assertEquals(55, storage.get(ValueLayout.JAVA_BYTE, 0));
                                assertEquals(55, storage.get(ValueLayout.JAVA_BYTE, 33));
                            }
                        }
                    }
                }
                var stats = runtime.temporaryMemoryStats();
                assertEquals(lock == MemoryLock.OFF ? 0 : 25, stats.successfulLocks() + stats.failedLocks());
                assertTrue(stats.reservedMemory().isZero());
            }
        }
    }

    /** A refused page reservation must not copy inputs into unprotected memory or publish a key. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void temporaryBudgetRefusalDoesNotModifyOutput(boolean pooled) {
        try (var runtime = Argon2Runtime.builder().workspacePooling(pooled)
                .temporaryMemoryLock(MemoryLock.REQUIRED).temporaryMemoryBudget(MemorySize.ofBytes(1)).build()) {
            var e = engine(runtime);
            var input = new byte[16];
            var output = new byte[32];
            Arrays.fill(output, (byte) 77);
            var before = output.clone();
            var password = MemorySegment.ofArray(input);
            var target = MemorySegment.ofArray(output);
            assertThrows(ResourceLimitException.class, () -> e.deriveKeyInto(input, input, output));
            assertThrows(ResourceLimitException.class, () -> e.deriveKeyInto(password, password, target));
            assertThrows(ResourceLimitException.class, () -> e.verifyRaw(input, input, output));
            assertArrayEquals(before, output);
            assertTrue(runtime.temporaryMemoryStats().reservedMemory().isZero());
            assertEquals(0, runtime.statistics().activeOperations());
        }
    }

    /** Force failures before publication and after it, and attribute confined disposal to release. */
    @ParameterizedTest
    @ValueSource(ints = {0, 2})
    @SuppressWarnings("resource")
    void confinedFailuresRespectOutputAndReleaseTiming(int fault) {
        for (var route : Route.values()) {
            var arena = new InspectingArena(fault);
            var reports = new ArrayList<OperationReport>();
            var settings = Argon2Runtime.builder().listener(new Argon2Listener() {
                @Override public void onCompleted(OperationReport report) { reports.add(report); }
            });
            if (route == Route.PROTECTED || route == Route.PROTECTED_ARRAY)
                settings.temporaryMemoryLock(MemoryLock.BEST_EFFORT);
            try (var rt = new Argon2Runtime(settings, () -> arena);
                    var key = Secret.copyOf(new byte[16]); var nativeScope = Arena.ofConfined()) {
                var base = engine(rt);
                var e = route == Route.PEPPERED ? base.withSecret(key) : base;
                var input = new byte[16];
                var bytes = new byte[32];
                var p = route == Route.NATIVE ? nativeScope.allocate(16) : MemorySegment.ofArray(input);
                var storage = route == Route.NATIVE ? nativeScope.allocate(34) : MemorySegment.ofArray(new byte[34]);
                storage.fill((byte) 77);
                Arrays.fill(bytes, (byte) 77);
                var out = storage.asSlice(1, 32);
                Executable action = route == Route.PROTECTED_ARRAY
                        ? () -> e.deriveKeyInto(input, input, bytes)
                        : () -> e.deriveKeyInto(p, p, out);
                if (fault == 0) assertThrows(MemoryAllocationException.class, action);
                else assertEquals("test close", assertThrows(IllegalStateException.class, action).getMessage());
                var result = route == Route.PROTECTED_ARRAY ? MemorySegment.ofArray(bytes) : out;
                for (int i = 0; i < 32; i++) assertEquals(fault == 0 ? 77 : 0, result.get(ValueLayout.JAVA_BYTE, i));
                assertEquals(77, storage.get(ValueLayout.JAVA_BYTE, 0));
                assertEquals(77, storage.get(ValueLayout.JAVA_BYTE, 33));
                assertTrue(rt.temporaryMemoryStats().reservedMemory().isZero());
                assertTrue(rt.statistics().chargedMemory().isZero());
                assertFalse(arena.scope().isAlive());
                assertEquals(1, reports.size());
                assertFalse(reports.getFirst().success());
                assertTrue(reports.getFirst().releaseTime().toNanos() >= arena.closeNanos);
            }
        }
    }

    /** Input paths sharing the admission's private arena. */
    @SuppressWarnings("java:S6665")
    private enum Route { HEAP, NATIVE, PROTECTED, PROTECTED_ARRAY, PEPPERED }
}
