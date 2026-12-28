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

import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.internal.Buffers;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationDeferralReason;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.password.PasswordBuffers;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.MemoryLockStatus;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import static com.smushytaco.argonlane.SensitiveFixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** Checks encoding, temporary storage and cleanup on failed writes. */
@NullMarked
class SensitiveStagingTest {
    private static final byte[] SALT = new byte[16];

    /**
     * Checks that the callback received a segment and that its scope has since closed.
     *
     * @param observed captured segment, cleared so the next callback must supply its own
     */
    private static void assertSegmentClosed(AtomicReference<@Nullable MemorySegment> observed) {
        var segment = observed.getAndSet(null);
        assertNotNull(segment, "Expected the callback to receive a memory segment");
        assertFalse(segment.scope().isAlive());
    }

    @Test
    void stagingPacksShortInputsAndRefundsOnFailure() {
        try (var rt = protectedRuntime().sensitiveMemoryBudget(MemorySize.ofBytes(PAGE)).build()) {
            var engine = Argon2.builder().runtime(rt).parameters(PROFILE).build();
            var key = engine.deriveKey(SALT, SALT, 32);
            var stats = rt.sensitiveMemoryStats();
            assertEquals(1, stats.successfulLocks() + stats.failedLocks());
            assertEquals(0, stats.reservedMemory().toBytes());
            assertArrayEquals(Argon2.of(PROFILE).deriveKey(SALT, SALT, 32), key);
            assertSecretRejected(() -> engine.deriveSecret(SALT, SALT, 32));
            assertEquals(0, rt.sensitiveMemoryStats().reservedMemory().toBytes());
            var tooLarge = new byte[Math.toIntExact(PAGE)];
            assertThrows(ResourceLimitException.class, () -> engine.deriveKey(tooLarge, SALT, 32));
            assertEquals(0, rt.sensitiveMemoryStats().reservedMemory().toBytes());
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
            assertArrayEquals(key, engine.deriveKey(SALT, SALT, 32));
        }
    }

    /** Refusals during acquisition are translated before either callback can run. */
    @Test
    void protectedInputMapsOnlyReservationRefusals() {
        try (var runtime = protectedRuntime().temporaryMemoryBudget(MemorySize.ofBytes(PAGE - 1)).build()) {
            var account = runtime.temporaryAccount();
            Function<MemorySegment, FailureReason> unexpected = ignored -> fail("Unexpected callback");
            assertEquals(FailureReason.BUDGET_EXCEEDED, Buffers.snapshot(account, new byte[0],
                    unexpected, ResourceLimitException::reason));
            assertEquals(FailureReason.BUDGET_EXCEEDED, Buffers.encoded(account, new char[0],
                    StandardCharsets.UTF_8, 1, unexpected, () -> fail("Length"), () -> fail("Encoding"),
                    ResourceLimitException::reason));
            assertTrue(runtime.temporaryMemoryStats().reservedMemory().isZero());
        }
    }

    /** Empty inputs expose zero bytes and a callback refusal still closes the region. */
    @Test
    void protectedInputPropagatesCallbackFailures() {
        try (var runtime = protectedRuntime().build()) {
            var account = runtime.temporaryAccount();
            var failure = new ResourceLimitException(FailureReason.QUEUE_FULL);
            var observed = new AtomicReference<@Nullable MemorySegment>();
            Function<MemorySegment, Boolean> abort = segment -> {
                assertEquals(0, segment.byteSize());
                assertTrue(segment.scope().isAlive());
                assertEquals(PAGE, runtime.temporaryMemoryStats().reservedMemory().toBytes());
                observed.set(segment);
                throw failure;
            };
            var bytes = new byte[0];
            var chars = new char[0];
            assertSame(failure, assertThrows(ResourceLimitException.class,
                    () -> Buffers.snapshot(account, bytes, abort, ignored -> false)));
            assertSegmentClosed(observed);
            assertTrue(runtime.temporaryMemoryStats().reservedMemory().isZero());
            assertSame(failure, assertThrows(ResourceLimitException.class,
                    () -> Buffers.encoded(account, chars, StandardCharsets.UTF_8, 1, abort,
                            () -> false, () -> false, ignored -> false)));
            assertSegmentClosed(observed);
            assertTrue(runtime.temporaryMemoryStats().reservedMemory().isZero());
        }
    }

    @Test
    void encodedPasswordNeverEscapesProtectedScope() {
        try (var rt = protectedRuntime().build()) {
            var seen = new AtomicReference<@Nullable MemorySegment>();
            char[] chars = "a\0é\ud83d\ude00".toCharArray();
            var account = rt.temporaryAccount();
            var failure = new IllegalStateException("callback");
            Function<MemorySegment, Boolean> abort = bytes -> {
                assertTrue(bytes.isNative());
                assertEquals(PAGE, rt.sensitiveMemoryStats().reservedMemory().toBytes());
                seen.set(bytes);
                throw failure;
            };
            assertSame(failure, assertThrows(IllegalStateException.class,
                    () -> Buffers.encoded(account, chars, StandardCharsets.UTF_8, 128, abort,
                            () -> false, () -> false)));
            assertSegmentClosed(seen);
            assertEquals(0, rt.sensitiveMemoryStats().reservedMemory().toBytes());
            var engine = Argon2.builder().runtime(rt).parameters(PROFILE).build();
            for (var charset : new Charset[]{StandardCharsets.UTF_8, StandardCharsets.UTF_16LE}) {
                var expected = Argon2.of(PROFILE).deriveKey(chars, charset, SALT, 32);
                try (var secret = engine.deriveSecret(chars, charset, SALT, 32)) {
                    assertEquals(PAGE, rt.sensitiveMemoryStats().reservedMemory().toBytes());
                    var bytes = new byte[32];
                    secret.copyTo(MemorySegment.ofArray(bytes));
                    assertArrayEquals(expected, bytes);
                    assertNotEquals(MemoryLockStatus.NOT_REQUESTED, secret.memoryLockResult().status());
                }
                var stored = engine.hashParsed(chars, charset, SALT);
                assertTrue(engine.verify(chars, charset, stored));
                assertTrue(engine.verifyRaw(chars, charset, SALT, expected));
                assertFalse(engine.verify(chars, StandardCharsets.US_ASCII, stored));
            }
            assertThrows(MalformedPasswordException.class, () -> engine.hash(chars, StandardCharsets.US_ASCII));
            assertEquals(0, rt.sensitiveMemoryStats().reservedMemory().toBytes());
        }
    }

    /** A one-byte ceiling exercises both length preflight and encoder overflow without large allocations. */
    @Test
    void rawEncodingOverflowIsConsistentAndReleasesTemporaryMemory() {
        var chars = new char[]{0xe9};
        for (var lock : new MemoryLock[]{MemoryLock.OFF, MemoryLock.BEST_EFFORT}) {
            try (var runtime = Argon2Runtime.builder().temporaryMemoryLock(lock).build()) {
                var account = runtime.temporaryAccount();
                for (var charset : new Charset[]{StandardCharsets.UTF_8, StandardCharsets.UTF_16LE}) {
                    var error = assertThrows(ArithmeticException.class, () -> Buffers.encoded(
                            account, chars, charset, 1, ignored -> fail("Unexpected success"),
                            Buffers::encodingOverflow, () -> fail("Unexpected unmappable password")));
                    assertEquals("Password encoding too large", error.getMessage());
                    assertTrue(runtime.temporaryMemoryStats().reservedMemory().isZero());
                }
            }
        }
    }

    /** Raw verification treats an unmappable character as a mismatch while derivation rejects it. */
    @Test
    void rawEncodingKeepsUnmappableInputDistinctFromOverflow() {
        var chars = new char[]{0xe9};
        var charset = StandardCharsets.US_ASCII;
        var tag = new byte[32];
        assertThrows(MalformedPasswordException.class,
                () -> PasswordBuffers.withEncoded(chars, charset, ignored -> fail("Unexpected success")));
        for (var lock : new MemoryLock[]{MemoryLock.OFF, MemoryLock.BEST_EFFORT}) {
            try (var runtime = Argon2Runtime.builder().temporaryMemoryLock(lock).build()) {
                var engine = Argon2.builder().runtime(runtime).parameters(PROFILE).build();
                assertFalse(engine.verifyRaw(chars, charset, SALT, tag));
                assertThrows(MalformedPasswordException.class, () -> engine.deriveKey(chars, charset, SALT, tag.length));
                assertTrue(runtime.temporaryMemoryStats().reservedMemory().isZero());
            }
        }
    }

    /** Strict PHC writes throw while authenticated writes return an encoding deferral. */
    @Test
    void unmappableWritesPreserveOutcomesAndReleaseTemporaryStorage() {
        var chars = new char[]{0xe9};
        var charset = StandardCharsets.US_ASCII;
        for (var lock : new MemoryLock[]{MemoryLock.OFF, MemoryLock.BEST_EFFORT}) {
            try (var runtime = Argon2Runtime.builder().temporaryMemoryLock(lock).build()) {
                var engine = Argon2.builder().runtime(runtime).parameters(PROFILE).build();
                assertThrows(MalformedPasswordException.class, () -> engine.hashParsed(chars, charset));
                var deferred = engine.writeAfterAuthentication(chars, charset);
                assertEquals(MigrationDeferralReason.DESTINATION_ENCODING_UNSUPPORTED,
                        deferred.deferralReason().orElseThrow());
                assertTrue(deferred.replacement().isEmpty());
                assertTrue(runtime.temporaryMemoryStats().reservedMemory().isZero());
                assertEquals(0, runtime.statistics().completedOperations());
            }
        }
    }

    @Test
    void multiPageStagingAndMigrationPreserveOutputs() {
        try (var rt = protectedRuntime().build()) {
            var current = Argon2.builder().runtime(rt).parameters(PROFILE).build();
            var previous = Argon2.of(PROFILE).toBuilder().memory(MemorySize.ofKiB(32)).build();
            var large = new byte[Math.toIntExact(2 * PAGE + 3)];
            assertArrayEquals(Argon2.of(PROFILE).deriveKey(large, SALT, 32),
                    current.deriveKey(large, SALT, 32));
            var migration = PasswordMigration.builder().source(previous).destination(current).build();
            var stored = previous.hashParsed(SALT);
            var updated = migration.verifyAndMigrate(SALT, stored).replacement().orElseThrow();
            assertTrue(current.verify(SALT, updated));
            var chars = "synthetic".toCharArray();
            var migrated = migration.verifyAndMigrate(chars, previous.hashParsed(chars)).replacement().orElseThrow();
            assertTrue(current.verify(chars, migrated));
            assertEquals(0, rt.sensitiveMemoryStats().reservedMemory().toBytes());
        }
    }
}
