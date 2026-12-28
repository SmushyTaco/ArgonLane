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

import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.exception.MemoryLockException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.platform.MemoryLockResult;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static com.smushytaco.argonlane.SensitiveFixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** Exercises independent lock settings and the lifetime of protected secrets. */
@NullMarked
class SensitiveMemoryTest {
    private static final byte[] SALT = new byte[16];

    private static MemoryLock enabled(boolean value) {
        return value ? MemoryLock.BEST_EFFORT : MemoryLock.OFF;
    }

    @Test
    void settingsStayIndependentAndCopyByValue() {
        try (var off = Argon2Runtime.builder().build();
                var secret = off.copySecret(SALT)) {
            assertEquals(MemoryLock.OFF, off.temporaryMemoryLock());
            assertEquals(MemoryLock.OFF, off.pepperMemoryLock());
            assertEquals(MemoryLock.OFF, off.derivedKeyMemoryLock());
            assertEquals(MemorySize.ofMiB(1), off.sensitiveMemoryBudget());
            assertEquals(MemoryLockResult.NOT_REQUESTED, secret.memoryLockResult());
            assertEquals(0, off.sensitiveMemoryStats().reservedMemory().toBytes());
        }
        try (var rt = protectedRuntime().sensitiveMemoryBudget(MemorySize.ofMiB(2))
                .adjustMemoryLockLimits(true).build();
                var both = rt.toBuilder().workspaceMemoryLock(MemoryLock.BEST_EFFORT).build()) {
            assertEquals(MemoryLock.OFF, rt.workspaceMemoryLock());
            assertEquals(MemorySize.ofMiB(2), rt.memoryLockDiagnostics().requestedAllowance());
            assertEquals(rt.temporaryMemoryLock(), both.temporaryMemoryLock());
            assertEquals(rt.pepperMemoryLock(), both.pepperMemoryLock());
            assertEquals(rt.derivedKeyMemoryLock(), both.derivedKeyMemoryLock());
            assertEquals(rt.sensitiveMemoryBudget(), both.sensitiveMemoryBudget());
            assertEquals(((MemorySize) both.workspaceMemoryBudget()).plus(MemorySize.ofMiB(2)),
                    both.memoryLockDiagnostics().requestedAllowance());
        }
        var builder = protectedRuntime();
        assertThrows(IllegalArgumentException.class, () -> builder.sensitiveMemoryBudget(MemorySize.ZERO));
    }

    @Test
    void allEightCombinationsChargeOnlyTheirOwnPagesAndAdjustOnce() {
        for (int mask = 0; mask < 8; mask++) {
            boolean staging = (mask & 1) != 0;
            boolean pepper = (mask & 2) != 0;
            boolean key = (mask & 4) != 0;
            var budget = MemorySize.ofBytes(4 * PAGE);
            try (var rt = Argon2Runtime.builder().adjustMemoryLockLimits(true)
                    .temporaryMemoryLock(enabled(staging)).pepperMemoryLock(enabled(pepper))
                    .derivedKeyMemoryLock(enabled(key)).sensitiveMemoryBudget(budget).build()) {
                assertEquals(mask == 0 ? MemorySize.ZERO : budget, rt.memoryLockDiagnostics().requestedAllowance());
                var engine = Argon2.builder().runtime(rt).parameters(PROFILE).build();
                try (var copy = rt.copySecret(SALT);
                        var derived = engine.withSecret(copy).deriveSecret(new char[]{'x'}, SALT, 32)) {
                    assertEquals(pepper, !copy.memoryLockResult().equals(MemoryLockResult.NOT_REQUESTED));
                    assertEquals(key, !derived.memoryLockResult().equals(MemoryLockResult.NOT_REQUESTED));
                    var tmp = rt.temporaryMemoryStats();
                    var peppers = rt.pepperMemoryStats();
                    var keys = rt.derivedKeyMemoryStats();
                    var all = rt.sensitiveMemoryStats();
                    assertEquals(staging ? 2 : 0, attempts(tmp));
                    assertEquals(pepper ? 1 : 0, attempts(peppers));
                    assertEquals(key ? 1 : 0, attempts(keys));
                    assertEquals(0, tmp.reservedMemory().toBytes());
                    assertEquals(pepper ? PAGE : 0, peppers.reservedMemory().toBytes());
                    assertEquals(key ? PAGE : 0, keys.reservedMemory().toBytes());
                    assertEquals(peppers.reservedMemory().plus(keys.reservedMemory()), all.reservedMemory());
                    assertEquals(peppers.successfulLocks() + keys.successfulLocks() + tmp.successfulLocks(),
                            all.successfulLocks());
                    assertEquals(peppers.failedLocks() + keys.failedLocks() + tmp.failedLocks(), all.failedLocks());
                }
                assertEquals(0, rt.sensitiveMemoryStats().reservedMemory().toBytes());
            }
        }
    }

    @Test
    void mixedPoliciesSurviveBuilderCopiesAndCanBeResetIndependently() {
        try (var first = Argon2Runtime.builder().temporaryMemoryLock(MemoryLock.BEST_EFFORT)
                .pepperMemoryLock(MemoryLock.REQUIRED).build();
                var copy = first.toBuilder().temporaryMemoryLock(MemoryLock.OFF).build();
                var unlocked = Secret.copyOf(SALT)) {
            assertEquals(MemoryLock.BEST_EFFORT, first.temporaryMemoryLock());
            assertEquals(MemoryLock.OFF, copy.temporaryMemoryLock());
            assertEquals(MemoryLock.OFF, copy.derivedKeyMemoryLock());
            assertEquals(MemoryLock.REQUIRED, copy.pepperMemoryLock());
            var engine = Argon2.builder().runtime(copy).parameters(PROFILE).build();
            assertThrows(MemoryLockException.class, () -> engine.withSecret(unlocked));
            try (var key = engine.deriveSecret(SALT, SALT, 32)) {
                assertEquals(MemoryLockResult.NOT_REQUESTED, key.memoryLockResult());
            }
            assertEquals(0, attempts(copy.sensitiveMemoryStats()));
        }
    }

    @Test
    void strictOutputLockingDoesNotChangePepperOrStagingPolicy() {
        try (var rt = Argon2Runtime.builder().derivedKeyMemoryLock(MemoryLock.REQUIRED).build();
                var pepper = rt.copySecret(SALT)) {
            var engine = Argon2.builder().runtime(rt).parameters(PROFILE).secret(pepper).build();
            assertEquals(32, engine.deriveKey(SALT, SALT, 32).length);
            assertEquals(0, attempts(rt.sensitiveMemoryStats()));
            try (var derived = engine.deriveSecret(SALT, SALT, 32)) {
                assertTrue(derived.isLocked());
                assertEquals(1, rt.derivedKeyMemoryStats().successfulLocks());
            } catch (MemoryLockException denied) {
                assertEquals(denied.result(), rt.derivedKeyMemoryStats().lastFailure());
                assertEquals(1, rt.derivedKeyMemoryStats().failedLocks());
            }
            assertEquals(0, rt.derivedKeyMemoryStats().reservedMemory().toBytes());
            assertEquals(rt.sensitiveMemoryStats(), rt.derivedKeyMemoryStats());
        }
    }

    @Test
    void standaloneAndManagedSecretsUseDisjointWholePages() {
        assertEquals(1, Long.bitCount(PAGE));
        try (var rt = protectedRuntime().sensitiveMemoryBudget(MemorySize.ofBytes(2 * PAGE)).build();
                var first = rt.copySecret(SALT);
                var second = rt.copySecret(MemorySegment.ofArray(SALT));
                var standalone = Secret.copyOf(SALT, MemoryLock.BEST_EFFORT)) {
            first.use(a -> second.use(b -> {
                assertEquals(0, a.address() % PAGE);
                assertEquals(0, b.address() % PAGE);
                assertNotEquals(a.address(), b.address());
                assertEquals(SALT.length, a.byteSize());
            }));
            assertNotEquals(MemoryLockResult.NOT_REQUESTED, standalone.memoryLockResult());
            assertEquals(first.isLocked(), first.memoryLockResult().succeeded());
            assertThrows(ResourceLimitException.class, () -> rt.copySecret(SALT));
            assertEquals(2 * PAGE, rt.sensitiveMemoryStats().reservedMemory().toBytes());
            assertEquals(1, rt.sensitiveMemoryStats().budgetRejections());
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
        }
    }

    @Test
    void outstandingSecretsRetainCreditUntilClosed() {
        var rt = protectedRuntime().adjustMemoryLockLimits(true).build();
        var secret = rt.copySecret(new byte[Math.toIntExact(PAGE + 1)]);
        try (secret) {
            rt.close();
            assertEquals(2 * PAGE, rt.sensitiveMemoryStats().reservedMemory().toBytes());
            assertThrows(IllegalStateException.class, () -> rt.copySecret(SALT));
            assertFalse(secret.isClosed());
        }
        assertFalse(secret.isLocked());
        assertEquals(0, rt.sensitiveMemoryStats().reservedMemory().toBytes());
        secret.close();
    }

    @Test
    void strictPolicyRejectsUnprotectedFixedAndRotatingPeppers() {
        try (var rt = Argon2Runtime.builder().pepperMemoryLock(MemoryLock.REQUIRED)
                .derivedKeyMemoryLock(MemoryLock.REQUIRED).build();
                var unlocked = Secret.copyOf(SALT)) {
            var engine = Argon2.builder().runtime(rt).parameters(PROFILE).build();
            assertThrows(MemoryLockException.class, () -> engine.withSecret(unlocked));
            var opened = new AtomicReference<@Nullable Secret>();
            var ring = engine.withKeyring(new PepperKeyring() {
                @Override public KeyId currentKeyId() { return KeyId.of(new byte[]{1}); }
                @Override public Optional<Secret> open(KeyId id) {
                    var copy = Secret.copyOf(SALT);
                    opened.set(copy);
                    return Optional.of(copy);
                }
            });
            assertThrows(MemoryLockException.class, () -> ring.hash(SALT));
            var openedPepper = opened.get();
            assertNotNull(openedPepper, "Expected the keyring to open a pepper");
            assertTrue(openedPepper.isClosed());
            assertFalse(unlocked.isClosed());
            try (var pepper = rt.copySecret(SALT)) {
                assertTrue(pepper.isLocked());
                try (var derived = engine.withSecret(pepper).deriveSecret(SALT, SALT, 32)) {
                    assertTrue(derived.isLocked());
                }
            } catch (MemoryLockException denied) {
                assertNotEquals(MemoryLockResult.NOT_REQUESTED, denied.result());
                assertEquals(denied.result(), rt.sensitiveMemoryStats().lastFailure());
            }
            assertEquals(0, rt.sensitiveMemoryStats().reservedMemory().toBytes());
        }
    }
}
