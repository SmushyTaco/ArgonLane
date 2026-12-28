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

import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static com.smushytaco.argonlane.SensitiveFixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** Checks global and category limits, adjustment allowances and credit refunds. */
@NullMarked
class SensitiveBudgetTest {
    private static final byte[] SALT = new byte[16];

    private static void checkConcurrentCredits(Argon2Runtime.Builder builder, boolean category) throws Exception {
        try (var rt = builder.build();
                var executor = Executors.newSingleThreadExecutor()) {
            var ready = new CountDownLatch(1);
            var finish = new CountDownLatch(1);
            var task = executor.submit(() -> {
                try (var secret = rt.copySecret(SALT)) {
                    ready.countDown();
                    assertTrue(finish.await(10, TimeUnit.SECONDS));
                    return secret.length();
                }
            });
            try {
                assertTrue(ready.await(10, TimeUnit.SECONDS));
                assertSecretRejected(() -> rt.copySecret(SALT));
                assertEquals(category ? 1 : 0, rt.pepperMemoryStats().categoryBudgetRejections());
                assertEquals(category ? 0 : 1, rt.pepperMemoryStats().globalBudgetRejections());
            } finally {
                finish.countDown();
            }
            assertEquals(SALT.length, task.get(10, TimeUnit.SECONDS).intValue());
            try (var copy = rt.copySecret(SALT)) {
                assertEquals(SALT.length, copy.length());
            }
            assertEquals(0, rt.sensitiveMemoryStats().reservedMemory().toBytes());
        }
    }

    @Test
    void oneAllowanceCapsTheCombinedRequestWithoutLimitingEitherBudget() {
        var builder = Argon2Runtime.builder().adjustMemoryLockLimits(true)
                .workspaceMemoryLock(MemoryLock.BEST_EFFORT).workspaceMemoryBudget(MemorySize.ofMiB(1))
                .pepperMemoryLock(MemoryLock.BEST_EFFORT).pepperMemoryBudget(MemorySize.ofKiB(64));
        try (var automatic = builder.build();
                var capped = automatic.toBuilder().memoryLockAllowance(MemorySize.ofKiB(1040)).build();
                var higher = automatic.toBuilder().memoryLockAllowance(MemorySize.ofMiB(2)).build();
                var unlimited = capped.toBuilder().workspaceMemoryBudget(MemorySize.UNLIMITED).build()) {
            assertEquals(MemorySize.ofKiB(1088), automatic.memoryLockDiagnostics().requestedAllowance());
            assertEquals(MemorySize.ofKiB(1088), higher.memoryLockDiagnostics().requestedAllowance());
            assertEquals(MemorySize.ofKiB(1040), capped.memoryLockDiagnostics().requestedAllowance());
            assertEquals(MemorySize.ofKiB(1040), unlimited.memoryLockDiagnostics().requestedAllowance());
            assertEquals(MemorySize.ofMiB(1), capped.workspaceMemoryBudget());
            assertEquals(MemorySize.ofKiB(64), capped.pepperMemoryBudget());
            var reset = unlimited.toBuilder().memoryLockAllowance(MemorySize.AUTOMATIC);
            assertThrows(IllegalArgumentException.class, reset::build);
            try (var disabled = reset.workspaceMemoryLock(MemoryLock.OFF).build()) {
                assertEquals(MemorySize.ofKiB(64), disabled.memoryLockDiagnostics().requestedAllowance());
            }
        }
    }

    @Test
    void explicitCapBoundsOverflowBeforeSummationAndIsIgnoredWhenDisabled() {
        var builder = protectedRuntime().workspaceMemoryLock(MemoryLock.BEST_EFFORT)
                .workspaceMemoryBudget(MemorySize.MAX).sensitiveMemoryBudget(MemorySize.MAX)
                .memoryLockAllowance(MemorySize.ofKiB(64));
        try (var off = builder.build();
                var capped = off.toBuilder().adjustMemoryLockLimits(true).build()) {
            assertEquals(MemorySize.ZERO, off.memoryLockDiagnostics().requestedAllowance());
            assertEquals(MemorySize.ofKiB(64), capped.memoryLockDiagnostics().requestedAllowance());
        }
    }

    @Test
    @SuppressWarnings("DataFlowIssue")
    void onlyTheSharedBudgetDefaultsToAFiniteLimit() {
        try (var defaults = Argon2Runtime.builder().build()) {
            assertSame(MemorySize.UNLIMITED, defaults.temporaryMemoryBudget());
            assertSame(MemorySize.UNLIMITED, defaults.pepperMemoryBudget());
            assertSame(MemorySize.UNLIMITED, defaults.derivedKeyMemoryBudget());
            assertSame(MemorySize.AUTOMATIC, defaults.memoryLockAllowance());
        }
        var builder = protectedRuntime();
        assertThrows(IllegalArgumentException.class, () -> builder.temporaryMemoryBudget(MemorySize.ZERO));
        assertThrows(IllegalArgumentException.class, () -> builder.pepperMemoryBudget(MemorySize.ZERO));
        assertThrows(IllegalArgumentException.class, () -> builder.derivedKeyMemoryBudget(MemorySize.ZERO));
        assertThrows(IllegalArgumentException.class, () -> builder.memoryLockAllowance(MemorySize.ZERO));
        // The builder must reject null even when called without nullness checks.
        assertThrows(NullPointerException.class, () -> builder.pepperMemoryBudget(null));
    }

    @Test
    void bothCeilingsAreAppliedWithoutReservingUnusedCapacity() {
        var page = MemorySize.ofBytes(PAGE);
        try (var rt = protectedRuntime().sensitiveMemoryBudget(page.multipliedBy(2))
                .temporaryMemoryBudget(page).pepperMemoryBudget(page)
                .derivedKeyMemoryBudget(page).build()) {
            var engine = Argon2.builder().runtime(rt).parameters(PROFILE).build();
            try (var key = engine.deriveSecret(SALT, SALT, 32);
                    var pepper = rt.copySecret(SALT)) {
                assertEquals(32, key.length());
                assertEquals(SALT.length, pepper.length());
                assertEquals(2 * PAGE, rt.sensitiveMemoryStats().reservedMemory().toBytes());
                // Both ceilings would reject each of these. Count only the category.
                assertSecretRejected(() -> rt.copySecret(SALT));
                assertSecretRejected(() -> engine.deriveSecret(SALT, SALT, 32));
                assertEquals(1, rt.pepperMemoryStats().categoryBudgetRejections());
                assertEquals(1, rt.derivedKeyMemoryStats().categoryBudgetRejections());
                assertThrows(ResourceLimitException.class, () -> engine.deriveKey(SALT, SALT, 32));
                assertEquals(1, rt.temporaryMemoryStats().globalBudgetRejections());
                var stats = rt.sensitiveMemoryStats();
                assertEquals(2, stats.categoryBudgetRejections());
                assertEquals(1, stats.globalBudgetRejections());
                assertEquals(3, stats.budgetRejections());
            }
            assertEquals(0, rt.sensitiveMemoryStats().reservedMemory().toBytes());
            try (var key = engine.deriveSecret(SALT, SALT, 32)) {
                assertEquals(32, key.length());
                assertEquals(PAGE, rt.derivedKeyMemoryStats().reservedMemory().toBytes());
            }
        }
    }

    @Test
    void individualLimitsApplyWithoutSharedLimitAndFailedStagingRefundsTheKey() {
        var tooSmall = MemorySize.ofBytes(PAGE - 1);
        try (var rt = protectedRuntime().sensitiveMemoryBudget(MemorySize.UNLIMITED)
                .temporaryMemoryBudget(tooSmall).pepperMemoryBudget(tooSmall).build()) {
            var engine = Argon2.builder().runtime(rt).parameters(PROFILE).build();
            assertSecretRejected(() -> engine.deriveSecret(SALT, SALT, 32));
            assertEquals(1, rt.temporaryMemoryStats().categoryBudgetRejections());
            assertEquals(1, attempts(rt.derivedKeyMemoryStats()));
            assertEquals(0, rt.derivedKeyMemoryStats().reservedMemory().toBytes());
            assertSecretRejected(() -> rt.copySecret(SALT));
            assertEquals(0, attempts(rt.pepperMemoryStats()));
            assertEquals(0, rt.sensitiveMemoryStats().reservedMemory().toBytes());
            assertEquals(2, rt.sensitiveMemoryStats().categoryBudgetRejections());
            assertEquals(0, rt.sensitiveMemoryStats().globalBudgetRejections());
            try (var copy = rt.toBuilder().pepperMemoryBudget(MemorySize.UNLIMITED)
                    .temporaryMemoryLock(MemoryLock.OFF).build();
                    var pepper = copy.copySecret(SALT)) {
                assertEquals(SALT.length, pepper.length());
                assertEquals(tooSmall, copy.temporaryMemoryBudget());
                assertEquals(32, Argon2.builder().runtime(copy).parameters(PROFILE).build()
                        .deriveKey(SALT, SALT, 32).length);
                assertEquals(0, attempts(copy.temporaryMemoryStats()));
                assertEquals(PAGE, copy.sensitiveMemoryStats().reservedMemory().toBytes());
            }
        }
    }

    @Test
    void allowanceUsesTheSmallestBoundAndIgnoresDisabledCategories() {
        var builder = protectedRuntime().adjustMemoryLockLimits(true)
                .temporaryMemoryBudget(MemorySize.ofKiB(2))
                .pepperMemoryBudget(MemorySize.ofKiB(3))
                .derivedKeyMemoryBudget(MemorySize.ofKiB(4))
                .sensitiveMemoryBudget(MemorySize.UNLIMITED);
        try (var rt = builder.build();
                var copy = rt.toBuilder().temporaryMemoryLock(MemoryLock.OFF).build();
                var small = copy.toBuilder().sensitiveMemoryBudget(MemorySize.ofKiB(6)).build()) {
            assertEquals(MemorySize.ofKiB(9), rt.memoryLockDiagnostics().requestedAllowance());
            assertEquals(MemorySize.ofKiB(7), copy.memoryLockDiagnostics().requestedAllowance());
            assertEquals(MemorySize.ofKiB(6), small.memoryLockDiagnostics().requestedAllowance());
            assertEquals(rt.derivedKeyMemoryBudget(), copy.derivedKeyMemoryBudget());
        }
        builder.temporaryMemoryBudget(MemorySize.MAX).derivedKeyMemoryBudget(MemorySize.MAX);
        assertThrows(IllegalArgumentException.class, builder::build);
        try (var capped = builder.sensitiveMemoryBudget(MemorySize.ofKiB(8)).build()) {
            assertEquals(MemorySize.ofKiB(8), capped.memoryLockDiagnostics().requestedAllowance());
        }
        builder.workspaceMemoryLock(MemoryLock.BEST_EFFORT).sensitiveMemoryBudget(MemorySize.MAX);
        assertThrows(IllegalArgumentException.class, builder::build);
    }

    @Test
    void unboundedAdjustmentNeedsAnExplicitAllowanceWhichDoesNotLimitAllocations() {
        var builder = Argon2Runtime.builder().adjustMemoryLockLimits(true)
                .sensitiveMemoryBudget(MemorySize.UNLIMITED);
        try (var off = builder.build()) {
            assertEquals(MemorySize.ZERO, off.memoryLockDiagnostics().requestedAllowance());
        }
        builder.pepperMemoryLock(MemoryLock.BEST_EFFORT);
        assertThrows(IllegalArgumentException.class, builder::build);
        try (var rt = builder.memoryLockAllowance(MemorySize.ofKiB(1)).build();
                var copy = rt.toBuilder().build();
                var secret = copy.copySecret(SALT)) {
            assertEquals(MemorySize.ofKiB(1), copy.memoryLockAllowance());
            assertEquals(MemorySize.ofKiB(1), copy.memoryLockDiagnostics().requestedAllowance());
            assertEquals(SALT.length, secret.length());
            assertEquals(PAGE, copy.sensitiveMemoryStats().reservedMemory().toBytes());
            var automatic = copy.toBuilder().memoryLockAllowance(MemorySize.AUTOMATIC);
            assertThrows(IllegalArgumentException.class, automatic::build);
        }
    }

    @Test
    void sharedLimitAttributesRefusalsToTheRequestingCategory() {
        try (var rt = protectedRuntime().sensitiveMemoryBudget(MemorySize.ofBytes(PAGE)).build()) {
            var engine = Argon2.builder().runtime(rt).parameters(PROFILE).build();
            try (var holder = rt.copySecret(SALT)) {
                assertEquals(SALT.length, holder.length());
                assertSecretRejected(() -> rt.copySecret(SALT));
                assertSecretRejected(() -> engine.deriveSecret(SALT, SALT, 32));
                assertThrows(ResourceLimitException.class, () -> engine.deriveKey(SALT, SALT, 32));
                assertEquals(1, rt.pepperMemoryStats().budgetRejections());
                assertEquals(1, rt.derivedKeyMemoryStats().budgetRejections());
                assertEquals(1, rt.temporaryMemoryStats().budgetRejections());
                assertEquals(3, rt.sensitiveMemoryStats().budgetRejections());
                assertEquals(1, attempts(rt.sensitiveMemoryStats()));
                assertEquals(PAGE, rt.sensitiveMemoryStats().reservedMemory().toBytes());
            }
            assertEquals(32, engine.deriveKey(SALT, SALT, 32).length);
            assertEquals(0, rt.sensitiveMemoryStats().reservedMemory().toBytes());
        }
    }

    @Test
    void pageCreditsCannotBeSpentTwiceAcrossThreads() throws Exception {
        var page = MemorySize.ofBytes(PAGE);
        checkConcurrentCredits(protectedRuntime().sensitiveMemoryBudget(page), false);
        checkConcurrentCredits(protectedRuntime().sensitiveMemoryBudget(MemorySize.UNLIMITED)
                .pepperMemoryBudget(page), true);
    }
}
