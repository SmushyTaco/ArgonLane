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

package com.smushytaco.argonlane.memory;

import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.MemoryLockException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.internal.ffm.Native;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.platform.*;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

@NullMarked
class MemoryLockTest {
    private static final Argon2Parameters PROFILE = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).build();

    @Test
    void explicitProbesHonorAlignmentAndRefundTheBudget() {
        var charge = Argon2Runtime.workspaceCharge(PROFILE, MemoryLock.REQUIRED);
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(charge).build()) {
            assertFalse(runtime.adjustMemoryLockLimits());
            assertEquals(MemoryLockResult.NOT_REQUESTED, runtime.memoryLockAdjustment());
            var result = runtime.probeMemoryLock(PROFILE);
            assertNotEquals(MemoryLockStatus.NOT_REQUESTED, result.status());
            assertEquals(0, runtime.statistics().chargedMemory().toBytes());
            try (var memory = runtime.allocateWorkspace(PROFILE)) {
                assertEquals(MemoryLockResult.NOT_REQUESTED, memory.memoryLockResult());
                assertThrows(ResourceLimitException.class, () -> runtime.probeMemoryLock(PROFILE));
            }
            var tooLarge = MemorySize.ofBytes(PROFILE.workspaceSize().toBytes() + 1);
            var empty = MemorySize.ofBytes(0);
            var overflow = MemorySize.ofBytes(Long.MAX_VALUE);
            assertThrows(ResourceLimitException.class, () -> runtime.probeMemoryLock(tooLarge));
            assertThrows(IllegalArgumentException.class, () -> runtime.probeMemoryLock(empty));
            assertThrows(IllegalArgumentException.class, () -> runtime.probeMemoryLock(overflow));
            runtime.probeMemoryLock(PROFILE.workspaceSize());
            assertEquals(0, runtime.statistics().chargedMemory().toBytes());
        }
    }

    @Test
    void adjustmentIsOptInAndInertWithoutLocking() {
        var runtime = Argon2Runtime.builder().adjustMemoryLockLimits(true).build();
        try (runtime; var copy = runtime.toBuilder().build()) {
            assertTrue(copy.adjustMemoryLockLimits());
            assertEquals(MemoryLockResult.NOT_REQUESTED, copy.memoryLockAdjustment());
        }
        assertThrows(IllegalStateException.class, () -> runtime.probeMemoryLock(PROFILE));
    }

    @Test
    void bestEffortExposesTheRealOutcomeAndRequiredNeverAcceptsUnlockedStorage() {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryLock(MemoryLock.BEST_EFFORT).build();
                var memory = runtime.allocateWorkspace(PROFILE);
                var view = memory.view(PROFILE);
                var blocks = runtime.allocateBlocks(PROFILE)) {
            assertEquals(MemoryLockResult.NOT_REQUESTED, runtime.memoryLockAdjustment());
            assertEquals(memory.memoryLockResult(), view.memoryLockResult());
            assertEquals(memory.isLocked(), memory.memoryLockResult().succeeded());
            assertEquals(blocks.isLocked(), blocks.memoryLockResult().succeeded());
            assertNotEquals(MemoryLockStatus.NOT_REQUESTED, blocks.memoryLockResult().status());
        }
        try (var strict = Argon2Runtime.builder().workspaceMemoryLock(MemoryLock.REQUIRED).build()) {
            try (var memory = strict.allocateWorkspace(PROFILE)) {
                assertTrue(memory.isLocked());
            } catch (MemoryLockException failure) {
                assertEquals(FailureStage.ALLOCATE, failure.stage());
                assertFalse(failure.result().succeeded());
                assertNotEquals(MemoryLockStatus.NOT_REQUESTED, failure.result().status());
            }
            assertEquals(0, strict.statistics().chargedMemory().toBytes());
        }
    }

    /** Live lock state ends at close, while the original lock result remains observable. */
    @Test
    void closedBlocksRetainOnlyTheOriginalLockOutcome() {
        var blocks = Argon2Blocks.allocate(PROFILE, MemoryLock.BEST_EFFORT);
        MemoryLockResult original;
        try (blocks) {
            original = blocks.memoryLockResult();
            assertFalse(blocks.isClosed());
            assertEquals(original.succeeded(), blocks.isLocked());
        }
        assertTrue(blocks.isClosed());
        assertFalse(blocks.isLocked());
        assertEquals(original, blocks.memoryLockResult());
    }

    /** The native empty-region guard returns a deterministic failure before any OS call. */
    @Test
    void explicitUnlockPreservesTheNativeFailureAndCleanupStage() {
        var bridge = Native.get();
        var expected = bridge.lockResult(MemorySegment.NULL, false);
        assertEquals(MemoryLockStatus.FAILED, expected.status());
        var failure = assertThrows(MemoryLockException.class, () -> bridge.unlockOrThrow(MemorySegment.NULL));
        assertEquals(FailureStage.CLEANUP, failure.stage());
        assertEquals(expected, failure.result());
    }

    @Test
    void unixLimitsDistinguishFiniteBoundsFromUnlimited() {
        var zero = new MemoryLockLimits.Unix(MemorySize.ZERO, MemorySize.ZERO);
        assertFalse(zero.softLimit().isUnlimited());
        assertEquals(MemorySize.ZERO, zero.hardLimit());
        var mixed = new MemoryLockLimits.Unix(MemorySize.MAX, MemorySize.UNLIMITED);
        assertEquals(MemorySize.MAX, mixed.softLimit());
        assertSame(MemorySize.UNLIMITED, mixed.hardLimit());
        var unlimited = new MemoryLockLimits.Unix(MemorySize.UNLIMITED, MemorySize.UNLIMITED);
        assertTrue(unlimited.softLimit().isUnlimited());
        assertTrue(unlimited.hardLimit().isUnlimited());
    }

    @Test
    void limitsAndDiagnosticsRejectContradictoryStates() {
        var zero = MemorySize.ZERO;
        var one = MemorySize.ofBytes(1);
        var unlimited = MemorySize.UNLIMITED;
        assertThrows(IllegalArgumentException.class, () -> new MemoryLockLimits.Unix(unlimited, zero));
        assertThrows(IllegalArgumentException.class, () -> new MemoryLockLimits.Unix(one, zero));
        assertThrows(IllegalArgumentException.class, () -> new MemoryLockLimits.Windows(one, zero, true, true));
        var missing = Optional.<MemoryLockLimits>empty();
        var success = MemoryLockResult.SUCCESS;
        var absent = MemoryLockResult.NOT_REQUESTED;
        var limits = Optional.<MemoryLockLimits>of(new MemoryLockLimits.Unix(zero, unlimited));
        assertThrows(IllegalArgumentException.class, () -> new MemoryLockDiagnostics(zero, absent, success, missing));
        assertThrows(IllegalArgumentException.class, () -> new MemoryLockDiagnostics(one, absent, success, limits));
        assertThrows(IllegalArgumentException.class, () -> new MemoryLockDiagnostics(zero, success, success, limits));
    }

    @Test
    @SuppressWarnings("ThrowableNotThrown")
    void rejectsContradictoryResults() {
        assertThrows(IllegalArgumentException.class, () -> new MemoryLockResult(MemoryLockStatus.SUCCESS, 5));
        assertThrows(IllegalArgumentException.class, () -> new MemoryLockResult(MemoryLockStatus.FAILED, -1));
        assertThrows(IllegalArgumentException.class,
                () -> new MemoryLockException(FailureStage.ALLOCATE, MemoryLockResult.SUCCESS));
    }
}
