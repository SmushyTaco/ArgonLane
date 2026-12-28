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

import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;

import static com.smushytaco.argonlane.WorkspaceCacheFixture.derive;
import static com.smushytaco.argonlane.WorkspaceCacheFixture.engine;
import static com.smushytaco.argonlane.memory.Automatic.AUTOMATIC;
import static org.junit.jupiter.api.Assertions.*;

/** Checks independent cache ceilings, alignment charges and preset overrides. */
@NullMarked
@Timeout(25)
class WorkspaceLimitsTest {
    @Test
    void automaticResolutionFollowsCopiesAndUnlimitedCacheStillObeysWorkspaceCeiling() {
        try (var rt = Argon2Runtime.builder().workerThreads(1).sustainedLoad()
                .workspaceMemoryBudget(MemorySize.ofMiB(1)).maxCachedMemory(MemorySize.UNLIMITED)
                .maxCachedWorkspaces(3).build();
                var copy = rt.toBuilder().workspaceMemoryBudget(MemorySize.UNLIMITED)
                        .maxCachedMemory(MemorySize.AUTOMATIC).build();
                var reset = copy.toBuilder().workspaceMemoryBudget(MemorySize.AUTOMATIC)
                        .sustainedLoad(false).build()) {
            assertSame(MemorySize.UNLIMITED, rt.maxCachedMemory());
            derive(engine(rt));
            derive(engine(rt).toBuilder().memory(MemorySize.ofKiB(512)).build());
            assertEquals(1, rt.workspaceCacheStats().idleWorkspaces());
            assertEquals(1, rt.workspaceCacheStats().evictions());
            assertTrue(rt.statistics().chargedMemory().toBytes() <= 1L << 20);
            assertTrue(copy.workspaceMemoryBudget().isUnlimited());
            assertSame(MemorySize.UNLIMITED, copy.workspaceMemoryBudget());
            assertSame(MemorySize.AUTOMATIC, copy.maxCachedMemorySetting());
            assertSame(MemorySize.UNLIMITED, copy.maxCachedMemory());
            assertEquals(3, copy.maxCachedWorkspaces());
            derive(engine(copy));
            derive(engine(copy).toBuilder().memory(MemorySize.ofKiB(512)).build());
            assertEquals(2, copy.workspaceCacheStats().idleWorkspaces());
            assertEquals(copy.statistics().chargedMemory(), copy.workspaceCacheStats().chargedMemory());
            assertTrue(copy.statistics().chargedMemory().toBytes() > 1L << 20);
            assertSame(MemorySize.AUTOMATIC, reset.workspaceMemoryBudgetSetting());
            assertEquals(Argon2Runtime.defaultWorkspaceMemoryBudget(MemoryLock.OFF), reset.workspaceMemoryBudget());
            assertEquals(Argon2Runtime.defaultMaxCachedMemory(MemoryLock.OFF), reset.maxCachedMemory());
        }
    }

    @Test
    void unlimitedByteCeilingsPreserveEntryLimitsAndFiniteMaxIsDistinct() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).workspacePooling(true)
                .workspaceMemoryBudget(MemorySize.UNLIMITED).maxCachedMemory(MemorySize.UNLIMITED)
                .maxCachedWorkspaces(1).build();
                var max = runtime.toBuilder().workspaceMemoryBudget(MemorySize.MAX)
                        .maxCachedMemory(MemorySize.ofKiB(1)).build()) {
            derive(engine(runtime));
            derive(engine(runtime).toBuilder().memory(MemorySize.ofKiB(512)).build());
            assertEquals(1, runtime.workspaceCacheStats().idleWorkspaces());
            assertEquals(1, runtime.workspaceCacheStats().evictions());
            assertEquals(MemorySize.MAX, max.workspaceMemoryBudget());
            derive(engine(max));
            assertEquals(0, max.workspaceCacheStats().idleWorkspaces());
        }
    }

    /** Automatic limits follow the final lock policy, including when copying or resetting a builder. */
    @Test
    void automaticLimitsIncludeTheSelectedAlignment() {
        var params = Argon2Parameters.builder().build();
        var unlocked = MemorySize.ofBytes(67_108_927L);
        for (var lock : MemoryLock.values()) {
            var charge = lock == MemoryLock.OFF ? unlocked : MemorySize.ofBytes(67_174_399L);
            assertEquals(charge, Argon2Runtime.workspaceCharge(params, lock));
            assertEquals(charge.multipliedBy(2), Argon2Runtime.defaultMaxCachedMemory(lock));
            assertEquals(charge.multipliedBy(4), Argon2Runtime.sustainedLoadWorkspaceMemoryBudget(lock));
            try (var ordinary = Argon2Runtime.builder().workspaceMemoryLock(lock).build();
                 var sustained = ordinary.toBuilder().sustainedLoad().build();
                 var explicit = sustained.toBuilder().workspaceMemoryBudget(unlocked.multipliedBy(4))
                         .maxCachedMemory(unlocked.multipliedBy(2)).build();
                 var reset = explicit.toBuilder().workspaceMemoryBudget(MemorySize.AUTOMATIC)
                         .maxCachedWorkspaces(AUTOMATIC).maxCachedMemory(AUTOMATIC).build();
                 var changed = reset.toBuilder().workspaceMemoryLock(MemoryLock.OFF).build()) {
                assertEquals(charge, ordinary.workspaceCharge(params));
                assertEquals(Argon2Runtime.defaultWorkspaceMemoryBudget(lock), ordinary.workspaceMemoryBudget());
                assertEquals(MemorySize.ofBytes(lock == MemoryLock.OFF ? 268_435_582L : 268_566_526L), ordinary.workspaceMemoryBudget());
                assertEquals(charge.multipliedBy(2), ordinary.maxCachedMemory());
                assertEquals(charge.multipliedBy(4), sustained.workspaceMemoryBudget());
                assertEquals(sustained.workspaceMemoryBudget(), sustained.maxCachedMemory());
                assertEquals(unlocked.multipliedBy(4), explicit.workspaceMemoryBudget());
                assertEquals(unlocked.multipliedBy(2), explicit.maxCachedMemory());
                assertEquals(sustained.workspaceMemoryBudget(), reset.workspaceMemoryBudget());
                assertEquals(sustained.maxCachedMemory(), reset.maxCachedMemory());
                assertEquals(unlocked.multipliedBy(4), changed.workspaceMemoryBudget());
                assertEquals(changed.workspaceMemoryBudget(), changed.maxCachedMemory());
            }
        }
    }

    @Test
    void automaticCacheFollowsFinalSettingsEvenAfterCopying() {
        try (var ordinary = Argon2Runtime.builder().build();
                var sustained = ordinary.toBuilder().workerThreads(8).sustainedLoad().build();
                var resized = sustained.toBuilder().maxConcurrentOperations(2).workspaceMemoryBudget(MemorySize.ofMiB(33)).build()) {
            assertEquals(MemorySize.ofBytes(268_435_582L), ordinary.workspaceMemoryBudget());
            assertEquals(MemorySize.ofBytes(268_435_708L), sustained.workspaceMemoryBudget());
            var parameters = Argon2.builder().runtime(sustained).build().parameters();
            long charge = sustained.workspaceCharge(parameters).toBytes();
            assertTrue(ordinary.maxConcurrentOperations() * charge <= ((MemorySize) ordinary.workspaceMemoryBudget()).toBytes());
            assertTrue(4 * charge > ((MemorySize) ordinary.workspaceMemoryBudget()).toBytes());
            assertEquals(MemorySize.ofBytes(4 * charge), sustained.workspaceMemoryBudget());
            assertFalse(ordinary.workspacePooling());
            assertEquals(2, ordinary.maxCachedWorkspaces());
            assertEquals(MemorySize.ofBytes(134_217_854L), ordinary.maxCachedMemory());
            assertEquals(MemorySize.ofBytes(2 * charge), ordinary.maxCachedMemory());
            assertEquals(Duration.ofSeconds(60), sustained.workspaceIdleTimeout());
            assertTrue(sustained.workspacePooling());
            assertEquals(4, sustained.maxCachedWorkspaces());
            assertEquals(sustained.workspaceMemoryBudget(), sustained.maxCachedMemory());
            assertEquals(2, resized.maxCachedWorkspaces());
            assertEquals(MemorySize.ofMiB(33), resized.maxCachedMemory());
            assertEquals(MemorySize.ofMiB(33), resized.workspaceMemoryBudget());
        }
    }

    /** Explicit caps remain exact through lock changes and resets restore the current automatic budget. */
    @Test
    void ordinaryBudgetTracksLockingOnlyWhenAutomatic() {
        try (var ordinary = Argon2Runtime.builder().build();
             var locked = ordinary.toBuilder().workspaceMemoryLock(MemoryLock.REQUIRED).build();
             var fixed = locked.toBuilder().workspaceMemoryBudget(MemorySize.ofMiB(256)).build();
             var restored = fixed.toBuilder().workspaceMemoryBudget(MemorySize.AUTOMATIC).build();
             var unlocked = restored.toBuilder().workspaceMemoryLock(MemoryLock.OFF).build()) {
            assertEquals(MemorySize.ofBytes(268_566_526L), locked.workspaceMemoryBudget());
            assertEquals(MemorySize.ofMiB(256), fixed.workspaceMemoryBudget());
            assertEquals(locked.workspaceMemoryBudget(), restored.workspaceMemoryBudget());
            assertEquals(ordinary.workspaceMemoryBudget(), unlocked.workspaceMemoryBudget());
            assertEquals(MemorySize.ofBytes(268_435_582L), unlocked.workspaceMemoryBudget());
        }
    }

    /** An explicit 256 MiB cap stays fixed when the sustained preset is selected. */
    @Test
    void explicitBudgetSurvivesPresetOrderAndCopies() {
        try (var before = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(256)).sustainedLoad().build();
                var after = Argon2Runtime.builder().sustainedLoad().workspaceMemoryBudget(MemorySize.ofMiB(256)).build();
                var copy = before.toBuilder().sustainedLoad().build()) {
            for (var runtime : List.of(before, after, copy)) {
                assertEquals(MemorySize.ofMiB(256), runtime.workspaceMemoryBudget());
                assertEquals(MemorySize.ofMiB(256), runtime.maxCachedMemory());
            }
        }
    }

    @Test
    void explicitPolicyWinsInEitherOrderAndNeverRaisesTheBudget() {
        var settings = Argon2Runtime.builder().workerThreads(4).workspaceMemoryBudget(MemorySize.ofMiB(1))
                .workspacePooling(false).maxCachedWorkspaces(7).maxCachedMemory(MemorySize.ofMiB(3))
                .workspaceIdleTimeout(Duration.ZERO).sustainedLoad();
        try (var off = settings.build();
                var on = off.toBuilder().sustainedLoad().workspacePooling(true).build()) {
            derive(engine(off));
            assertFalse(off.workspacePooling());
            assertEquals(0, off.workspaceCacheStats().idleWorkspaces());
            assertEquals(7, on.maxCachedWorkspaces());
            assertEquals(MemorySize.ofMiB(3), on.maxCachedMemory());
            assertEquals(Duration.ZERO, on.workspaceIdleTimeout());
            var big = engine(on);
            derive(big);
            derive(big);
            assertEquals(1, on.workspaceCacheStats().hits());
            derive(big.toBuilder().memory(MemorySize.ofKiB(512)).build());
            assertEquals(1, on.workspaceCacheStats().idleWorkspaces());
            assertEquals(1, on.workspaceCacheStats().evictions());
            assertTrue(on.statistics().chargedMemory().toBytes() <= ((MemorySize) on.workspaceMemoryBudget()).toBytes());
        }
    }

    /** Cache size resets preserve a custom expiry and leave the source runtime untouched. */
    @Test
    void resettingCapacityPreservesTheIdleTimeout() {
        var timeout = Duration.ofSeconds(17);
        try (var original = Argon2Runtime.builder().sustainedLoad()
                     .maxCachedWorkspaces(1).maxCachedMemory(MemorySize.ofMiB(1))
                     .workspaceIdleTimeout(timeout).build();
             var copy = original.toBuilder().maxCachedWorkspaces(AUTOMATIC)
                     .maxCachedMemory(AUTOMATIC).build()) {
            assertEquals(timeout, copy.workspaceIdleTimeout());
            assertEquals(1, original.maxCachedWorkspaces());
            assertEquals(MemorySize.ofMiB(1), original.maxCachedMemory());
            assertEquals(timeout, original.workspaceIdleTimeout());
            assertEquals(copy.maxConcurrentOperations(), copy.maxCachedWorkspaces());
            assertSame(MemorySize.AUTOMATIC, copy.maxCachedMemorySetting());
        }
    }
}
