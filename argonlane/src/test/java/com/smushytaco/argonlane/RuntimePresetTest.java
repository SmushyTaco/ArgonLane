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
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.config.WorkerScheduling;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.FailureReason;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static com.smushytaco.argonlane.memory.Automatic.AUTOMATIC;
import static org.junit.jupiter.api.Assertions.*;

/** Checks sizing, overrides and resets across runtime presets. */
@NullMarked
@Timeout(20)
class RuntimePresetTest {
    private static final byte[] INPUT = {1, 2, 3};

    /** Hold one operation open while another requests the same workspace charge. */
    private static void checkSecondAdmission(Argon2Runtime runtime, long bytes, long charge, boolean fits)
            throws Exception {
        var started = new CountDownLatch(1);
        var release = new CompletableFuture<Boolean>();
        try (var executor = Executors.newSingleThreadExecutor()) {
            var first = executor.submit(() -> runtime.execute(bytes, charge, false, (_, _, _) -> {
                started.countDown();
                return release.join();
            }));
            try {
                assertTrue(started.await(5, TimeUnit.SECONDS));
                Runnable second = () -> runtime.execute(bytes, charge, false, (_, _, _) -> {
                    var stats = runtime.statistics();
                    assertEquals(2, stats.activeOperations());
                    assertEquals(runtime.workspaceMemoryBudget(), stats.chargedMemory());
                    return Boolean.TRUE;
                });
                if (fits) second.run();
                else assertEquals(FailureReason.QUEUE_FULL, assertThrows(ResourceLimitException.class, second::run).reason());
            } finally {
                release.complete(true);
            }
            assertTrue(first.get(5, TimeUnit.SECONDS));
            assertEquals(0, runtime.statistics().chargedMemory().toBytes());
        }
    }

    @Test
    void cacheCountAndByteCeilingResetIndependentlyAcrossCopies() {
        try (var base = Argon2Runtime.builder().workerThreads(6).sustainedLoad()
                .maxCachedWorkspaces(5).maxCachedMemory(MemorySize.ofMiB(7)).build();
                var count = base.toBuilder().maxCachedWorkspaces(AUTOMATIC).build();
                var bytes = base.toBuilder().maxCachedMemory(AUTOMATIC).build();
                var resized = count.toBuilder().workerThreads(8).build()) {
            assertSame(MemorySize.AUTOMATIC, AUTOMATIC);
            assertEquals(2, count.maxCachedWorkspaces());
            assertEquals(MemorySize.ofMiB(7), count.maxCachedMemory());
            assertEquals(5, bytes.maxCachedWorkspaces());
            assertEquals(bytes.workspaceMemoryBudget(), bytes.maxCachedMemory());
            assertSame(AUTOMATIC, bytes.maxCachedMemorySetting());
            assertEquals(4, resized.maxCachedWorkspaces());
            assertEquals(MemorySize.ofMiB(7), resized.maxCachedMemory());
            assertEquals(5, base.maxCachedWorkspaces());
        }
    }

    /** Exercise overlapping admission charges without allocating or locking hundreds of MiB in CI. */
    @Test
    void ordinaryBudgetFitsExactlyTwoCeilingVerifications() throws Exception {
        var parameters = Argon2Parameters.builder().memory(VerificationPolicy.defaults().maxMemory()).build();
        for (var lock : MemoryLock.values()) {
            try (var runtime = Argon2Runtime.builder().workspaceMemoryLock(lock).maxQueuedOperations(0).build();
                 var smaller = runtime.toBuilder().workspaceMemoryBudget(Argon2Runtime.defaultWorkspaceMemoryBudget(lock).minus(MemorySize.ofBytes(1))).build()) {
                long bytes = parameters.workspaceSize().toBytes();
                long charge = runtime.workspaceCharge(parameters).toBytes();
                assertEquals(MemorySize.ofBytes(2 * charge), runtime.workspaceMemoryBudget());
                checkSecondAdmission(runtime, bytes, charge, true);
                checkSecondAdmission(smaller, bytes, charge, false);
            }
        }
    }

    /** Explicit limits take precedence, including a deliberate choice of four workers. */
    @Test
    void sustainedSizingHonoursWorkersAndMemoryLimits() {
        int expected = Runtime.getRuntime().availableProcessors() >= 8 ? 8 : Argon2Runtime.defaultWorkerThreads();
        assertEquals(expected, Argon2Runtime.sustainedLoadWorkerThreads());
        assertEquals(2, Argon2Runtime.sustainedLoadSlots(6));
        assertEquals(4, Argon2Runtime.sustainedLoadSlots(8));
        assertEquals(4, Argon2Runtime.sustainedLoadSlots(12));
        try (var automatic = Argon2Runtime.builder().sustainedLoad().build();
                var explicit = Argon2Runtime.builder().workerThreads(8).workspaceMemoryBudget(MemorySize.ofMiB(2)).sustainedLoad().build();
                var override = explicit.toBuilder().sustainedLoad().maxConcurrentOperations(2).build()) {
            assertEquals(expected, automatic.workerThreads());
            assertEquals(Argon2Runtime.sustainedLoadSlots(expected), automatic.maxConcurrentOperations());
            assertEquals(Argon2Runtime.sustainedLoadWorkspaceMemoryBudget(MemoryLock.OFF), automatic.workspaceMemoryBudget());
            assertTrue(automatic.workspacePooling());
            assertEquals(4, explicit.maxConcurrentOperations());
            assertEquals(MemorySize.ofMiB(2), explicit.workspaceMemoryBudget());
            assertEquals(2, override.maxConcurrentOperations());
            var engine = Argon2.builder().runtime(explicit).memory(MemorySize.ofKiB(64)).parallelism(4).build();
            var expectedHash = engine.toBuilder().runtime(override).build().hash(INPUT, new byte[16]);
            for (int i = 0; i < 4; i++) assertEquals(expectedHash, engine.hash(INPUT, new byte[16]));
        }
    }

    @Test
    void sustainedLoadPreservesCostsAndSupportsSmallWorkerCounts() {
        assertThrows(IllegalArgumentException.class, () -> Argon2Runtime.sustainedLoadSlots(0));
        assertThrows(IllegalArgumentException.class, () -> Argon2Runtime.sustainedLoadSlots(1025));
        try (var shared = Argon2Runtime.builder().build()) {
            assertEquals(WorkerScheduling.SHARED, shared.workerScheduling());
            var engine = Argon2.builder().runtime(shared).memory(MemorySize.ofKiB(64)).parallelism(4).build();
            var salt = new byte[16];
            var expected = engine.hash(INPUT, salt);
            for (int workers = 1; workers <= 4; workers++) {
                try (var rt = Argon2Runtime.builder().workerThreads(workers).workspaceMemoryBudget(MemorySize.ofMiB(2))
                        .sustainedLoad().build()) {
                    assertEquals(WorkerScheduling.ISOLATED, rt.workerScheduling());
                    assertEquals(workers == 4 ? 2 : workers, rt.maxConcurrentOperations());
                    assertEquals(MemorySize.ofMiB(2), rt.workspaceMemoryBudget());
                    assertTrue(rt.workspacePooling());
                    assertEquals(expected, engine.toBuilder().runtime(rt).build().hash(INPUT, salt));
                }
            }
        }
    }

    @Test
    void resetsOnCopiesRestoreOrdinaryDefaultsWithoutChangingTheOriginal() {
        var timeout = Duration.ofSeconds(5);
        try (var original = Argon2Runtime.builder().workerThreads(6).workerScheduling(WorkerScheduling.ISOLATED)
                .maxConcurrentOperations(3).workspaceMemoryBudget(MemorySize.ofMiB(42)).workspacePooling(true).workspaceIdleTimeout(timeout)
                .maxCachedWorkspaces(1).maxCachedMemory(MemorySize.ofMiB(7)).build();
             var copy = original.toBuilder().workerThreads(AUTOMATIC).workerScheduling(AUTOMATIC)
                     .maxConcurrentOperations(AUTOMATIC).workspaceMemoryBudget(AUTOMATIC).workspacePooling(AUTOMATIC)
                     .maxCachedWorkspaces(AUTOMATIC).maxCachedMemory(AUTOMATIC).build()) {
            assertEquals(Argon2Runtime.defaultWorkerThreads(), copy.workerThreads());
            assertEquals(WorkerScheduling.SHARED, copy.workerScheduling());
            assertEquals(Argon2Runtime.DEFAULT_CONCURRENCY, copy.maxConcurrentOperations());
            assertEquals(Argon2Runtime.defaultWorkspaceMemoryBudget(MemoryLock.OFF), copy.workspaceMemoryBudget());
            assertFalse(copy.workspacePooling());
            assertEquals(Argon2Runtime.DEFAULT_MAX_CACHED_WORKSPACES, copy.maxCachedWorkspaces());
            assertEquals(Argon2Runtime.defaultMaxCachedMemory(MemoryLock.OFF), copy.maxCachedMemory());
            assertEquals(timeout, copy.workspaceIdleTimeout());
            assertEquals(6, original.workerThreads());
            assertEquals(3, original.maxConcurrentOperations());
            assertTrue(original.workspacePooling());
            assertEquals(MemorySize.ofMiB(7), original.maxCachedMemory());
        }
    }

    @Test
    void automaticLimitsFollowLaterOverridesAndTheFinalPreset() {
        var builder = Argon2Runtime.builder().workerThreads(6).maxConcurrentOperations(4)
                .workerScheduling(WorkerScheduling.SHARED).workspacePooling(false)
                .maxCachedWorkspaces(1).maxCachedMemory(MemorySize.ofMiB(11)).workspaceMemoryBudget(MemorySize.ofMiB(14))
                .maxConcurrentOperations(AUTOMATIC)
                .maxCachedWorkspaces(AUTOMATIC).maxCachedMemory(AUTOMATIC).workerScheduling(AUTOMATIC)
                .workspacePooling(AUTOMATIC).workspaceMemoryBudget(MemorySize.AUTOMATIC).sustainedLoad();
        try (var pool = builder.build();
             var copy = pool.toBuilder().workerThreads(8).workspaceMemoryBudget(MemorySize.ofMiB(300)).build();
             var explicit = copy.toBuilder().maxConcurrentOperations(AUTOMATIC).maxConcurrentOperations(2)
                     .maxCachedWorkspaces(1).workspacePooling(AUTOMATIC).workspacePooling(false).build()) {
            assertEquals(WorkerScheduling.ISOLATED, pool.workerScheduling());
            assertEquals(2, pool.maxConcurrentOperations());
            assertEquals(2, pool.maxCachedWorkspaces());
            assertEquals(pool.workspaceMemoryBudget(), pool.maxCachedMemory());
            assertTrue(pool.workspacePooling());
            assertEquals(4, copy.maxConcurrentOperations());
            assertEquals(4, copy.maxCachedWorkspaces());
            assertEquals(MemorySize.ofMiB(300), copy.maxCachedMemory());
            assertEquals(2, explicit.maxConcurrentOperations());
            assertEquals(1, explicit.maxCachedWorkspaces());
            assertFalse(explicit.workspacePooling());
        }
    }

    /** A copied runtime can return to ordinary defaults without modifying the original. */
    @Test
    void switchingPresetsResolvesOnlyAutomaticSettings() {
        try (var original = Argon2Runtime.builder().sustainedLoad().build();
             var ordinary = original.toBuilder().sustainedLoad(false).build();
             var restored = ordinary.toBuilder().sustainedLoad(true).build()) {
            assertEquals(Argon2Runtime.defaultWorkerThreads(), ordinary.workerThreads());
            assertEquals(WorkerScheduling.SHARED, ordinary.workerScheduling());
            assertEquals(Argon2Runtime.DEFAULT_CONCURRENCY, ordinary.maxConcurrentOperations());
            assertEquals(Argon2Runtime.defaultWorkspaceMemoryBudget(MemoryLock.OFF), ordinary.workspaceMemoryBudget());
            assertFalse(ordinary.workspacePooling());
            assertEquals(Argon2Runtime.DEFAULT_MAX_CACHED_WORKSPACES, ordinary.maxCachedWorkspaces());
            assertEquals(Argon2Runtime.defaultMaxCachedMemory(MemoryLock.OFF), ordinary.maxCachedMemory());
            for (var runtime : List.of(original, restored)) {
                assertEquals(WorkerScheduling.ISOLATED, runtime.workerScheduling());
                assertTrue(runtime.workspacePooling());
                assertEquals(Argon2Runtime.sustainedLoadWorkspaceMemoryBudget(MemoryLock.OFF), runtime.workspaceMemoryBudget());
            }
        }
    }

    /** Explicit values survive preset changes, even when equal to the previous preset defaults. */
    @Test
    void disablingSustainedLoadKeepsOverridesUntilReset() {
        try (var original = Argon2Runtime.builder().workerThreads(3).sustainedLoad()
                .workerScheduling(WorkerScheduling.ISOLATED).maxConcurrentOperations(3)
                .workspaceMemoryBudget(Argon2Runtime.sustainedLoadWorkspaceMemoryBudget(MemoryLock.OFF))
                .workspacePooling(true).maxCachedWorkspaces(3)
                .maxCachedMemory(MemorySize.ofMiB(7)).build();
             var copy = original.toBuilder().sustainedLoad(false).build();
             var reset = copy.toBuilder().workspaceMemoryBudget(MemorySize.AUTOMATIC)
                     .maxCachedWorkspaces(AUTOMATIC).maxCachedMemory(AUTOMATIC).build()) {
            assertEquals(3, copy.workerThreads());
            assertEquals(WorkerScheduling.ISOLATED, copy.workerScheduling());
            assertEquals(3, copy.maxConcurrentOperations());
            assertEquals(Argon2Runtime.sustainedLoadWorkspaceMemoryBudget(MemoryLock.OFF), copy.workspaceMemoryBudget());
            assertTrue(copy.workspacePooling());
            assertEquals(3, copy.maxCachedWorkspaces());
            assertEquals(MemorySize.ofMiB(7), copy.maxCachedMemory());
            assertEquals(Argon2Runtime.defaultWorkspaceMemoryBudget(MemoryLock.OFF), reset.workspaceMemoryBudget());
            assertEquals(Argon2Runtime.DEFAULT_MAX_CACHED_WORKSPACES, reset.maxCachedWorkspaces());
            assertEquals(Argon2Runtime.defaultMaxCachedMemory(MemoryLock.OFF), reset.maxCachedMemory());
        }
    }

    /** Invalid limits fail at the setter and do not overwrite the previous valid setting. */
    @Test
    void invalidRuntimeLimitsPreservePreviousSettings() {
        long maxMiB = Long.MAX_VALUE >>> 20;
        var maxWait = Duration.ofNanos(Long.MAX_VALUE);
        var builder = Argon2Runtime.builder().workerThreads(1).workspaceMemoryBudget(MemorySize.ofMiB(maxMiB))
                .maxCachedMemory(MemorySize.ofMiB(maxMiB)).admissionTimeout(maxWait).workspaceIdleTimeout(maxWait);
        var budget = assertThrows(IllegalArgumentException.class, () -> builder.workspaceMemoryBudget(MemorySize.ZERO));
        var cache = assertThrows(IllegalArgumentException.class, () -> builder.maxCachedMemory(MemorySize.ZERO));
        assertTrue(Objects.requireNonNull(budget.getMessage()).contains("workspaceMemoryBudget"));
        assertTrue(Objects.requireNonNull(cache.getMessage()).contains("maxCachedMemory"));
        for (var invalid : List.of(Duration.ofNanos(-1), maxWait.plusNanos(1), Duration.ofSeconds(Long.MAX_VALUE))) {
            var admission = assertThrows(IllegalArgumentException.class, () -> builder.admissionTimeout(invalid));
            var idle = assertThrows(IllegalArgumentException.class, () -> builder.workspaceIdleTimeout(invalid));
            assertTrue(Objects.requireNonNull(admission.getMessage()).contains("admissionTimeout"));
            assertTrue(Objects.requireNonNull(idle.getMessage()).contains("workspaceIdleTimeout"));
        }
        try (var upper = builder.build();
             var lower = builder.workspaceMemoryBudget(MemorySize.ofMiB(1)).maxCachedMemory(MemorySize.ofMiB(1))
                     .admissionTimeout(Duration.ZERO).workspaceIdleTimeout(Duration.ZERO).build()) {
            assertEquals(MemorySize.ofBytes(maxMiB << 20), upper.workspaceMemoryBudget());
            assertEquals(MemorySize.ofMiB(maxMiB), upper.maxCachedMemory());
            assertEquals(maxWait, upper.admissionTimeout());
            assertEquals(maxWait, upper.workspaceIdleTimeout());
            assertEquals(MemorySize.ofMiB(1), lower.workspaceMemoryBudget());
            assertEquals(MemorySize.ofMiB(1), lower.maxCachedMemory());
            assertEquals(Duration.ZERO, lower.admissionTimeout());
            assertEquals(Duration.ZERO, lower.workspaceIdleTimeout());
        }
    }
}
