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

import com.smushytaco.argonlane.config.WorkerScheduling;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.Collections;
import java.util.List;
import java.util.concurrent.*;

import static org.junit.jupiter.api.Assertions.*;

/** Checks worker leasing and scheduling after configuration changes. */
@NullMarked
@Timeout(20)
class WorkerSchedulingTest {
    private static final byte[] INPUT = {1, 2, 3};

    /** Hold all admissions at once to verify distinct group ownership and failure recovery. */
    @ParameterizedTest
    @CsvSource({"4,2", "8,4"})
    @SuppressWarnings({"ExtractMethodRecommender", "resource"})
    void schedulingModesLeaseTheExpectedPoolsAndRecoverAfterFailure(int workerCount, int slots) throws Exception {
        assertEquals(WorkerScheduling.SHARED, Argon2Runtime.shared().workerScheduling());
        for (int workers : new int[] {1, 3}) {
            var invalid = Argon2Runtime.builder().workerThreads(workers).maxConcurrentOperations(2)
                    .workerScheduling(WorkerScheduling.ISOLATED);
            assertThrows(IllegalArgumentException.class, invalid::build);
        }
        var salt = new byte[16];
        var reference = Argon2.builder().memory(MemorySize.ofKiB(64)).build().deriveKey(INPUT, salt, 32);
        for (var mode : WorkerScheduling.values()) {
            try (var rt = Argon2Runtime.builder().workerThreads(workerCount).sustainedLoad()
                        .workerScheduling(mode).build();
                    var copy = rt.toBuilder().build();
                    var executor = Executors.newVirtualThreadPerTaskExecutor()) {
                assertEquals(mode, copy.workerScheduling());
                assertThrows(IllegalStateException.class, () -> rt.execute(1, _ -> {
                    throw new IllegalStateException("Synthetic failure");
                }));
                assertEquals(slots, rt.maxConcurrentOperations());
                var handles = ConcurrentHashMap.<Long>newKeySet();
                var entered = new CountDownLatch(slots);
                Runnable task = () -> rt.execute(1, handle -> {
                    handles.add(handle.address());
                    entered.countDown();
                    try {
                        assertTrue(entered.await(5, TimeUnit.SECONDS));
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        throw new AssertionError(interrupted);
                    }
                });
                var leases = executor.invokeAll(Collections.nCopies(slots, Executors.callable(task)));
                for (var result : leases) result.get();
                assertEquals(mode == WorkerScheduling.ISOLATED ? slots : 1, handles.size());
                var engine = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(64)).build();
                Callable<byte[]> derive = () -> engine.deriveKey(INPUT, salt, 32);
                for (var result : executor.invokeAll(Collections.nCopies(8, derive)))
                    assertArrayEquals(reference, result.get());
                assertEquals(0, rt.statistics().activeOperations());
            }
        }
    }

    /** Sizing follows the final worker count in either order, even after copying a preset. */
    @Test
    void automaticWorkerGroupsFollowTheFinalWorkerCount() {
        try (var before = Argon2Runtime.builder().workerThreads(6).sustainedLoad().build();
                var after = Argon2Runtime.builder().sustainedLoad().workerThreads(6).build();
                var resized = after.toBuilder().workerThreads(8).build()) {
            for (var runtime : List.of(before, after)) {
                assertEquals(6, runtime.workerThreads());
                assertEquals(2, runtime.maxConcurrentOperations());
                assertEquals(2, runtime.maxCachedWorkspaces());
                assertEquals(WorkerScheduling.ISOLATED, runtime.workerScheduling());
            }
            assertEquals(4, resized.maxConcurrentOperations());
            assertEquals(4, resized.maxCachedWorkspaces());
        }
    }

    /** Explicit choices survive preset selection and copying, including values equal to defaults. */
    @Test
    void explicitSchedulingAndSlotsSurviveRepeatedPresets() {
        try (var before = Argon2Runtime.builder().maxConcurrentOperations(2).workerScheduling(WorkerScheduling.SHARED)
                .sustainedLoad().workerThreads(8).build();
                var after = Argon2Runtime.builder().sustainedLoad().workerThreads(8)
                        .maxConcurrentOperations(2).workerScheduling(WorkerScheduling.SHARED).build();
                var copy = before.toBuilder().workerThreads(3).sustainedLoad().build()) {
            for (var runtime : List.of(before, after, copy)) {
                assertEquals(WorkerScheduling.SHARED, runtime.workerScheduling());
                assertEquals(2, runtime.maxConcurrentOperations());
                assertEquals(2, runtime.maxCachedWorkspaces());
            }
        }
        var inconsistent = Argon2Runtime.builder().maxConcurrentOperations(4).sustainedLoad().workerThreads(6);
        assertThrows(IllegalArgumentException.class, inconsistent::build);
    }
}
