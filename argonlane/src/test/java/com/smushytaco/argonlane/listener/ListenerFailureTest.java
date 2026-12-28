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

package com.smushytaco.argonlane.listener;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.report.RejectionReport;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Checks that reporting failures belong to one dispatch, even with shared listener exceptions. */
@NullMarked
@Timeout(30)
class ListenerFailureTest {
    private static final OperationReport REPORT =
            new OperationReport(true, MemorySize.ofBytes(8192), MemorySize.ZERO, Duration.ZERO, Duration.ZERO, Duration.ZERO, Duration.ZERO);

    private static Argon2Listener throwing(RuntimeException error) {
        return new Argon2Listener() {
            @Override public void onCompleted(OperationReport report) { throw error; }
            @Override public void onRejected(RejectionReport report) { throw error; }
        };
    }

    @Test
    void singleFailureIsRethrownAfterRemainingListenersRun() {
        var error = new IllegalStateException();
        var calls = new AtomicInteger();
        var composite = Argon2Listener.combine(throwing(error), new Argon2Listener() {
            @Override public void onCompleted(OperationReport report) { calls.incrementAndGet(); }
        });
        assertSame(error, assertThrows(IllegalStateException.class, () -> composite.onCompleted(REPORT)));
        assertEquals(1, calls.get());
    }

    @Test
    void concurrentDispatchesHaveIndependentFailuresAndPreserveOrder() throws Exception {
        var first = new IllegalStateException();
        var prior = new IllegalArgumentException();
        first.addSuppressed(prior);
        var second = new RuntimeException();
        var composite = Argon2Listener.combine(throwing(first), throwing(second), throwing(first));
        try (var executor = Executors.newFixedThreadPool(4)) {
            var results = new ArrayList<Future<RuntimeException>>();
            for (int i = 0; i < 100; i++) {
                results.add(executor.submit(() ->
                        assertThrows(RuntimeException.class, () -> composite.onCompleted(REPORT))));
            }
            var seen = Collections.newSetFromMap(new IdentityHashMap<RuntimeException, Boolean>());
            for (var result : results) {
                var aggregate = result.get(5, TimeUnit.SECONDS);
                assertTrue(seen.add(aggregate));
                assertSame(first, aggregate.getCause());
                assertArrayEquals(new Throwable[] {second, first}, aggregate.getSuppressed());
            }
        }
        assertArrayEquals(new Throwable[] {prior}, first.getSuppressed());
        assertEquals(0, second.getSuppressed().length);
    }

    @Test
    void runtimePreservesOperationResultsAndAttachesOnlyTheCurrentRejectionFailures() {
        var first = new IllegalStateException();
        var second = new IllegalArgumentException();
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).listener(throwing(first)).build();
                var _ = runtime.addListener(throwing(second))) {
            var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).iterations(1).build();
            var oversized = Argon2Parameters.builder().memory(MemorySize.ofMiB(2)).build();
            for (int i = 0; i < 10; i++) {
                engine.deriveKey(new byte[1], new byte[16], 32);
                var rejection = assertThrows(ResourceLimitException.class,
                        () -> runtime.allocateWorkspace(oversized));
                assertEquals(FailureReason.BUDGET_EXCEEDED, rejection.reason());
                assertEquals(1, rejection.getSuppressed().length);
                var aggregate = rejection.getSuppressed()[0];
                assertSame(first, aggregate.getCause());
                assertArrayEquals(new Throwable[] {second}, aggregate.getSuppressed());
            }
            assertEquals(10, runtime.statistics().completedOperations());
            assertEquals(10, runtime.statistics().rejectedOperations());
            assertEquals(0, first.getSuppressed().length);
            assertEquals(0, second.getSuppressed().length);
        }
    }
}
