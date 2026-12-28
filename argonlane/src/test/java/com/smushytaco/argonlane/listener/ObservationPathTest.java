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
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.OperationReport;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Checks report dispatch across transitions to and from an unobserved runtime. */
@NullMarked
@Timeout(30)
class ObservationPathTest {
    private static void derive(Argon2 engine) {
        engine.deriveKey(new byte[]{1}, new byte[16], 32);
    }

    private static Argon2 small(Argon2Runtime runtime) {
        return Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).iterations(1).parallelism(1).build();
    }

    @Test
    void attachmentAndRemovalPreserveAccountingAndSuppressNestedDispatch() {
        try (var rt = Argon2Runtime.builder().workerThreads(1).workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var engine = small(rt);
            var large = engine.toBuilder().memory(MemorySize.ofMiB(2)).build();
            var calls = new ArrayList<String>();
            derive(engine);
            assertThrows(ResourceLimitException.class, () -> derive(large));
            var first = rt.addListener(new Argon2Listener() {
                @Override public void onCompleted(OperationReport report) {
                    assertTrue(report.success());
                    calls.add("first");
                    if (calls.size() == 1) derive(engine);
                }
            });
            derive(engine);
            var second = rt.addListener(new Argon2Listener() {
                @Override public void onCompleted(OperationReport report) { calls.add("second"); }
            });
            derive(engine);
            first.close();
            derive(engine);
            second.close();
            derive(engine);
            assertEquals(List.of("first", "first", "second", "second"), calls);
            assertEquals(6, rt.statistics().completedOperations());
            assertEquals(1, rt.statistics().rejectedOperations());
        }
    }

    @Test
    void concurrentDetachKeepsTheInFlightSnapshotAndConfiguredListener() throws Exception {
        var entered = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        var configured = new AtomicInteger();
        var detached = new AtomicInteger();
        var replacement = new AtomicInteger();
        var listener = new Argon2Listener() {
            @Override public void onCompleted(OperationReport report) {
                if (configured.incrementAndGet() != 1) return;
                entered.countDown();
                try {
                    assertTrue(resume.await(10, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(e);
                }
            }
        };
        try (var rt = Argon2Runtime.builder().workerThreads(1).listener(listener).build();
                var pool = Executors.newSingleThreadExecutor()) {
            var engine = small(rt);
            var registration = rt.addListener(new Argon2Listener() {
                @Override public void onCompleted(OperationReport report) { detached.incrementAndGet(); }
            });
            var task = pool.submit(() -> derive(engine));
            Argon2Runtime.Registration next;
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS));
                registration.close();
                next = rt.addListener(new Argon2Listener() {
                    @Override public void onCompleted(OperationReport report) { replacement.incrementAndGet(); }
                });
            } finally {
                resume.countDown();
            }
            task.get(5, TimeUnit.SECONDS);
            assertEquals(1, detached.get());
            assertEquals(0, replacement.get());
            derive(engine);
            next.close();
            derive(engine);
            assertEquals(1, detached.get());
            assertEquals(1, replacement.get());
            assertEquals(3, configured.get());
        }
    }
}
