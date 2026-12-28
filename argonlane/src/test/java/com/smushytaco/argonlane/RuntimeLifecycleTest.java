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
import com.smushytaco.argonlane.exception.AdmissionTimeoutException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.report.RejectionReport;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Objects;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static com.smushytaco.argonlane.RuntimeAwait.awaitQueue;
import static org.junit.jupiter.api.Assertions.*;

/** Checks admission, interruption and shutdown while work or a secret is borrowed. */
@NullMarked
@Timeout(30)
class RuntimeLifecycleTest {
    private static final byte[] SALT = new byte[16];
    private static final byte[] PASSWORD = {0, 1, -1};

    @Test
    void capacityAndInterruption() {
        try (var rt =
                Argon2Runtime.builder()
                        .maxConcurrentOperations(1)
                        .workspaceMemoryBudget(MemorySize.ofMiB(1))
                        .maxQueuedOperations(1)
                        .admissionTimeout(Duration.ZERO)
                        .build()) {
            var engine = Argon2.builder().memory(MemorySize.ofMiB(2)).runtime(rt).build();
            var rejected =
                    assertThrows(
                            ResourceLimitException.class,
                            () -> engine.deriveKey(PASSWORD, SALT, 32));
            assertEquals(FailureReason.BUDGET_EXCEEDED, rejected.reason());
            rt.execute(
                    1,
                    _ ->
                            assertThrows(
                                    AdmissionTimeoutException.class,
                                    () -> rt.execute(1, _ -> fail())));
            Thread.currentThread().interrupt();
            try {
                var interrupted =
                        assertThrows(
                                ResourceLimitException.class, () -> rt.execute(1, _ -> fail()));
                assertEquals(FailureReason.INTERRUPTED, interrupted.reason());
            } finally {
                assertTrue(Thread.interrupted());
            }
            assertEquals(3, rt.statistics().rejectedOperations());
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
        }
    }

    @Test
    void closeRejectsNewWorkAndWaitsForTheActiveLease() throws Exception {
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        try (var rt =
                        Argon2Runtime.builder()
                                .maxConcurrentOperations(1)
                                .maxQueuedOperations(0)
                                .build();
                var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var active =
                    executor.submit(
                            () ->
                                    rt.execute(
                                            1024,
                                            pool -> {
                                                entered.countDown();
                                                try {
                                                    assertTrue(release.await(12, TimeUnit.SECONDS));
                                                } catch (InterruptedException e) {
                                                    Thread.currentThread().interrupt();
                                                    throw new AssertionError(e);
                                                }
                                                assertNotEquals(0, pool.address());
                                            }));
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS));
                var full =
                        assertThrows(
                                ResourceLimitException.class, () -> rt.execute(1, _ -> fail()));
                assertEquals(FailureReason.QUEUE_FULL, full.reason());
                var started = new CountDownLatch(1);
                var closing =
                        executor.submit(
                                () -> {
                                    synchronized (rt) {
                                        started.countDown();
                                        rt.close();
                                    }
                                });
                assertTrue(started.await(5, TimeUnit.SECONDS));
                // Admission can reacquire the monitor only after close starts waiting.
                assertThrows(IllegalStateException.class, () -> rt.execute(1, _ -> fail()));
                var second = executor.submit(rt::close);
                assertFalse(closing.isDone());
                release.countDown();
                closing.get(5, TimeUnit.SECONDS);
                second.get(5, TimeUnit.SECONDS);
                active.get();
                assertEquals(0, rt.statistics().chargedMemory().toBytes());
            } finally {
                release.countDown();
            }
        }
    }

    @Test
    void sharedPoolAndClose() throws Exception {
        var calls = new AtomicInteger();
        var ref = new AtomicReference<@Nullable Argon2Runtime>();
        var rt =
                Argon2Runtime.builder()
                        .maxQueuedOperations(64)
                        .admissionTimeout(Duration.ofSeconds(8))
                        .listener(
                                new Argon2Listener() {
                                    @Override
                                    public void onCompleted(OperationReport report) {
                                        if (calls.incrementAndGet() == 1) {
                                            var runtime = ref.get();
                                            assertNotNull(runtime, "Runtime must be set before the first callback");
                                            runtime.execute(1, _ -> {});
                                        }
                                        throw new IllegalStateException("observer");
                                    }
                                })
                        .build();
        ref.set(rt);
        var engine = Argon2.builder().memory(MemorySize.ofKiB(128)).runtime(rt).build();
        try (rt;
                var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var futures = new ArrayList<Future<byte[]>>();
            for (int i = 0; i < 32; i++)
                futures.add(executor.submit(() -> engine.deriveKey(PASSWORD, SALT, 32)));
            var expected = futures.getFirst().get();
            for (var future : futures) assertArrayEquals(expected, future.get());
            assertEquals(32, calls.get());
            assertEquals(33, rt.statistics().completedOperations());
        }
        assertThrows(IllegalStateException.class, () -> engine.deriveKey(PASSWORD, SALT, 32));
    }

    /** Successful, canceled and timed-out admissions must never pass a signal to another caller. */
    @Test
    void recycledWaitersRecheckChargeAndDiscardCancelledSignals() throws Exception {
        var params = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).build();
        try (var rt = Argon2Runtime.builder().maxConcurrentOperations(1).maxQueuedOperations(1)
                .workspaceMemoryBudget(MemorySize.ofKiB(65)).admissionTimeout(Duration.ofSeconds(1)).build();
                var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var successes = new AtomicInteger();
            for (int iteration = 0; iteration < 8; iteration++) {
                var caller = new AtomicReference<@Nullable Thread>();
                long charge = iteration % 2 == 0 ? 32768 : 65536;
                Future<?> pending;
                try (var held = rt.allocateWorkspace(params)) {
                    assertFalse(held.isClosed());
                    pending = executor.submit(() -> {
                        caller.set(Thread.currentThread());
                        rt.execute(charge, _ -> {
                            assertEquals(charge, rt.statistics().chargedMemory().toBytes());
                            successes.incrementAndGet();
                        });
                    });
                    awaitQueue(rt, 1, pending);
                    assertFalse(pending.isDone());
                    if (iteration == 2 || iteration == 5) {
                        if (iteration == 2) Objects.requireNonNull(caller.get()).interrupt();
                        var failure = assertThrows(ExecutionException.class, () -> pending.get(5, TimeUnit.SECONDS));
                        if (iteration == 2) {
                            var rejection = assertInstanceOf(ResourceLimitException.class, failure.getCause());
                            assertEquals(FailureReason.INTERRUPTED, rejection.reason());
                        } else assertInstanceOf(AdmissionTimeoutException.class, failure.getCause());
                        assertEquals(0, rt.statistics().queuedOperations());
                        continue;
                    }
                }
                pending.get(5, TimeUnit.SECONDS);
                assertEquals(0, rt.statistics().queuedOperations());
                assertTrue(rt.statistics().chargedMemory().isZero());
            }
            assertEquals(6, successes.get());
        }
    }

    @Test
    void capacityReleasedAfterDeadlineCannotAdmitAnExpiredWaiter() throws Exception {
        var timeout = Duration.ofMillis(250);
        var refusals = new ConcurrentLinkedQueue<RejectionReport>();
        var listener = new Argon2Listener() {
            @Override public void onRejected(RejectionReport report) { refusals.add(report); }
        };
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).admissionTimeout(timeout)
                .listener(listener).build();
                var executor = Executors.newSingleThreadExecutor();
                var held = runtime.allocateWorkspace(Argon2Parameters.builder().memory(MemorySize.ofKiB(1008)).build())) {
            var entered = new AtomicBoolean();
            var pending = executor.submit(() -> runtime.execute(32768, _ -> entered.set(true)));
            // Keep the monitor until after expiry so the waiter sees free capacity on its first recheck.
            synchronized (runtime) {
                while (runtime.statistics().queuedOperations() == 0 && !pending.isDone()) runtime.wait(1);
                assertEquals(1, runtime.statistics().queuedOperations());
                var delay = new CountDownLatch(1);
                assertFalse(delay.await(timeout.toNanos(), TimeUnit.NANOSECONDS));
                held.close();
            }
            var failure = assertThrows(ExecutionException.class, () -> pending.get(5, TimeUnit.SECONDS));
            assertInstanceOf(AdmissionTimeoutException.class, failure.getCause());
            assertFalse(entered.get());
            assertEquals(1, refusals.size());
            assertEquals(FailureReason.TIMEOUT, refusals.element().reason());
            assertTrue(refusals.element().queueTime().isPositive());
            assertTrue(refusals.element().admissionTime().compareTo(refusals.element().queueTime()) >= 0);
            assertEquals(0, runtime.statistics().queuedOperations());
            assertEquals(0, runtime.statistics().chargedMemory().toBytes());
            runtime.execute(32768, _ -> entered.set(true));
            assertTrue(entered.get());
        }
    }

    /** Closing a secret from its own callback must fail without blocking. */
    @Test
    void secretCannotCloseDuringUse() {
        try (var secret = Secret.copyOf(PASSWORD)) {
            secret.use(_ -> assertThrows(IllegalStateException.class, secret::close));
        }
    }
}
