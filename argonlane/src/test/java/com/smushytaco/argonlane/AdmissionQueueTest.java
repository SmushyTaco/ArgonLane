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
import com.smushytaco.argonlane.exception.PepperProviderException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.report.OperationReport;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static com.smushytaco.argonlane.RuntimeAwait.awaitClosed;
import static com.smushytaco.argonlane.RuntimeAwait.awaitQueue;
import static org.junit.jupiter.api.Assertions.*;

/** Checks weighted admission, queue ordering and shutdown. */
@NullMarked
@Timeout(20)
class AdmissionQueueTest {
    private static final byte[] INPUT = {1, 2, 3};

    @Test
    void timingSeparatesActualWaitsFromAdmissionAndRelease() throws Exception {
        var reports = new ConcurrentLinkedQueue<OperationReport>();
        var observer = new Argon2Listener() {
            @Override public void onCompleted(OperationReport report) { reports.add(report); }
        };
        try (var rt = Argon2Runtime.builder().listener(observer).workspaceMemoryBudget(MemorySize.ofMiB(1))
                .admissionTimeout(Duration.ofSeconds(6)).build();
                var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var profile = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(768)).build().parameters();
            Future<?> pending;
            try (var _ = rt.allocateWorkspace(profile)) {
                pending = executor.submit(() -> rt.execute(profile.workspaceSize().toBytes(), _ -> {}));
                awaitQueue(rt, 1);
            }
            pending.get(5, TimeUnit.SECONDS);
            var waited = reports.remove();
            assertTrue(waited.success());
            assertTrue(waited.queueTime().isPositive());
            assertTrue(waited.admissionTime().compareTo(waited.queueTime()) >= 0);
            assertEquals(waited.admissionTime().plus(waited.executionTime()).plus(waited.releaseTime()),
                    waited.totalTime());
            assertThrows(IllegalStateException.class, () -> rt.execute(1, _ -> {
                throw new IllegalStateException("Failed operation");
            }));
            var failed = reports.remove();
            assertFalse(failed.success());
            assertEquals(Duration.ZERO, failed.queueTime());
            assertEquals(waited.executionTime().plus(failed.executionTime()), rt.statistics().totalExecutionTime());
            assertTrue(reports.isEmpty());
        }
        var zero = Duration.ZERO;
        var nano = Duration.ofNanos(1);
        var negative = nano.negated();
        assertThrows(IllegalArgumentException.class, () -> new OperationReport(true, MemorySize.ZERO, MemorySize.ZERO, zero, nano, zero, zero));
        assertThrows(IllegalArgumentException.class, () -> new OperationReport(true, MemorySize.ZERO, MemorySize.ZERO, zero, zero, zero, negative));
    }

    @Test
    void reservedViewsCanFinishWhileTheHeadNeedsTheirMemory() throws Exception {
        try (var rt = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).admissionTimeout(Duration.ofSeconds(6)).build();
                var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var engine = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(768)).build();
            var small = engine.toBuilder().memory(MemorySize.ofKiB(512)).build();
            Future<String> pending;
            try (var held = rt.allocateWorkspace(engine.parameters())) {
                pending = executor.submit(() -> engine.hash(INPUT));
                awaitQueue(rt, 1);
                var profile = engine.parameters();
                try (var view = held.view(small.parameters())) {
                    assertThrows(IllegalArgumentException.class, () -> view.view(profile));
                    assertEquals(held.isLocked(), view.isLocked());
                    var out = new byte[32];
                    var salt = new byte[16];
                    var other = small.toBuilder().runtime(Argon2Runtime.shared()).build();
                    assertThrows(IllegalArgumentException.class, () -> other.deriveKeyInto(INPUT, salt, out, view));
                    small.deriveKeyInto(INPUT, salt, out, view);
                    assertArrayEquals(other.deriveKey(INPUT, salt, 32), out);
                }
                assertFalse(pending.isDone());
                assertEquals(held.allocationSize(), rt.statistics().chargedMemory());
                assertEquals(1, rt.statistics().queuedOperations());
            }
            assertTrue(engine.verify(INPUT, pending.get(3, TimeUnit.SECONDS)));
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
        }
    }

    @Test
    void queuedReservationsUseFreeSlotsInOrderWithoutAdmittingSmallerCharges() throws Exception {
        try (var rt = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).maxConcurrentOperations(1)
                .admissionTimeout(Duration.ofSeconds(8)).build();
                var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var order = new CopyOnWriteArrayList<Integer>();
            var jobs = new ArrayList<Future<?>>();
            try (var held = rt.allocateWorkspace(Argon2.builder().memory(MemorySize.ofKiB(768)).build().parameters())) {
                rt.execute(1, _ -> {
                    int[] charges = {1048576, 1, 0, 0};
                    for (int i = 0; i < charges.length; i++) {
                        int index = i;
                        jobs.add(executor.submit(() -> rt.execute(charges[index], _ -> order.add(index))));
                        awaitQueue(rt, i + 1);
                    }
                    assertFalse(held.isClosed());
                });
                jobs.get(3).get(3, TimeUnit.SECONDS);
                assertEquals(List.of(2, 3), order);
            }
            for (var job : jobs) job.get(3, TimeUnit.SECONDS);
            assertEquals(List.of(2, 3, 0, 1), order);
        }
    }

    @Test
    void sharedShutdownWaitsForActiveWorkAndAllowsFreshEngines() throws Exception {
        var rt = Argon2Runtime.shared();
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        rt.close();
        assertSame(rt, Argon2Runtime.shared());
        rt.openKey(() -> {
            assertThrows(IllegalStateException.class, Argon2Runtime::shutdownShared);
            return true;
        });
        assertSame(rt, Argon2Runtime.shared());
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var shutdowns = rt.execute(1, 1, false, (_, _, _) -> {
                var first = executor.submit(Argon2Runtime::shutdownShared);
                var second = executor.submit(Argon2Runtime::shutdownShared);
                awaitClosed(rt);
                assertFalse(first.isDone());
                assertFalse(second.isDone());
                return List.of(first, second);
            });
            for (var shutdown : shutdowns) shutdown.get(5, TimeUnit.SECONDS);
        }
        Argon2Runtime.shutdownShared();
        assertThrows(IllegalStateException.class, () -> engine.hash(INPUT));
        var fresh = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        assertNotSame(rt, fresh.runtime());
        assertTrue(fresh.verify(INPUT, fresh.hash(INPUT)));
    }

    @Test
    void smallerRequestsCannotPassAnOlderLargeRequest() throws Exception {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).maxConcurrentOperations(2)
                .admissionTimeout(Duration.ofSeconds(8)).build();
             var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var order = new CopyOnWriteArrayList<Integer>();
            var p = Argon2.builder().memory(MemorySize.ofKiB(512)).build().parameters();
            Future<?> first;
            Future<?> second;
            try (var held = runtime.allocateWorkspace(p)) {
                first = executor.submit(() -> runtime.execute(1048576, _ -> order.add(1)));
                awaitQueue(runtime, 1);
                second = executor.submit(() -> runtime.execute(1, _ -> order.add(2)));
                awaitQueue(runtime, 2);
                var small = Argon2.builder().memory(MemorySize.ofKiB(64)).build().parameters();
                assertEquals(FailureReason.RESERVATION_BLOCKED_BY_QUEUE,
                        assertThrows(ResourceLimitException.class, () -> runtime.allocateWorkspace(small)).reason());
                assertEquals(FailureReason.BUDGET_EXCEEDED,
                        assertThrows(ResourceLimitException.class, () -> runtime.allocateWorkspace(p)).reason());
                assertFalse(held.isClosed());
            }
            first.get();
            second.get();
            assertEquals(List.of(1, 2), order);
            assertEquals(0, runtime.statistics().queuedOperations());
        }
    }

    @Test
    void cancellingHeadWakesFollowerEvenWithoutARelease() throws Exception {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1))
                .admissionTimeout(Duration.ofSeconds(8)).build();
             var executor = Executors.newVirtualThreadPerTaskExecutor();
             var held = runtime.allocateWorkspace(Argon2.builder().memory(MemorySize.ofKiB(512)).build().parameters())) {
            var head = executor.submit(() -> runtime.execute(1048576, _ -> fail()));
            awaitQueue(runtime, 1);
            var next = executor.submit(() -> runtime.execute(1, _ -> assertFalse(held.isClosed())));
            awaitQueue(runtime, 2);
            assertTrue(head.cancel(true));
            next.get(5, TimeUnit.SECONDS);
            awaitQueue(runtime, 0);
        }
    }

    @Test
    void shutdownRejectsEveryQueuedWaiterAndLeavesCallerStorageAlive() {
        var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).admissionTimeout(Duration.ofSeconds(8)).build();
        var params = Argon2.builder().memory(MemorySize.ofKiB(768)).build().parameters();
        try (var executor = Executors.newVirtualThreadPerTaskExecutor();
                var held = runtime.allocateWorkspace(params)) {
            List<Future<?>> waiting = new ArrayList<>();
            try (runtime) {
                for (int i = 0; i < 3; i++)
                    waiting.add(executor.submit(() -> runtime.execute(1048576, _ -> fail())));
                awaitQueue(runtime, 3);
            }
            for (var request : waiting) {
                var failure = assertThrows(ExecutionException.class, () -> request.get(3, TimeUnit.SECONDS));
                assertInstanceOf(IllegalStateException.class, failure.getCause());
            }
            assertEquals(0, runtime.statistics().queuedOperations());
            assertFalse(held.isClosed());
        }
        assertEquals(0, runtime.statistics().chargedMemory().toBytes());
    }

    @Test
    void keySelectionIsBoundedAndKeyProviderCannotCloseItsOwnAdmission() throws Exception {
        try (var runtime = Argon2Runtime.builder().maxConcurrentOperations(1).build();
                var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var selectors = new AtomicInteger();
            var selected = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            var ring = new PepperKeyring() {
                @Override public KeyId currentKeyId() {
                    if (selectors.getAndIncrement() == 0) return KeyId.of(new byte[] {1});
                    selected.countDown();
                    try {
                        assertTrue(release.await(5, TimeUnit.SECONDS));
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        throw new AssertionError(interrupted);
                    }
                    return KeyId.of(new byte[] {1});
                }
                @Override public Optional<Secret> open(KeyId id) {
                    assertThrows(IllegalStateException.class, runtime::close);
                    return Optional.of(Secret.copyOf(INPUT));
                }
            };
            var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).keyring(ring).runtime(runtime).build();
            var source = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
            var stored = source.hashParsed(INPUT);
            var keyed = engine.hashParsed(INPUT);
            var migration = PasswordMigration.between(source, engine);
            var pending = executor.submit(() -> engine.hash(INPUT));
            try {
                assertTrue(selected.await(5, TimeUnit.SECONDS));
                var failure = assertThrows(ResourceLimitException.class, () -> engine.hash(INPUT));
                var busy = FailureReason.KEY_SELECTION_CAPACITY_EXCEEDED;
                assertEquals(busy, failure.reason());
                assertEquals(1, runtime.statistics().rejectedOperations());
                assertEquals(busy, migration.planRehash(stored).admissionFailure().orElseThrow());
                assertEquals(1, runtime.statistics().rejectedOperations());
                assertEquals(busy, migration.verifyAndMigrate(INPUT, stored).admissionFailure().orElseThrow());
                assertEquals(busy, engine.writeAfterAuthentication(INPUT).admissionFailure().orElseThrow());
                var assessment = assertThrows(ResourceLimitException.class, () -> engine.assessRehash(keyed));
                assertEquals(busy, assessment.reason());
                assertEquals(3, runtime.statistics().rejectedOperations());
                var authenticated = assertThrows(ResourceLimitException.class, () -> engine.verifyAndAssess(INPUT, keyed));
                assertEquals(busy, authenticated.reason());
                assertEquals(4, runtime.statistics().rejectedOperations());
            } finally {
                release.countDown();
            }
            assertTrue(engine.verify(INPUT, pending.get()));
            assertTrue(engine.verify(INPUT, engine.hash(INPUT)));
        }
    }

    @Test
    void saturatedReadsAndWritesNeverOpenKeysAndProviderFailuresReleaseAdmission() {
        try (var rt = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).maxQueuedOperations(0)
                .maxConcurrentOperations(1).workspacePooling(true).build()) {
            var calls = new AtomicInteger();
            var ring = new PepperKeyring() {
                @Override public KeyId currentKeyId() { return KeyId.of(new byte[] {1}); }
                @Override public Optional<Secret> open(KeyId id) {
                    assertEquals(1, rt.statistics().activeOperations());
                    if (calls.incrementAndGet() == 2) throw new IllegalStateException();
                    return Optional.of(Secret.copyOf(INPUT));
                }
            };
            var engine = Argon2.builder().runtime(rt).keyring(ring).memory(MemorySize.ofKiB(768)).build();
            var stored = engine.hash(INPUT);
            try (var held = rt.allocateWorkspace(engine.parameters())) {
                assertThrows(ResourceLimitException.class, () -> engine.hash(INPUT));
                assertThrows(ResourceLimitException.class, () -> engine.verify(INPUT, stored));
                assertEquals(1, calls.get());
                assertFalse(held.isClosed());
            }
            assertThrows(PepperProviderException.class, () -> engine.verify(INPUT, stored));
            assertEquals(0, rt.statistics().activeOperations());
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
            assertTrue(engine.verify(INPUT, stored));
        }
    }
}
