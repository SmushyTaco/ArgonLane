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
import com.smushytaco.argonlane.exception.MemoryAllocationException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.internal.SensitiveRegion;
import com.smushytaco.argonlane.internal.ffm.NativeProbe;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import com.smushytaco.argonlane.platform.MemoryLockResult;
import jdk.jfr.Recording;
import jdk.jfr.consumer.RecordingFile;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.Supplier;

import static com.smushytaco.argonlane.RuntimeAwait.awaitClosed;
import static com.smushytaco.argonlane.RuntimeAwait.awaitQueue;
import static org.junit.jupiter.api.Assertions.*;

/** Exercises allocation boundaries without depending on machine memory or page lock limits. */
@NullMarked
@Timeout(30)
class AllocationTest {
    private static final Argon2Parameters LARGE = Argon2Parameters.builder().memory(MemorySize.ofKiB(768)).build();

    /** A real arena that permits deterministic blocking or failure at the allocation call. */
    @SuppressWarnings("java:S6665")
    private record ControlledArena(Arena delegate, Runnable beforeAllocation) implements Arena {
        @Override public MemorySegment allocate(long size, long alignment) {
            beforeAllocation.run();
            return delegate.allocate(size, alignment);
        }

        @Override public MemorySegment.Scope scope() { return delegate.scope(); }
        @Override public void close() { delegate.close(); }
    }

    private static void await(CountDownLatch latch) {
        try {
            assertTrue(latch.await(10, TimeUnit.SECONDS), "Allocation barrier timed out");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
    }

    @Test
    void pendingReservationChargesMemoryWithoutBlockingOtherOperationsOrShutdownRequests() throws Exception {
        var started = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).maxConcurrentOperations(1)
                .admissionTimeout(Duration.ZERO).build();
                var executor = Executors.newFixedThreadPool(2)) {
            var small = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).iterations(1).build();
            var pending = executor.submit(() -> runtime.allocateWorkspace(LARGE,
                    () -> new ControlledArena(Arena.ofShared(), () -> {
                        assertFalse(Thread.holdsLock(runtime));
                        started.countDown();
                        await(resume);
                    })));
            Future<?> closing;
            try {
                await(started);
                var snapshot = runtime.statistics();
                assertEquals(LARGE.workspaceSize(), snapshot.workspaceSize());
                assertEquals(runtime.workspaceCharge(LARGE), snapshot.chargedMemory());
                assertEquals(0, snapshot.activeOperations());
                assertThrows(ResourceLimitException.class, () -> runtime.allocateWorkspace(LARGE));
                assertEquals(32, small.deriveKey(new byte[1], new byte[16], 32).length);
                assertEquals(1, runtime.statistics().completedOperations());
                closing = executor.submit(runtime::close);
                awaitClosed(runtime);
                assertFalse(closing.isDone());
                assertThrows(IllegalStateException.class, () -> runtime.allocateWorkspace(LARGE));
            } finally {
                resume.countDown();
            }
            try (var memory = pending.get(5, TimeUnit.SECONDS)) {
                closing.get(5, TimeUnit.SECONDS);
                assertFalse(memory.isClosed());
                assertEquals(memory.allocationSize(), runtime.statistics().chargedMemory());
            }
            assertEquals(0, runtime.statistics().chargedMemory().toBytes());
            assertEquals(0, runtime.statistics().workspaceSize().toBytes());
        }
    }

    @Test
    void allocationFailureClosesArenaAndWakesQueuedOperation() throws Exception {
        var started = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        var arena = new ControlledArena(Arena.ofShared(), () -> {
            started.countDown();
            await(resume);
            throw new OutOfMemoryError();
        });
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1))
                .admissionTimeout(Duration.ofSeconds(15)).build();
                var executor = Executors.newFixedThreadPool(2)) {
            var pending = executor.submit(() -> runtime.allocateWorkspace(LARGE, () -> arena));
            Future<byte[]> queued;
            try {
                await(started);
                var engine = Argon2.builder().runtime(runtime).parameters(LARGE).build();
                queued = executor.submit(() -> engine.deriveKey(new byte[1], new byte[16], 32));
                awaitQueue(runtime, 1, queued);
            } finally {
                resume.countDown();
            }
            var failure = assertThrows(ExecutionException.class, () -> pending.get(5, TimeUnit.SECONDS));
            assertInstanceOf(MemoryAllocationException.class, failure.getCause());
            assertFalse(arena.scope().isAlive());
            assertEquals(32, queued.get(5, TimeUnit.SECONDS).length);
            var stats = runtime.statistics();
            assertEquals(0, stats.workspaceSize().toBytes());
            assertEquals(0, stats.chargedMemory().toBytes());
            assertEquals(0, stats.rejectedOperations());
            assertEquals(0, stats.failedOperations());
        }
    }

    /** Initialization retains the primary failure even if releasing the reserved pages also fails. */
    @Test
    @SuppressWarnings("resource")
    void failedSecretInitializationClosesStorageAndSuppressesRefundFailure() {
        var primary = new AssertionError("writer");
        var cleanup = new IllegalStateException("refund");
        var refunds = new AtomicInteger();
        var account = new SensitiveRegion.Account() {
            @Override public MemoryLock policy() { return MemoryLock.BEST_EFFORT; }
            @Override public Runnable reserve(long bytes) {
                return () -> {
                    refunds.incrementAndGet();
                    throw cleanup;
                };
            }
            @Override public void recordLockResult(MemoryLockResult result) { /* Independent of host lock support. */ }
        };
        var observed = new ArrayList<MemorySegment>();
        Consumer<MemorySegment> writer = storage -> {
            observed.add(storage);
            storage.fill((byte) 1);
            throw primary;
        };
        assertSame(primary, assertThrows(AssertionError.class, () -> Secret.derive(32, account, writer)));
        assertFalse(observed.getFirst().scope().isAlive());
        assertEquals(1, refunds.get());
        assertArrayEquals(new Throwable[]{cleanup}, primary.getSuppressed());
    }

    /** A source that becomes unavailable during allocation cannot leave a live destination. */
    @Test
    @SuppressWarnings("resource")
    void failedSecretCopyClosesTheNewArena() {
        var source = Arena.ofConfined();
        var target = new ControlledArena(Arena.ofShared(), source::close);
        try {
            var data = source.allocate(32);
            assertThrows(IllegalStateException.class, () -> Secret.copyOf(data, () -> target));
            assertFalse(target.scope().isAlive());
        } finally {
            if (target.scope().isAlive()) target.close();
            if (source.scope().isAlive()) source.close();
        }
    }

    @Test
    @SuppressWarnings("resource")
    void invalidSecretSourcesAreRejectedBeforeCreatingAnArena() throws Exception {
        Supplier<Arena> unexpected = () -> fail("Allocated storage for invalid input");
        MemorySegment source;
        try (var owner = Arena.ofConfined(); var executor = Executors.newSingleThreadExecutor()) {
            source = owner.allocate(32);
            executor.submit(() -> assertThrows(IllegalArgumentException.class,
                    () -> Secret.copyOf(source, unexpected))).get(5, TimeUnit.SECONDS);
        }
        assertThrows(IllegalArgumentException.class, () -> Secret.copyOf(source, unexpected));
        assertThrows(IllegalArgumentException.class, () -> Secret.copyOf(MemorySegment.NULL, unexpected));
    }

    @Test
    @SuppressWarnings("resource")
    void secretAllocationFailureClosesArenaAndRecordsOneClassifiedFailure(@TempDir Path dir)
            throws IOException {
        var source = MemorySegment.ofArray(new byte[32]);
        var arena = new ControlledArena(Arena.ofShared(), () -> { throw new OutOfMemoryError(); });
        var file = dir.resolve("allocation.jfr");
        var eventName = "com.smushytaco.argonlane.Failure";
        try (var recording = new Recording()) {
            recording.enable(eventName);
            recording.start();
            var failure = assertThrows(MemoryAllocationException.class, () -> Secret.copyOf(source, () -> arena));
            assertEquals(FailureStage.ALLOCATE, failure.stage());
            assertEquals(FailureReason.OUT_OF_MEMORY, failure.reason());
            assertFalse(arena.scope().isAlive());
            recording.stop();
            recording.dump(file);
        }
        var events = RecordingFile.readAllEvents(file).stream()
                .filter(event -> eventName.equals(event.getEventType().getName())).toList();
        assertEquals(1, events.size());
        assertEquals("ALLOCATE", events.getFirst().getString("stage"));
        assertEquals("OUT_OF_MEMORY", events.getFirst().getString("reason"));
    }

    @Test
    void optionalProbeAllocationFailureKeepsBridgeAvailable() {
        var arena = new ControlledArena(Arena.ofConfined(), () -> { throw new OutOfMemoryError(); });
        var snapshot = NativeProbe.inspect(() -> arena);
        assertTrue(snapshot.available());
        assertTrue(snapshot.memoryLockSupported());
        assertFalse(snapshot.memoryLockAvailable());
        assertTrue(snapshot.failureReason().isEmpty());
        assertFalse(arena.scope().isAlive());
    }
}
