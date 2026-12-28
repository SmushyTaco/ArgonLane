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

import com.smushytaco.argonlane.internal.runtime.WorkspaceCache;
import com.smushytaco.argonlane.internal.runtime.WorkspaceExpiry;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.lowlevel.WorkspaceFixture;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.lang.ref.Reference;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;

import static com.smushytaco.argonlane.RuntimeAwait.awaitClosed;
import static com.smushytaco.argonlane.RuntimeAwait.awaitState;
import static com.smushytaco.argonlane.WorkspaceCacheFixture.derive;
import static com.smushytaco.argonlane.WorkspaceCacheFixture.engine;
import static org.junit.jupiter.api.Assertions.*;

/** Checks idle deadlines, timer restarts and ownership during asynchronous disposal. */
@NullMarked
@Timeout(25)
class WorkspaceExpiryTest {
    @Test
    void invalidTimeoutIsRejectedBeforeStartup() {
        var builder = Argon2Runtime.builder();
        var negative = Duration.ofNanos(-1);
        var overflow = Duration.ofSeconds(Long.MAX_VALUE);
        assertThrows(IllegalArgumentException.class, () -> builder.workspaceIdleTimeout(negative));
        assertThrows(IllegalArgumentException.class, () -> builder.workspaceIdleTimeout(overflow));
    }

    /** Simulate delayed cleanup to check expiry at checkout without relying on timer scheduling. */
    @Test
    void staleStorageCannotBeCheckedOutAndEachReturnResetsItsOwnDeadline() {
        var cache = new WorkspaceCache(2, 2L << 20, WorkspaceFixture::closeErased);
        var parameters = Argon2.builder().memory(MemorySize.ofKiB(64)).build().parameters();
        long timeout = TimeUnit.MINUTES.toNanos(1);
        try (var older = Argon2Workspace.allocate(parameters);
                var newer = Argon2Workspace.allocate(parameters)) {
            assertTrue(cache.offer(older, timeout));
            WorkspaceFixture.age(older, timeout);
            assertTrue(cache.offer(newer, timeout));
            assertEquals(0, cache.remaining(timeout));
            assertSame(newer, cache.claim(parameters.workspaceSize().toBytes(), timeout));
            assertNull(cache.claim(parameters.workspaceSize().toBytes(), timeout));
            assertSame(older, cache.expireFirst());
            assertTrue(cache.offer(older, timeout));
            assertTrue(cache.remaining(timeout) > 0);
            WorkspaceFixture.age(older, timeout);
            assertSame(older, cache.claim(parameters.workspaceSize().toBytes(), 0));
            assertEquals(-1, cache.remaining(timeout));
        }
    }

    /** Untimed caching needs neither an idle timestamp nor an expiration comparison. */
    @Test
    void zeroTimeoutSkipsIdleBookkeeping() {
        var cache = new WorkspaceCache(1, 1L << 20, WorkspaceFixture::closeErased);
        var parameters = Argon2.builder().memory(MemorySize.ofKiB(64)).build().parameters();
        try (var space = Argon2Workspace.allocate(parameters)) {
            assertTrue(cache.offer(space, 0));
            assertEquals(0, WorkspaceFixture.cachedAt(space));
            assertSame(space, cache.claim(parameters.workspaceSize().toBytes(), 0));
        }
    }

    /** Hold the monitor so the real timer cannot race the simulated sweeps. */
    @Test
    void checkoutBeforeFirstSweepWaitsForReturnAndRestoresIdleDeadline() {
        var timeout = Duration.ofMinutes(1);
        try (var rt = Argon2Runtime.builder().workerThreads(1).workspacePooling(true)
                .workspaceIdleTimeout(timeout).build()) {
            var engine = engine(rt);
            long bytes = engine.parameters().workspaceSize().toBytes();
            synchronized (rt) {
                derive(engine);
                for (int i = 0; i < 2; i++) {
                    rt.execute(bytes, rt.workspaceChargeBytes(bytes), true, (_, _, _) -> {
                        assertEquals(0, rt.workspaceCacheStats().idleWorkspaces());
                        assertEquals(WorkspaceExpiry.WAIT_FOR_RETURN, rt.expireIdle());
                        return Boolean.TRUE;
                    });
                    assertEquals(1, rt.workspaceCacheStats().idleWorkspaces());
                    long next = rt.expireIdle();
                    assertTrue(next > 0 && next <= timeout.toNanos());
                    assertEquals(0, rt.workspaceCacheStats().evictions());
                }
            }
        }
    }

    /** Caller-owned scratch and oversized private allocations cannot populate the timed cache. */
    @Test
    void onlyCacheableInternalOperationsKeepAnEmptyTimerAlive() {
        try (var rt = Argon2Runtime.builder().workerThreads(1).workspacePooling(true)
                .maxCachedMemory(MemorySize.ofMiB(1)).build()) {
            rt.execute(1024, _ -> assertEquals(0, rt.expireIdle()));
            long oversized = 2L << 20;
            rt.execute(oversized, rt.workspaceChargeBytes(oversized), true, (_, _, _) -> {
                assertEquals(0, rt.expireIdle());
                return Boolean.TRUE;
            });
            rt.execute(1024, rt.workspaceChargeBytes(1024), true, (_, _, _) -> {
                for (int i = 0; i < 4; i++) assertEquals(WorkspaceExpiry.WAIT_FOR_RETURN, rt.expireIdle());
                return Boolean.TRUE;
            });
            assertEquals(0, rt.expireIdle());
        }
    }

    /** A failed pressure eviction rolls back the eligible admission before its action can run. */
    @Test
    void failedAdmissionLeavesNoPhantomBorrower() {
        var settings = Argon2Runtime.builder().workerThreads(1).workspacePooling(true)
                .workspaceMemoryBudget(MemorySize.ofMiB(1));
        var failure = new IllegalStateException("Synthetic eviction failure");
        try (var rt = new Argon2Runtime(settings, space -> {
            WorkspaceFixture.closeErased(space);
            throw failure;
        })) {
            synchronized (rt) {
                derive(engine(rt));
                long bytes = 512L << 10;
                long charge = rt.workspaceChargeBytes(bytes);
                var thrown = assertThrows(IllegalStateException.class,
                        () -> rt.execute(bytes, charge, true, (_, _, _) -> fail("Unexpected admission")));
                assertSame(failure, thrown);
                assertEquals(0, rt.statistics().activeOperations());
                assertEquals(0, rt.expireIdle());
            }
        }
    }

    /** Observe a real timer after it has disposed its last idle entry during a long operation. */
    private static Thread awaitParkedTimer(AtomicReference<@Nullable Thread> observed) {
        var parked = awaitState("expiry timer parked without a deadline").until(observed::get,
                timer -> timer != null && timer.getState() == Thread.State.WAITING
                        && LockSupport.getBlocker(timer) instanceof WorkspaceExpiry);
        return Objects.requireNonNull(parked);
    }

    /** A return must wake the existing timer even while another cacheable operation is outstanding. */
    @Test
    void parkedTimerExpiresNewReturnAndStopsAfterLastFailure() throws InterruptedException {
        var observed = new AtomicReference<@Nullable Thread>();
        var second = new AtomicReference<@Nullable Thread>();
        var failure = new IllegalStateException("Synthetic computation failure");
        var settings = Argon2Runtime.builder().workerThreads(1).maxConcurrentOperations(2)
                .workspacePooling(true).workspaceIdleTimeout(Duration.ofMillis(15));
        try (var rt = new Argon2Runtime(settings, space -> {
            WorkspaceFixture.closeErased(space);
            if (!observed.compareAndSet(null, Thread.currentThread())) second.set(Thread.currentThread());
        })) {
            var engine = engine(rt);
            long bytes = engine.parameters().workspaceSize().toBytes();
            long charge = rt.workspaceChargeBytes(bytes);
            var thrown = assertThrows(IllegalStateException.class, () ->
                    rt.execute(bytes, charge, true, (_, _, _) -> {
                        derive(engine);
                        var timer = awaitParkedTimer(observed);
                        derive(engine);
                        assertSame(timer, awaitParkedTimer(second));
                        throw failure;
                    }));
            assertSame(failure, thrown);
            assertTrue(Objects.requireNonNull(observed.get()).join(Duration.ofSeconds(5)));
            assertEquals(2, rt.workspaceCacheStats().evictions());
            assertEquals(0, rt.workspaceCacheStats().idleWorkspaces());
        }
    }

    /** Closing the runtime wakes the timer before waiting for the outstanding admission. */
    @Test
    void shutdownCancelsParkedTimerBeforeBorrowerReturns() throws Exception {
        var observed = new AtomicReference<@Nullable Thread>();
        var settings = Argon2Runtime.builder().workerThreads(1).maxConcurrentOperations(2)
                .workspacePooling(true).workspaceIdleTimeout(Duration.ofMillis(15));
        try (var rt = new Argon2Runtime(settings, space -> {
            WorkspaceFixture.closeErased(space);
            observed.set(Thread.currentThread());
        }); var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var engine = engine(rt);
            long bytes = engine.parameters().workspaceSize().toBytes();
            var closing = rt.execute(bytes, rt.workspaceChargeBytes(bytes), true, (_, _, _) -> {
                derive(engine);
                var timer = awaitParkedTimer(observed);
                var pending = executor.submit(rt::close);
                try {
                    assertTrue(timer.join(Duration.ofSeconds(5)));
                } catch (InterruptedException failure) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(failure);
                }
                assertFalse(pending.isDone());
                return pending;
            });
            closing.get(5, TimeUnit.SECONDS);
            assertTrue(rt.isClosed());
        }
    }

    /** A notification published during the sweep must survive until the timer would otherwise park. */
    @Test
    void signalBeforeParkIsNotLostAndCancellationWakesAnIndefiniteWait() throws InterruptedException {
        var observed = new AtomicReference<@Nullable Thread>();
        var entered = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        var sweptAgain = new CountDownLatch(1);
        try (var rt = Argon2Runtime.builder().workerThreads(1).build()) {
            var timer = new WorkspaceExpiry(rt, _ -> {
                if (observed.compareAndSet(null, Thread.currentThread())) {
                    entered.countDown();
                    try {
                        if (!resume.await(5, TimeUnit.SECONDS)) return 0;
                    } catch (InterruptedException _) {
                        Thread.currentThread().interrupt();
                        return 0;
                    }
                } else sweptAgain.countDown();
                return WorkspaceExpiry.WAIT_FOR_RETURN;
            });
            timer.start();
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS));
                timer.signal();
                resume.countDown();
                assertTrue(sweptAgain.await(5, TimeUnit.SECONDS));
                assertSame(observed.get(), awaitParkedTimer(observed));
            } finally {
                resume.countDown();
                timer.cancel();
            }
            assertTrue(Objects.requireNonNull(observed.get()).join(Duration.ofSeconds(5)));
            Reference.reachabilityFence(rt);
        }
    }

    /** An idle service must release private allocations without another request or a stats read. */
    @Test
    void expiresWithoutTrafficAndRestartsAfterTheCacheEmpties() throws Exception {
        checkIdleExpiry(Argon2Runtime.builder());
        checkIdleExpiry(Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.UNLIMITED)
                .maxCachedMemory(MemorySize.UNLIMITED));
    }

    private static void checkIdleExpiry(Argon2Runtime.Builder builder) throws Exception {
        var released = new Semaphore(0);
        var settings = builder.workerThreads(1).sustainedLoad()
                .workspaceIdleTimeout(Duration.ofMillis(20));
        try (var rt = new Argon2Runtime(settings, space -> {
            WorkspaceFixture.closeErased(space);
            released.release();
        })) {
            var engine = engine(rt);
            for (int i = 1; i <= 2; i++) {
                derive(engine);
                assertTrue(released.tryAcquire(5, TimeUnit.SECONDS));
                assertEquals(i, rt.workspaceCacheStats().evictions());
                assertEquals(0, rt.workspaceCacheStats().idleWorkspaces());
            }
            try (var own = Argon2Workspace.allocate(engine.parameters())) {
                engine.deriveKeyInto(new byte[]{1}, new byte[16], new byte[32], own);
                assertEquals(0, rt.workspaceCacheStats().idleWorkspaces());
            }
        }
    }

    /** A smaller reservation must account for the larger victim until release, including alignment. */
    @Test
    void detachedStorageRemainsChargedThroughEvictionAndShutdown() {
        var owner = new AtomicReference<@Nullable Argon2Runtime>();
        var releases = new AtomicInteger();
        var settings = Argon2Runtime.builder().workerThreads(1).sustainedLoad()
                .workspaceMemoryBudget(MemorySize.ofMiB(1)).workspaceIdleTimeout(Duration.ZERO);
        var runtime = new Argon2Runtime(settings, space -> {
            try {
                var owningRuntime = owner.get();
                assertNotNull(owningRuntime, "Expected the runtime to be set before workspace disposal");
                var stats = owningRuntime.statistics();
                assertEquals(space.size(), stats.workspaceSize());
                assertEquals(space.allocationSize(), stats.chargedMemory());
                releases.incrementAndGet();
            } finally {
                WorkspaceFixture.closeErased(space);
            }
        });
        owner.set(runtime);
        try (runtime) {
            var large = engine(runtime);
            var smaller = large.toBuilder().memory(MemorySize.ofKiB(512)).build();
            derive(large);
            try (var space = runtime.allocateWorkspace(smaller.parameters())) {
                assertEquals(1, releases.get());
                assertEquals(space.size(), runtime.statistics().workspaceSize());
                assertEquals(space.allocationSize(), runtime.statistics().chargedMemory());
            }
            assertEquals(MemorySize.ZERO, runtime.statistics().workspaceSize());
            assertEquals(MemorySize.ZERO, runtime.statistics().chargedMemory());
            derive(smaller);
            assertEquals(1, runtime.workspaceCacheStats().idleWorkspaces());
        }
        assertEquals(2, releases.get());
        assertEquals(MemorySize.ZERO, runtime.statistics().workspaceSize());
        assertEquals(MemorySize.ZERO, runtime.statistics().chargedMemory());
    }

    /** Expiring storage stays charged while the native release runs outside the monitor. */
    @Test
    void closeWaitsForDetachedExpiryAndDoesNotDisposeTwice() throws Exception {
        var entered = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        var calls = new AtomicInteger();
        var settings = Argon2Runtime.builder().workerThreads(1).sustainedLoad()
                .workspaceMemoryBudget(MemorySize.ofMiB(1)).workspaceIdleTimeout(Duration.ofMillis(15));
        try (var rt = new Argon2Runtime(settings, space -> {
            calls.incrementAndGet();
            entered.countDown();
            try {
                assertTrue(resume.await(10, TimeUnit.SECONDS));
            } catch (InterruptedException failure) {
                Thread.currentThread().interrupt();
                throw new AssertionError(failure);
            } finally {
                WorkspaceFixture.closeErased(space);
            }
        }); var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var engine = engine(rt);
            derive(engine);
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS));
                assertEquals(0, rt.workspaceCacheStats().idleWorkspaces());
                assertEquals(engine.parameters().workspaceSize(), rt.statistics().workspaceSize());
                assertEquals(rt.workspaceCharge(engine.parameters()), rt.statistics().chargedMemory());
                var close = executor.submit(rt::close);
                awaitClosed(rt);
                assertFalse(close.isDone());
                resume.countDown();
                close.get(5, TimeUnit.SECONDS);
                assertEquals(MemorySize.ZERO, rt.statistics().workspaceSize());
                assertEquals(0, rt.statistics().chargedMemory().toBytes());
                assertEquals(1, calls.get());
            } finally {
                resume.countDown();
            }
        }
    }

    @Test
    void asynchronousReleaseFailureIsReportedByClose() throws Exception {
        var released = new CountDownLatch(1);
        var failure = new IllegalStateException("Synthetic release failure");
        var settings = Argon2Runtime.builder().workerThreads(1).sustainedLoad()
                .workspaceIdleTimeout(Duration.ofMillis(10));
        var runtime = new Argon2Runtime(settings, space -> {
            WorkspaceFixture.closeErased(space);
            released.countDown();
            throw failure;
        });
        try (runtime) {
            derive(engine(runtime));
            assertTrue(released.await(5, TimeUnit.SECONDS));
            assertSame(failure, assertThrows(IllegalStateException.class, runtime::close));
            assertEquals(0, runtime.statistics().chargedMemory().toBytes());
        }
    }
}
