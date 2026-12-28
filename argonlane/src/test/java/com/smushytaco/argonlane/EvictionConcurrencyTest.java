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

import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.lowlevel.WorkspaceFixture;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.WorkspaceCacheStats;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static com.smushytaco.argonlane.RuntimeAwait.awaitClosed;
import static org.junit.jupiter.api.Assertions.*;

/** Exercises real storage release with a deterministic pause in the disposal callback. */
@NullMarked
@Timeout(30)
class EvictionConcurrencyTest {
    @SuppressWarnings("java:S6665")
    enum Path { ADMIT, RESERVE, RETURN, SHUTDOWN }

    private static Argon2 engine(Argon2Runtime runtime, int kib) {
        return Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(kib)).iterations(1).parallelism(1).build();
    }

    private static void derive(Argon2 engine) {
        engine.deriveKey(new byte[]{1}, new byte[16], 32);
    }

    @ParameterizedTest
    @EnumSource(Path.class)
    void disposalPreservesAccountingAndDoesNotBlockReaders(Path path) throws Exception {
        var entered = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        var calls = new AtomicInteger();
        var owner = new AtomicReference<@Nullable Argon2Runtime>();
        var settings = Argon2Runtime.builder().workerThreads(2).maxConcurrentOperations(2)
                .workspaceMemoryBudget(MemorySize.ofMiB(path == Path.RETURN ? 2 : 1)).workspacePooling(true)
                .maxCachedWorkspaces(1).admissionTimeout(Duration.ofSeconds(10));
        try (var runtime = new Argon2Runtime(settings, space -> {
            try {
                assertFalse(Thread.holdsLock(owner.get()));
                if (calls.incrementAndGet() == 1) {
                    entered.countDown();
                    assertTrue(resume.await(15, TimeUnit.SECONDS));
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new AssertionError(interrupted);
            } finally {
                WorkspaceFixture.closeErased(space);
            }
        }); var threads = Executors.newFixedThreadPool(4)) {
            owner.set(runtime);
            var first = engine(runtime, 768);
            var next = engine(runtime, 384);
            derive(first);
            long held = runtime.workspaceCharge(first.parameters()).toBytes();
            if (path == Path.RETURN) held += runtime.workspaceCharge(next.parameters()).toBytes();
            var pending = threads.submit(() -> {
                switch (path) {
                    case ADMIT, RETURN -> derive(next);
                    case RESERVE -> {
                        try (var allocation = runtime.allocateWorkspace(next.parameters())) {
                            assertEquals(next.parameters().workspaceSize(), allocation.size());
                        }
                    }
                    case SHUTDOWN -> runtime.close();
                }
            });
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS));
                assertEquals(held, threads.submit(runtime::statistics).get(5, TimeUnit.SECONDS).chargedMemory().toBytes());
                assertEquals(0, runtime.workspaceCacheStats().idleWorkspaces());
                if (path != Path.SHUTDOWN) {
                    threads.submit(() -> runtime.execute(128, pool -> assertTrue(pool.scope().isAlive())))
                            .get(5, TimeUnit.SECONDS);
                    var tooLarge = next.parameters();
                    if (path != Path.RETURN)
                        assertThrows(ResourceLimitException.class,
                                () -> runtime.allocateWorkspace(tooLarge));
                }
                var shutdown = threads.submit(runtime::close);
                awaitClosed(runtime);
                assertFalse(shutdown.isDone());
                resume.countDown();
                pending.get(5, TimeUnit.SECONDS);
                shutdown.get(5, TimeUnit.SECONDS);
            } finally {
                resume.countDown();
            }
            assertEquals(0, runtime.statistics().chargedMemory().toBytes());
            assertEquals(0, runtime.statistics().activeOperations());
            assertEquals(path == Path.RESERVE || path == Path.SHUTDOWN ? 1 : 2, calls.get());
        }
    }

    /** A competing checkout fills the only cache slot while the first return is disposing its victim. */
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void competingReturnWinsWithoutRepeatedEviction(boolean shutdown) throws Exception {
        var paused = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        var disposed = new CopyOnWriteArrayList<Long>();
        var owner = new AtomicReference<@Nullable Argon2Runtime>();
        var settings = Argon2Runtime.builder().workerThreads(2).maxConcurrentOperations(2)
                .workspaceMemoryBudget(MemorySize.ofMiB(2)).workspacePooling(true).maxCachedWorkspaces(1);
        var runtime = new Argon2Runtime(settings, space -> {
            try {
                assertFalse(Thread.holdsLock(owner.get()));
                disposed.add(space.size().toBytes());
                if (space.size().toBytes() == 64L * 1024) {
                    paused.countDown();
                    assertTrue(resume.await(15, TimeUnit.SECONDS));
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new AssertionError(interrupted);
            } finally {
                WorkspaceFixture.closeErased(space);
            }
        });
        try (runtime; var threads = Executors.newFixedThreadPool(2)) {
            owner.set(runtime);
            var victim = engine(runtime, 64);
            var displaced = engine(runtime, 128);
            var winner = engine(runtime, 256);
            long retained = runtime.workspaceCharge(winner.parameters()).toBytes();
            long held = retained + runtime.workspaceCharge(victim.parameters()).toBytes()
                    + runtime.workspaceCharge(displaced.parameters()).toBytes();
            derive(victim);
            var pending = threads.submit(() -> derive(displaced));
            try {
                assertTrue(paused.await(5, TimeUnit.SECONDS));
                threads.submit(() -> derive(winner)).get(5, TimeUnit.SECONDS);
                assertEquals(new WorkspaceCacheStats(1, MemorySize.ofBytes(retained), 0, 2, 0, 1), runtime.workspaceCacheStats());
                assertEquals(held, runtime.statistics().chargedMemory().toBytes());
                assertEquals(448L * 1024, runtime.statistics().workspaceSize().toBytes());
                assertEquals(1, runtime.statistics().activeOperations());
                if (shutdown) {
                    var closing = threads.submit(runtime::close);
                    awaitClosed(runtime);
                    assertFalse(closing.isDone());
                    assertEquals(held, runtime.statistics().chargedMemory().toBytes());
                    resume.countDown();
                    closing.get(5, TimeUnit.SECONDS);
                }
            } finally {
                resume.countDown();
            }
            pending.get(5, TimeUnit.SECONDS);
            assertEquals(0, runtime.statistics().activeOperations());
            if (!shutdown) {
                assertEquals(List.of(64L * 1024, 128L * 1024), disposed);
                assertEquals(retained, runtime.statistics().chargedMemory().toBytes());
                assertEquals(new WorkspaceCacheStats(1, MemorySize.ofBytes(retained), 0, 3, 0, 1), runtime.workspaceCacheStats());
                derive(winner);
                assertEquals(new WorkspaceCacheStats(1, MemorySize.ofBytes(retained), 1, 3, 0, 1), runtime.workspaceCacheStats());
            }
        }
        assertEquals(List.of(64L * 1024, 128L * 1024, 256L * 1024), disposed);
        assertEquals(new WorkspaceCacheStats(0, MemorySize.ZERO, shutdown ? 0 : 1, 3, 0, 1), runtime.workspaceCacheStats());
        assertEquals(0, runtime.statistics().chargedMemory().toBytes());
        assertEquals(0, runtime.statistics().workspaceSize().toBytes());
        assertEquals(shutdown ? 3 : 4, runtime.statistics().completedOperations());
        assertEquals(0, runtime.statistics().failedOperations());
    }

    @Test
    void multipleVictimsDrainEvenWhenTheFirstReleaseReportsFailure() {
        var calls = new AtomicInteger();
        var settings = Argon2Runtime.builder().workerThreads(1).maxConcurrentOperations(1)
                .workspaceMemoryBudget(MemorySize.ofMiB(1)).workspacePooling(true).maxCachedWorkspaces(2);
        try (var runtime = new Argon2Runtime(settings, space -> {
            WorkspaceFixture.closeErased(space);
            int attempt = calls.incrementAndGet();
            if (attempt <= 2) throw new IllegalStateException("disposal " + attempt);
        })) {
            derive(engine(runtime, 256));
            derive(engine(runtime, 384));
            var large = engine(runtime, 960);
            var failure = assertThrows(IllegalStateException.class, () -> derive(large));
            assertEquals("disposal 1", failure.getMessage());
            assertEquals("disposal 2", failure.getSuppressed()[0].getMessage());
            assertEquals(2, runtime.workspaceCacheStats().evictions());
            assertEquals(0, runtime.statistics().chargedMemory().toBytes());
            assertEquals(0, runtime.statistics().activeOperations());
            derive(large);
        }
    }
}
