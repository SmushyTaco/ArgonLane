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
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.lowlevel.WorkspaceFixture;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.OperationReport;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.lang.foreign.MemorySegment;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Simulates disposal errors after real storage release without relying on OS lock quotas. */
@NullMarked
class ReleaseFailureTest {
    private final ArrayList<OperationReport> reports = new ArrayList<>();
    private final AtomicInteger disposals = new AtomicInteger();

    private Argon2Runtime runtime(boolean pooled, int entries) {
        var builder = Argon2Runtime.builder().workerThreads(1).sustainedLoad()
                .workspacePooling(pooled).maxCachedWorkspaces(entries)
                .listener(new Argon2Listener() {
                    @Override public void onCompleted(OperationReport report) { reports.add(report); }
                });
        return new Argon2Runtime(builder, workspace -> {
            WorkspaceFixture.closeErased(workspace);
            throw new IllegalStateException("dispose " + disposals.incrementAndGet());
        });
    }

    private void assertReleased(Argon2Runtime rt) {
        var stats = rt.statistics();
        assertEquals(0, stats.activeOperations());
        assertEquals(0, stats.chargedMemory().toBytes());
        assertEquals(0, stats.workspaceSize().toBytes());
        assertEquals(1, stats.failedOperations());
        assertEquals(reports.size() - 1L, stats.completedOperations());
        assertFalse(reports.getLast().success());
        rt.execute(1, pool -> assertTrue(pool.scope().isAlive()));
        assertTrue(reports.getLast().success());
    }

    /** Failed eviction during an explicit reservation returns its slot and the full memory charge. */
    @Test
    @Timeout(15)
    void failedReservationCanBeRetriedAtFullBudget() {
        var profile = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).iterations(1).build();
        var builder = Argon2Runtime.builder().workerThreads(1).workspacePooling(true)
                .workspaceMemoryBudget(Argon2Runtime.workspaceCharge(profile, MemoryLock.OFF));
        var failure = new IllegalStateException("eviction");
        try (var rt = new Argon2Runtime(builder, workspace -> {
            WorkspaceFixture.closeErased(workspace);
            throw failure;
        })) {
            var engine = Argon2.builder().runtime(rt).parameters(profile).build();
            engine.deriveKey(new byte[]{1}, new byte[16], 32);
            assertEquals(1, rt.workspaceCacheStats().idleWorkspaces());
            assertSame(failure, assertThrows(IllegalStateException.class, () -> rt.allocateWorkspace(profile)));
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
            assertEquals(0, rt.statistics().workspaceSize().toBytes());
            try (var owned = rt.allocateWorkspace(profile)) {
                assertEquals(owned.allocationSize(), rt.statistics().chargedMemory());
            }
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
        }
    }

    @Test
    void evictionFailureReportsOnceAndClearsOnlyTheWrittenRange() {
        try (var rt = runtime(true, 1)) {
            var small = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(64)).build();
            var large = small.toBuilder().memory(MemorySize.ofKiB(128)).build();
            var password = new byte[]{1};
            var salt = new byte[16];
            small.deriveKey(password, salt, 32);
            byte[] output = new byte[34];
            Arrays.fill(output, (byte) 9);
            var failure = assertThrows(IllegalStateException.class,
                    () -> large.deriveKeyInto(password, salt, output, 1, 32));
            assertEquals("dispose 1", failure.getMessage());
            assertEquals("dispose 2", failure.getSuppressed()[0].getMessage());
            assertEquals(2, disposals.get());
            assertEquals(2, reports.size());
            assertTrue(reports.getFirst().success());
            assertEquals(9, output[0]);
            assertEquals(9, output[33]);
            assertArrayEquals(new byte[32], Arrays.copyOfRange(output, 1, 33));
            assertReleased(rt);
        }
    }

    @Test
    void originalErrorSurvivesCleanupAndTemporaryOutputIsWiped() {
        try (var rt = runtime(false, 1)) {
            var profile = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(64)).build().parameters();
            var original = new IllegalArgumentException("operation");
            var output = new byte[]{7};
            long bytes = profile.workspaceSize().toBytes();
            long charge = rt.workspaceCharge(profile).toBytes();
            var failure = assertThrows(IllegalArgumentException.class, () ->
                    rt.execute(bytes, charge, true, (_, scratch, _) -> {
                        var owned = Objects.requireNonNull(scratch);
                        owned.derive(profile, space -> space.fill((byte) 0));
                        owned.produced(MemorySegment.ofArray(output));
                        throw original;
                    }));
            assertSame(original, failure);
            assertEquals("dispose 1", failure.getSuppressed()[0].getMessage());
            assertEquals(0, output[0]);
            assertEquals(1, reports.size());
            assertReleased(rt);
        }
    }

    /** A failed eviction and a failed return can report the same exception instance. */
    @Test
    @Timeout(15)
    void repeatedReturnFailureKeepsTheFirstErrorAndRefundsBothCharges() {
        var failure = new AssertionError("shared disposal failure");
        var builder = Argon2Runtime.builder().workerThreads(1).workspacePooling(true).maxCachedWorkspaces(1);
        try (var rt = new Argon2Runtime(builder, workspace -> {
            WorkspaceFixture.closeErased(workspace);
            disposals.incrementAndGet();
            throw failure;
        })) {
            var small = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(64)).build();
            var large = small.toBuilder().memory(MemorySize.ofKiB(128)).build();
            var password = new byte[]{1};
            var salt = new byte[16];
            small.deriveKey(password, salt, 32);
            var thrown = assertThrows(AssertionError.class, () -> large.deriveKey(password, salt, 32));
            assertSame(failure, thrown);
            assertEquals(0, thrown.getSuppressed().length);
            assertEquals(2, disposals.get());
            assertEquals(0, rt.workspaceCacheStats().idleWorkspaces());
            var stats = rt.statistics();
            assertEquals(0, stats.activeOperations());
            assertTrue(stats.chargedMemory().isZero());
            assertTrue(stats.workspaceSize().isZero());
        }
    }

    /** Shutdown must keep draining after errors and suppress later failures in disposal order. */
    @Test
    void shutdownPreservesMixedFailuresAcrossSuccessfulReleases() {
        var first = new AssertionError("first");
        var second = new IllegalStateException("second");
        var last = new AssertionError("last");
        var builder = Argon2Runtime.builder().workerThreads(1).workspacePooling(true).maxCachedWorkspaces(4);
        var rt = new Argon2Runtime(builder, workspace -> {
            WorkspaceFixture.closeErased(workspace);
            switch (disposals.incrementAndGet()) {
                case 1 -> throw first;
                case 2 -> { /* Successful disposal between failures. */ }
                case 3 -> throw second;
                case 4 -> throw last;
                default -> fail("Unexpected disposal count");
            }
        });
        try (rt) {
            for (int size : new int[]{64, 128, 192, 256})
                Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(size)).build().deriveKey(new byte[]{1}, new byte[16], 32);
            assertEquals(4, rt.workspaceCacheStats().idleWorkspaces());
            assertSame(first, assertThrows(AssertionError.class, rt::close));
            assertArrayEquals(new Throwable[]{second, last}, first.getSuppressed());
            assertEquals(0, rt.workspaceCacheStats().idleWorkspaces());
            assertTrue(rt.statistics().chargedMemory().isZero());
            assertTrue(rt.statistics().workspaceSize().isZero());
        }
        assertEquals(4, disposals.get());
    }

    @Test
    void shutdownDrainsRemainingEntriesAfterDisposalFailure() {
        var rt = runtime(true, 2);
        try (rt) {
            for (int size : new int[]{64, 128})
                Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(size)).build().deriveKey(new byte[]{1}, new byte[16], 32);
            assertEquals(2, rt.workspaceCacheStats().idleWorkspaces());
            var failure = assertThrows(IllegalStateException.class, rt::close);
            assertEquals(1, failure.getSuppressed().length);
            assertEquals(2, disposals.get());
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
            assertEquals(2, reports.size());
        }
    }
}
