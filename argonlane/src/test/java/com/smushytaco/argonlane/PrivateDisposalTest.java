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
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.lowlevel.WorkspaceFixture;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.OperationReport;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static com.smushytaco.argonlane.RuntimeAwait.awaitClosed;
import static org.junit.jupiter.api.Assertions.*;

/** Checks private allocation accounting across the out-of-monitor disposal path. */
@NullMarked
@Timeout(30)
class PrivateDisposalTest {
    private static Argon2Runtime.Builder settings() {
        return Argon2Runtime.builder().workerThreads(1).maxConcurrentOperations(1)
                .workspaceMemoryBudget(MemorySize.ofMiB(2)).workspacePooling(true).maxCachedMemory(MemorySize.ofMiB(1));
    }

    private static Argon2 engine(Argon2Runtime runtime) {
        return Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(1024)).iterations(1).parallelism(1).build();
    }

    @Test
    void allocationLimitIsInclusiveAndIncludesPadding() {
        var cache = new WorkspaceCache(1, 1024, WorkspaceFixture::closeErased);
        assertTrue(cache.fits(1024));
        assertFalse(cache.fits(1025));
        assertFalse(new WorkspaceCache(0, 1024, WorkspaceFixture::closeErased).fits(1024));
        try (var rt = settings().build()) {
            var large = engine(rt);
            assertTrue(rt.maxCachedMemory() instanceof MemorySize ceiling
                    && rt.workspaceCharge(large.parameters()).toBytes() > ceiling.toBytes());
            var small = large.toBuilder().memory(MemorySize.ofKiB(1023)).build();
            small.hashParsed(new byte[]{1}, new byte[16]);
            large.hashParsed(new byte[]{1}, new byte[16]);
            small.hashParsed(new byte[]{1}, new byte[16]);
            assertEquals(1, rt.workspaceCacheStats().hits());
            assertEquals(2, rt.workspaceCacheStats().misses());
            assertEquals(0, rt.workspaceCacheStats().evictions());
        }
    }

    @Test
    void disposalAllowsStatisticsWhileShutdownWaitsForCharge() throws Exception {
        var entered = new CountDownLatch(1);
        var resume = new CountDownLatch(1);
        var calls = new AtomicInteger();
        try (var rt = new Argon2Runtime(settings(), space -> {
            calls.incrementAndGet();
            entered.countDown();
            try {
                assertTrue(resume.await(15, TimeUnit.SECONDS));
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new AssertionError(interrupted);
            } finally {
                WorkspaceFixture.closeErased(space);
            }
        }); var pool = Executors.newFixedThreadPool(3)) {
            var engine = engine(rt);
            long charge = rt.workspaceCharge(engine.parameters()).toBytes();
            var hash = pool.submit(() -> engine.hashParsed(new byte[]{1}, new byte[16]));
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS));
                var snapshot = pool.submit(rt::statistics).get(5, TimeUnit.SECONDS);
                assertEquals(1, snapshot.activeOperations());
                assertEquals(charge, snapshot.chargedMemory().toBytes());
                var closing = pool.submit(rt::close);
                awaitClosed(rt);
                assertFalse(closing.isDone());
                resume.countDown();
                closing.get(5, TimeUnit.SECONDS);
                assertNotNull(hash.get(5, TimeUnit.SECONDS));
            } finally {
                resume.countDown();
            }
            assertEquals(1, calls.get());
            assertEquals(1, rt.workspaceCacheStats().misses());
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
            assertEquals(0, rt.statistics().activeOperations());
        }
    }

    @Test
    void failedDisposalErasesOutputAndRecordsOneMissAndOneFailure() {
        var reports = new ArrayList<OperationReport>();
        var settings = settings().listener(new Argon2Listener() {
            @Override public void onCompleted(OperationReport report) { reports.add(report); }
        });
        var calls = new AtomicInteger();
        var fault = new IllegalStateException("test disposal");
        try (var rt = new Argon2Runtime(settings, space -> {
            WorkspaceFixture.closeErased(space);
            if (calls.incrementAndGet() == 1) throw fault;
        })) {
            var low = engine(rt).lowLevel();
            byte[] out = new byte[32];
            Arrays.fill(out, (byte) 1);
            assertSame(fault, assertThrows(IllegalStateException.class,
                    () -> low.hashPasswordInto(new byte[]{1}, new byte[16], out)));
            assertArrayEquals(new byte[32], out);
            assertFalse(reports.getFirst().success());
            assertEquals(1, calls.get());
            assertEquals(1, rt.workspaceCacheStats().misses());
            assertEquals(1, rt.statistics().failedOperations());
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
            low.hashPasswordInto(new byte[]{1}, new byte[16], out);
            assertEquals(2, calls.get());
            assertTrue(reports.getLast().success());
        }
    }
}
