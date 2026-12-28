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

package com.smushytaco.argonlane.internal.ffm;

import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.MemoryLockException;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.FailureStage;
import com.smushytaco.argonlane.platform.MemoryLockLimits;
import com.smushytaco.argonlane.platform.MemoryLockResult;
import com.smushytaco.argonlane.platform.MemoryLockStatus;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.concurrent.Executors;

import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static org.junit.jupiter.api.Assertions.*;

@NullMarked
class LockLimitCoordinatorTest {
    private static final long MIB = 1L << 20;

    /** Checks the Rust ABI independently of the production Java layout constants. */
    private static void checkLayout(MemorySegment data) {
        assertTrue(data.isNative());
        assertEquals(24L, data.byteSize());
        assertEquals(0L, data.address() % 8);
    }

    /** Models Win32 without modifying the test runner's process limits. */
    @SuppressWarnings("java:S6665")
    private static final class Limits implements LockLimitCoordinator.Calls {
        long min = 204800, max = 1413120, flags = 10;
        int readError, writeError, writes;

        @Override
        public MemoryLockResult transfer(MemorySegment data, boolean write) {
            checkLayout(data);
            if (!write) {
                data.set(JAVA_LONG, 0, min);
                data.set(JAVA_LONG, 8, max);
                data.set(JAVA_LONG, 16, flags);
                return LockErrors.classify("windows-x64", readError);
            }
            writes++;
            if (writeError != 0) return LockErrors.classify("windows-x64", writeError);
            min = data.get(JAVA_LONG, 0);
            max = data.get(JAVA_LONG, 8);
            assertEquals(flags, data.get(JAVA_LONG, 16));
            return MemoryLockResult.SUCCESS;
        }
    }

    /** Simulates getrlimit and a conditional setrlimit without changing the host. */
    @SuppressWarnings("java:S6665")
    private static final class Unix implements LockLimitCoordinator.Calls {
        long soft, hard;
        int error, writes;
        final LockLimitCoordinator manager = new LockLimitCoordinator(false, this);

        Unix(long soft, long hard) {
            this.soft = soft;
            this.hard = hard;
        }

        @Override
        public MemoryLockResult transfer(MemorySegment data, boolean write) {
            checkLayout(data);
            if (error != 0) return LockErrors.classify("linux-x64", error);
            if (write) {
                assertEquals(hard, data.get(JAVA_LONG, 8));
                assertEquals(soft, data.get(JAVA_LONG, 16));
                soft = data.get(JAVA_LONG, 0);
                assertTrue(soft >= 0 && (hard == -1 || soft <= hard));
                writes++;
            } else {
                data.set(JAVA_LONG, 0, soft);
                data.set(JAVA_LONG, 8, hard);
                data.set(JAVA_LONG, 16, 0);
            }
            return MemoryLockResult.SUCCESS;
        }

        MemoryLockLimits.Unix snapshot() {
            var report = manager.diagnostics(0, MemoryLockResult.NOT_REQUESTED);
            return assertInstanceOf(MemoryLockLimits.Unix.class, report.limits().orElseThrow());
        }
    }

    /** Exercises high bits, the Unix compare-before-write value and Windows flags without changing OS limits. */
    @Test
    void limitQueriesAndRestorationPreserveAllThreeWords() {
        long base = 1L << 34;
        var unix = new Unix(base, 3 * base);
        var original = unix.snapshot();
        assertEquals(MemorySize.ofBytes(base), original.softLimit());
        assertEquals(MemorySize.ofBytes(3 * base), original.hardLimit());
        var failure = LockErrors.classify("linux-x64", 12);
        assertEquals(MemoryLockStatus.QUOTA_EXCEEDED, unix.manager.explain(base + 1, failure).status());
        try (var lease = unix.manager.acquire(this, 2 * base)) {
            assertTrue(lease.result().succeeded());
            assertEquals(2 * base, unix.soft);
        }
        assertEquals(original, unix.snapshot());

        var windows = new Limits();
        windows.min = base;
        windows.max = 3 * base;
        windows.flags = (1L << 35) | 4L;
        var manager = new LockLimitCoordinator(true, windows);
        var report = manager.diagnostics(0, MemoryLockResult.NOT_REQUESTED);
        assertEquals(new MemoryLockLimits.Windows(MemorySize.ofBytes(base), MemorySize.ofBytes(3 * base),
                false, true), report.limits().orElseThrow());
        try (var lease = manager.acquire(this, 2 * base)) {
            assertTrue(lease.result().succeeded());
            assertTrue(windows.min >= 2 * base);
        }
        assertEquals(2, windows.writes);
        assertEquals(base, windows.min);
        assertEquals(3 * base, windows.max);
    }

    @Test
    void unixCombinesBudgetsCapsAtHardLimitAndRestoresEvenAfterPartialSuccess() {
        var unix = new Unix(MIB, 10 * MIB);
        var first = unix.manager.acquire(this, 7 * MIB);
        assertTrue(first.result().succeeded());
        assertEquals(7 * MIB, unix.soft);
        try (var second = unix.manager.acquire(this, 5 * MIB)) {
            assertEquals(MemoryLockStatus.QUOTA_EXCEEDED, second.result().status());
            assertEquals(10 * MIB, unix.soft);
            first.close();
            first.close();
            assertEquals(5 * MIB, unix.soft);
        }
        assertEquals(MIB, unix.soft);
        assertEquals(10 * MIB, unix.hard);
        assertEquals(4, unix.writes);
    }

    @Test
    void unixDistinguishesZeroUnlimitedAndLargerPreexistingLimits() {
        var unix = new Unix(0, -1);
        assertEquals(MemorySize.ZERO, unix.snapshot().softLimit());
        assertTrue(unix.snapshot().hardLimit().isUnlimited());
        try (var request = unix.manager.acquire(this, MIB + 1)) {
            assertTrue(request.result().succeeded());
            assertEquals(MIB + 1, unix.soft);
        }
        assertEquals(0, unix.soft);
        unix.soft = -1;
        try (var request = unix.manager.acquire(this, 8 * MIB)) {
            assertTrue(unix.snapshot().softLimit().isUnlimited());
            assertTrue(request.result().succeeded());
        }
        unix.soft = 32 * MIB;
        try (var request = unix.manager.acquire(this, MIB)) {
            assertTrue(request.result().succeeded());
            assertEquals(32 * MIB, unix.soft);
        }
        assertEquals(2, unix.writes);
    }

    @Test
    void unixExternalChangesAndQueryErrorsDoNotTriggerWrites() {
        var unix = new Unix(0, 8 * MIB);
        try (var request = unix.manager.acquire(this, MIB)) {
            assertTrue(request.result().succeeded());
            unix.soft = 3 * MIB;
            try (var conflict = unix.manager.acquire(this, MIB)) {
                assertEquals(MemoryLockStatus.EXTERNAL_CHANGE, conflict.result().status());
            }
        }
        assertEquals(3 * MIB, unix.soft);
        assertEquals(1, unix.writes);
        unix.error = 1;
        var report = unix.manager.diagnostics(0, MemoryLockResult.NOT_REQUESTED);
        assertTrue(report.limits().isEmpty());
        assertEquals(MemoryLockStatus.PERMISSION_DENIED, report.query().status());
        assertEquals(1, report.query().osError());
        assertEquals(MemoryLockStatus.EXTERNAL_CHANGE, LockErrors.classify("macos-x64", -3).status());
    }

    @Test
    void errnoIsRetainedAndAmbiguousFailuresStayUnclassifiedAsQuota() {
        var unix = new Unix(MIB, 4 * MIB);
        for (var system : new String[]{"linux-x64", "linux-arm64", "linux-musl-x64", "linux-musl-arm64", "macos-arm64", "macos-x64",
                "freebsd-x64", "freebsd-arm64"}) {
            var failure = LockErrors.classify(system, 12);
            var permission = LockErrors.classify(system, 1);
            assertSame(permission, unix.manager.explain(2 * MIB, permission));
            assertSame(failure, unix.manager.explain(MIB, failure));
            var limited = unix.manager.explain(MIB + 1, failure);
            assertEquals(MemoryLockStatus.QUOTA_EXCEEDED, limited.status());
            assertEquals(12, limited.osError());
            unix.error = 1;
            assertSame(failure, unix.manager.explain(2 * MIB, failure));
            unix.error = 0;
        }
        unix.soft = unix.hard = -1;
        var shortage = LockErrors.classify("macos-arm64", 35);
        assertSame(shortage, unix.manager.explain(8 * MIB, shortage));
    }

    @Test
    void concurrentBudgetsShareOneMarginAndReleaseOutOfOrder() throws Exception {
        var limits = new Limits();
        var manager = new LockLimitCoordinator(true, limits);
        try (var pool = Executors.newFixedThreadPool(2)) {
            var first = pool.submit(() -> manager.acquire(this, 8 * MIB));
            var second = pool.submit(() -> manager.acquire(this, 16 * MIB));
            var a = first.get();
            var b = second.get();
            assertTrue(a.result().succeeded());
            assertTrue(b.result().succeeded());
            assertEquals(28 * MIB, limits.min);
            assertEquals(limits.min, limits.max);
            a.close();
            a.close();
            assertEquals(20 * MIB, limits.min);
            b.close();
            assertEquals(204800, limits.min);
            assertEquals(1413120, limits.max);
        }
    }

    @Test
    void respectsHardCapsAndPreservesLargerLimits() {
        var limits = new Limits();
        var manager = new LockLimitCoordinator(true, limits);
        limits.flags = 5;
        limits.min = 6 * MIB;
        limits.max = 12 * MIB;
        try (var small = manager.acquire(this, MIB);
                var denied = manager.acquire(this, 8 * MIB);
                var huge = manager.acquire(this, Long.MAX_VALUE)) {
            assertTrue(small.result().succeeded());
            assertEquals(0, limits.writes);
            assertEquals(MemoryLockStatus.QUOTA_EXCEEDED, denied.result().status());
            assertEquals(denied.result(), huge.result());
        }
        try (var allowed = manager.acquire(this, 3 * MIB + 1)) {
            assertTrue(allowed.result().succeeded());
            assertEquals(7 * MIB + 65536, limits.min);
            assertEquals(12 * MIB, limits.max);
        }
        assertEquals(6 * MIB, limits.min);
        assertEquals(12 * MIB, limits.max);
        assertEquals(2, limits.writes);
    }

    @Test
    void failedAttemptsDoNotReserveCapacityOrUndoExternalChanges() {
        var limits = new Limits();
        var manager = new LockLimitCoordinator(true, limits);
        limits.readError = 5;
        try (var denied = manager.acquire(this, MIB)) {
            assertEquals(MemoryLockStatus.PERMISSION_DENIED, denied.result().status());
            assertEquals(5, denied.result().osError());
            assertEquals(0, limits.writes);
        }
        limits.readError = 0;
        limits.writeError = 1314;
        try (var denied = manager.acquire(this, MIB)) {
            assertEquals(MemoryLockStatus.PERMISSION_DENIED, denied.result().status());
            assertEquals(1314, denied.result().osError());
        }
        limits.writeError = 0;
        try (var active = manager.acquire(this, MIB)) {
            assertTrue(active.result().succeeded());
            assertEquals(5 * MIB, limits.min);
            limits.max = 64 * MIB;
            try (var later = manager.acquire(this, MIB)) {
                assertEquals(MemoryLockStatus.EXTERNAL_CHANGE, later.result().status());
            }
        }
        assertEquals(64 * MIB, limits.max);
        assertEquals(2, limits.writes);
    }

    @Test
    void rejectedIncreaseDoesNotAffectTheEarlierLease() {
        var limits = new Limits();
        var manager = new LockLimitCoordinator(true, limits);
        try (var first = manager.acquire(this, MIB)) {
            assertTrue(first.result().succeeded());
            limits.writeError = 1453;
            try (var rejected = manager.acquire(this, 2 * MIB)) {
                assertEquals(MemoryLockStatus.QUOTA_EXCEEDED, rejected.result().status());
                assertEquals(5 * MIB, limits.min);
            }
            limits.writeError = 0;
            try (var later = manager.acquire(this, MIB)) {
                assertTrue(later.result().succeeded());
                assertEquals(6 * MIB, limits.min);
            }
            assertEquals(5 * MIB, limits.min);
        }
        assertEquals(204800, limits.min);
    }

    @Test
    @SuppressWarnings("resource")
    void failedRestorationReportsCleanupAndAllowsANewBaseline() {
        var limits = new Limits();
        var manager = new LockLimitCoordinator(true, limits);
        var lease = manager.acquire(this, MIB);
        limits.writeError = 5;
        var failure = assertThrows(MemoryLockException.class, lease::close);
        assertEquals(FailureStage.CLEANUP, failure.stage());
        assertEquals(5, failure.result().osError());
        limits.writeError = 0;
        try (var next = manager.acquire(this, 2 * MIB)) {
            assertTrue(next.result().succeeded());
            assertEquals(6 * MIB, limits.min);
        }
        assertEquals(5 * MIB, limits.min);
    }

    @Test
    void interpretsErrorsByPlatform() {
        assertEquals(MemoryLockStatus.QUOTA_EXCEEDED, LockErrors.classify("windows-arm64", 1453).status());
        assertEquals(MemoryLockStatus.UNSUPPORTED, LockErrors.classify("windows-x64", 50).status());
        assertEquals(MemoryLockStatus.INSUFFICIENT_MEMORY, LockErrors.classify("linux-arm64", 12).status());
        assertEquals(MemoryLockStatus.UNSUPPORTED, LockErrors.classify("macos-arm64", 78).status());
        assertEquals(MemoryLockStatus.PERMISSION_DENIED, LockErrors.classify("freebsd-x64", 1).status());
        assertEquals(MemoryLockStatus.FAILED, LockErrors.classify("windows-x64", 42).status());
        assertEquals(42, LockErrors.classify("windows-x64", 42).osError());
    }

    @Test
    void liveBridgeRestoresLimitsOnlyAfterOutstandingWorkspaceCloses() {
        var original = current();
        var params = Argon2Parameters.builder().memory(MemorySize.ofKiB(1024)).build();
        try (var runtime = Argon2Runtime.builder().workerThreads(1)
                .workspaceMemoryBudget(MemorySize.ofMiB(2))
                .workspaceMemoryLock(MemoryLock.BEST_EFFORT)
                .adjustMemoryLockLimits(true).build();
                var memory = runtime.allocateWorkspace(params)) {
            var adjustment = runtime.memoryLockAdjustment();
            assertNotEquals(MemoryLockStatus.NOT_REQUESTED, adjustment.status());
            var during = current();
            var diagnostic = runtime.memoryLockDiagnostics();
            assertEquals(MemorySize.ofMiB(2), diagnostic.requestedAllowance());
            assertEquals(adjustment, diagnostic.adjustment());
            assertTrue(diagnostic.query().succeeded());
            if (Native.PLATFORM.startsWith("windows-")) {
                var windows = assertInstanceOf(MemoryLockLimits.Windows.class, diagnostic.limits().orElseThrow());
                assertEquals(during.min, windows.minimum().toBytes());
                assertEquals(during.max, windows.maximum().toBytes());
                if (adjustment.succeeded()) assertTrue(during.min >= 6 * MIB);
            } else {
                var unix = assertInstanceOf(MemoryLockLimits.Unix.class, diagnostic.limits().orElseThrow());
                assertEquals(original.max, during.max);
                assertEquals(during.min == -1, unix.softLimit().isUnlimited());
                assertEquals(during.max == -1, unix.hardLimit().isUnlimited());
                if (adjustment.succeeded()) assertTrue(unix.softLimit().isUnlimited() || during.min >= 2 * MIB);
                if (original.min != -1) assertTrue(during.min >= original.min);
            }
            assertEquals(memory.memoryLockResult().succeeded(), memory.isLocked());
            runtime.close();
            assertEquals(during, current());
        }
        assertEquals(original, current());
    }

    @SuppressWarnings("java:S6665")
    private record Snapshot(long min, long max, long flags) {}

    private static Snapshot current() {
        try (var arena = Arena.ofConfined()) {
            var data = arena.allocate(JAVA_LONG, 3);
            assertTrue(Native.get().lockLimits(data, false).succeeded());
            return new Snapshot(data.get(JAVA_LONG, 0), data.get(JAVA_LONG, 8), data.get(JAVA_LONG, 16));
        }
    }
}
