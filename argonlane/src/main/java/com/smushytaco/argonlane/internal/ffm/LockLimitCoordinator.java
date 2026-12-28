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

import com.smushytaco.argonlane.exception.MemoryLockException;
import com.smushytaco.argonlane.internal.Buffers;
import com.smushytaco.argonlane.internal.jfr.Events;
import com.smushytaco.argonlane.memory.MemoryBudget;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.*;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.Objects;
import java.util.Optional;

import static java.lang.foreign.ValueLayout.JAVA_LONG;

/**
 * Coordinates process limits among runtimes sharing this native bridge.
 * Only runtime creation and final release can change the limits.
 */
public final class LockLimitCoordinator {
    private static final LockLimitCoordinator PROCESS = new LockLimitCoordinator(
            Native.PLATFORM.startsWith("windows-"), (limits, write) -> Native.get().lockLimits(limits, write));
    private static final long HARD_MIN = 1;
    private static final long HARD_MAX = 4;
    private static final long HEADROOM = 4L << 20;
    private static final long GRANULARITY = Buffers.LOCK_ALIGNMENT;
    private static final long UNLIMITED = -1;

    @FunctionalInterface
    interface Calls {
        MemoryLockResult transfer(MemorySegment limits, boolean write);
    }

    /** The bridge normalizes Unix infinity to all ones. Only Windows supplies flags. */
    private record Limits(long minimum, long maximum, long flags) {
        private static final long MINIMUM_OFFSET = 0;
        private static final long MAXIMUM_OFFSET = MINIMUM_OFFSET + JAVA_LONG.byteSize();
        private static final long FLAGS_OR_PREVIOUS_OFFSET = MAXIMUM_OFFSET + JAVA_LONG.byteSize();
        private static final long SIZE = FLAGS_OR_PREVIOUS_OFFSET + JAVA_LONG.byteSize();

        /** Allocates the three aligned words shared with the native al_lock_limits function. */
        static MemorySegment allocate(Arena arena) {
            return arena.allocate(SIZE, JAVA_LONG.byteAlignment());
        }

        /** Reads a successful query while the calling arena is open. */
        static Limits read(MemorySegment data) {
            return new Limits(data.get(JAVA_LONG, MINIMUM_OFFSET), data.get(JAVA_LONG, MAXIMUM_OFFSET),
                    data.get(JAVA_LONG, FLAGS_OR_PREVIOUS_OFFSET));
        }

        /** Writes Windows flags or the expected previous Unix soft limit into the third word. */
        void store(MemorySegment data, boolean windows, long previous) {
            data.set(JAVA_LONG, MINIMUM_OFFSET, minimum);
            data.set(JAVA_LONG, MAXIMUM_OFFSET, maximum);
            data.set(JAVA_LONG, FLAGS_OR_PREVIOUS_OFFSET, windows ? flags : previous);
        }

        private static MemoryBudget limit(long value) {
            return value == UNLIMITED ? MemorySize.UNLIMITED : MemorySize.ofBytes(value);
        }

        MemoryLockLimits snapshot(boolean windows) {
            if (windows) return new MemoryLockLimits.Windows(MemorySize.ofBytes(minimum), MemorySize.ofBytes(maximum),
                    (flags & HARD_MIN) != 0, (flags & HARD_MAX) != 0);
            return new MemoryLockLimits.Unix(limit(minimum), limit(maximum));
        }

        boolean exceedsSoftLimit(long bytes) {
            return minimum != UNLIMITED && bytes > minimum;
        }
    }

    private final boolean windows;
    private final Calls calls;
    private long total;
    private @Nullable Limits original;
    private @Nullable Limits applied;

    LockLimitCoordinator(boolean windows, Calls calls) {
        this.windows = windows;
        this.calls = calls;
    }

    /**
     * Reads fresh limits without changing the process or claiming an allowance.
     * @param bytes budget requested at construction, or zero when disabled
     * @param adjustment initial adjustment outcome
     * @return snapshot including any OS query error
     */
    public static MemoryLockDiagnostics inspect(long bytes, MemoryLockResult adjustment) {
        return PROCESS.diagnostics(bytes, adjustment);
    }

    synchronized MemoryLockDiagnostics diagnostics(long bytes, MemoryLockResult adjustment) {
        try (var arena = Arena.ofConfined()) {
            var data = Limits.allocate(arena);
            var query = calls.transfer(data, false);
            var limits = query.succeeded() ? Optional.of(Limits.read(data).snapshot(windows))
                    : Optional.<MemoryLockLimits>empty();
            return new MemoryLockDiagnostics(MemorySize.ofBytes(bytes), adjustment, query, limits);
        }
    }

    /** Consult the soft limit only for ambiguous failures of an actual Unix lock. */
    static MemoryLockResult lockFailure(long bytes, MemoryLockResult failure) {
        return PROCESS.explain(bytes, failure);
    }

    MemoryLockResult explain(long bytes, MemoryLockResult failure) {
        if (windows || failure.status() != MemoryLockStatus.INSUFFICIENT_MEMORY) return failure;
        try (var arena = Arena.ofConfined()) {
            var data = Limits.allocate(arena);
            if (calls.transfer(data, false).succeeded() && Limits.read(data).exceedsSoftLimit(bytes))
                return new MemoryLockResult(MemoryLockStatus.QUOTA_EXCEEDED, failure.osError());
            return failure;
        } catch (OutOfMemoryError _) {
            // Diagnostic allocation failure cannot replace the original OS result.
            return failure;
        }
    }

    /**
     * Acquires a process allowance. A failed request never grants a lock.
     * @param owner runtime owning this reservation
     * @param bytes resolved runtime budget
     * @return lease with the adjustment outcome
     */
    public static Lease request(Object owner, long bytes) {
        return PROCESS.acquire(owner, bytes);
    }

    @SuppressWarnings("java:S2093")
    synchronized Lease acquire(Object owner, long bytes) {
        if (bytes <= 0) throw new IllegalArgumentException("Expected a positive memory budget");
        var release = new Release(this, bytes);
        var cleanup = Native.CLEANER.register(owner, release);
        try {
            if (bytes > Long.MAX_VALUE - total) return new Lease(quota(), null);
            var outcome = resize(total + bytes);
            if (!outcome.succeeded()) return new Lease(outcome, null);
            total += bytes;
            // A capped Unix increase still needs a lease to restore the original soft limit.
            if (!windows && Objects.requireNonNull(applied).exceedsSoftLimit(total)) outcome = quota();
            release.active = true;
            return new Lease(outcome, cleanup);
        } finally {
            if (!release.active) cleanup.clean();
            Reference.reachabilityFence(owner);
        }
    }

    private synchronized void release(long bytes) {
        total -= bytes;
        try {
            var outcome = resize(total);
            // External changes have priority. Never revert a later decision by the host.
            if (!outcome.succeeded() && outcome.status() != MemoryLockStatus.EXTERNAL_CHANGE)
                throw Events.failure(new MemoryLockException(FailureStage.CLEANUP, outcome));
        } finally {
            if (total == 0) {
                original = null;
                applied = null;
            }
        }
    }

    private static MemoryLockResult quota() {
        return new MemoryLockResult(MemoryLockStatus.QUOTA_EXCEEDED, 0);
    }

    private MemoryLockResult resize(long next) {
        try (var arena = Arena.ofConfined()) {
            var data = Limits.allocate(arena);
            var query = calls.transfer(data, false);
            if (!query.succeeded()) return query;
            var current = Limits.read(data);
            if (applied != null && !applied.equals(current))
                return new MemoryLockResult(MemoryLockStatus.EXTERNAL_CHANGE, 0);
            var baseline = original == null ? current : original;
            var target = target(baseline, next);
            if (target == null) return quota();
            if (!current.equals(target)) {
                target.store(data, windows, current.minimum);
                var update = calls.transfer(data, true);
                if (!update.succeeded()) return update;
            }
            original = baseline;
            applied = target;
            return MemoryLockResult.SUCCESS;
        }
    }

    private @Nullable Limits target(Limits baseline, long next) {
        if (next == 0) return baseline;
        if (!windows) {
            if (!baseline.exceedsSoftLimit(next)) return baseline;
            long soft = baseline.maximum == UNLIMITED ? next : Math.min(next, baseline.maximum);
            // Some Unix targets use the largest signed long as their infinity sentinel.
            if (soft == Long.MAX_VALUE) return null;
            return new Limits(soft, baseline.maximum, 0);
        }
        if (next > Long.MAX_VALUE - HEADROOM - GRANULARITY) return null;
        long needed = (next + HEADROOM + GRANULARITY - 1) & -GRANULARITY;
        if (needed <= baseline.minimum) return baseline;
        if ((baseline.flags & HARD_MAX) != 0 && needed > baseline.maximum) return null;
        return new Limits(needed, Math.max(needed, baseline.maximum), baseline.flags);
    }

    /** A detached cleaner action must never retain the owning runtime. */
    private static final class Release implements Runnable {
        private final LockLimitCoordinator coordinator;
        private final long bytes;
        private volatile boolean active;

        Release(LockLimitCoordinator coordinator, long bytes) {
            this.coordinator = coordinator;
            this.bytes = bytes;
        }

        @Override
        public void run() {
            if (active) coordinator.release(bytes);
        }
    }

    /**
     * One runtime's contribution, removed at most once.
     * @param result initial request outcome
     * @param cleanup idempotent release for a successful reservation
     */
    public record Lease(MemoryLockResult result, Cleaner.@Nullable Cleanable cleanup) implements AutoCloseable {
        /** Drops the allowance and restores the previous limits when still owned. */
        @Override
        public void close() {
            if (cleanup != null) cleanup.clean();
        }
    }
}
