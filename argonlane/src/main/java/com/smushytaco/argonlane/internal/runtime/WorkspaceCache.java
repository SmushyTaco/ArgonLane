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

package com.smushytaco.argonlane.internal.runtime;

import com.smushytaco.argonlane.internal.Access;
import com.smushytaco.argonlane.internal.jfr.Events;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.WorkspaceCacheStats;
import org.jspecify.annotations.Nullable;

import java.lang.invoke.MethodHandles;
import java.util.ArrayDeque;
import java.util.Objects;
import java.util.function.Consumer;

/** Exact-size, runtime-private cache. The owning runtime serializes all transitions. */
public final class WorkspaceCache {
    private static final Access.Memory MEMORY_ACCESS = Access.MEMORY.get(MethodHandles.lookup());

    /** Exact matches expire at the deadline. Disabled expiration never reads the timestamp. */
    static boolean isReusable(Argon2Workspace space, long requested, long now, long timeout) {
        return space.size().toBytes() == requested && (timeout == 0 || now - MEMORY_ACCESS.cachedAt(space) < timeout);
    }

    private static final int INDEX_THRESHOLD = 32;
    private final Storage linear;
    private Storage idle;
    private final int limit;
    private final long budget;
    private long bytes;
    private long charge;
    private long hits;
    private long misses;
    private long unusedCheckouts;
    private long evictions;

    private final Consumer<Argon2Workspace> disposal;

    /** Creates a cache with entry and memory limits and a disposal callback. */
    public WorkspaceCache(int limit, long budget, Consumer<Argon2Workspace> disposal) {
        this.disposal = disposal;
        this.limit = limit;
        linear = limit < INDEX_THRESHOLD ? new WorkspaceRing(limit) : new Expandable();
        idle = linear;
        this.budget = budget;
    }

    /** Returns the logical size of idle workspaces in bytes. */
    public long bytes() { return bytes; }

    /** Returns the allocated size of idle workspaces including alignment overhead. */
    public long charge() { return charge; }

    /** Captures the current retention and eviction statistics. */
    public WorkspaceCacheStats snapshot() {
        return new WorkspaceCacheStats(idle.size(), MemorySize.ofBytes(charge), hits, misses, unusedCheckouts, evictions);
    }

    private void debit(Argon2Workspace space) {
        bytes -= space.size().toBytes();
        charge -= space.allocationSize().toBytes();
    }

    /** Storage transitions are separate from accounting and disposal. */
    sealed interface Storage permits WorkspaceRing, Expandable, WorkspaceIndex {
        /** Returns the number of idle workspaces, including any pending expiration. */
        int size();

        /** Counts the shortest FIFO prefix covering a positive charge, without detaching it. */
        int countToFree(long bytes);

        /** Appends an erased workspace after the owner has checked both limits. */
        void addLast(Argon2Workspace space);

        /** Returns the oldest workspace without removing it, or null when empty. */
        @Nullable Argon2Workspace peekFirst();

        /** Removes the oldest entry from a nonempty cache for eviction or expiration. */
        Argon2Workspace removeFirst();

        /** Removes the most recent return for shutdown, or returns null when empty. */
        @Nullable Argon2Workspace pollLast();

        /**
         * Removes the oldest eligible exact match, leaving expired entries for disposal.
         * @param requested required workspace size in bytes
         * @param now current monotonic time in nanoseconds, ignored when expiration is off
         * @param timeout idle lifetime in nanoseconds, zero to disable expiration
         * @return a checked-out workspace or null on a miss
         */
        @Nullable Argon2Workspace claim(long requested, long now, long timeout);
    }

    /** Promote on actual demand. Uniform traffic can keep taking the head in constant time. */
    private final class Expandable implements Storage {
        private final ArrayDeque<Argon2Workspace> queue = new ArrayDeque<>();

        @Override public int size() { return queue.size(); }

        @Override
        public int countToFree(long bytes) {
            int count = 0;
            for (var space : queue) {
                count++;
                bytes -= space.allocationSize().toBytes();
                if (bytes <= 0) break;
            }
            return count;
        }

        @Override public void addLast(Argon2Workspace space) { queue.addLast(space); }
        @Override public @Nullable Argon2Workspace peekFirst() { return queue.peekFirst(); }
        @Override public Argon2Workspace removeFirst() { return queue.removeFirst(); }
        @Override public @Nullable Argon2Workspace pollLast() { return queue.pollLast(); }

        @Override
        public @Nullable Argon2Workspace claim(long requested, long now, long timeout) {
            var first = queue.peekFirst();
            if (first == null) return null;
            if (isReusable(first, requested, now, timeout))
                return queue.removeFirst();
            if (queue.size() < INDEX_THRESHOLD) {
                for (var it = queue.iterator(); it.hasNext();) {
                    var space = it.next();
                    if (isReusable(space, requested, now, timeout)) {
                        it.remove();
                        return space;
                    }
                }
                return null;
            }
            idle = new WorkspaceIndex(queue);
            queue.clear();
            return idle.claim(requested, now, timeout);
        }
    }

    /** Transfers an exact-size checkout to an admitted operation without disposing other entries. */
    public @Nullable Argon2Workspace claim(long requested, long timeout) {
        var match = idle.claim(requested, timeout == 0 ? 0 : System.nanoTime(), timeout);
        if (match != null) debit(match);
        return match;
    }

    /** Disposes erased storage on the caller's thread outside the runtime monitor. */
    public void dispose(Argon2Workspace space) {
        disposal.accept(space);
    }

    /**
     * Disposes one erased workspace outside the runtime monitor so remaining cleanup can proceed.
     * The caller owns memory accounting and rethrows the first failure after cleanup.
     *
     * @param space detached workspace to dispose
     * @param failure original failure, or null if no earlier operation failed
     * @return the original failure with any distinct disposal failure suppressed, the first
     *         disposal failure, or null if both the operation and cleanup succeeded
     */
    @SuppressWarnings("java:S1181")
    public @Nullable Throwable disposeCollectingFailure(Argon2Workspace space, @Nullable Throwable failure) {
        try {
            dispose(space);
        } catch (RuntimeException | Error cleanup) {
            return CleanupFailures.combine(failure, cleanup);
        }
        return failure;
    }

    /** Detached victims. Until close completes the runtime owns the full charge. */
    public final class Eviction {
        private final Argon2Workspace first;
        private final @Nullable Argon2Workspace @Nullable [] rest;
        private long extraBytes;
        private long extraCharge;

        /** Allocate the entire batch before changing ownership. The common case needs no array. */
        @SuppressWarnings("resource")
        private Eviction(int count) {
            rest = count > 1 ? new Argon2Workspace[count - 1] : null;
            first = detachFirst();
            if (rest != null) {
                for (int i = 0; i < rest.length; i++) rest[i] = detachFirst();
            }
        }

        public long bytes() { return extraBytes; }
        public long charge() { return extraCharge; }

        /** Debits the oldest victim under the runtime monitor. */
        private Argon2Workspace detachFirst() {
            var victim = evictFirst();
            extraBytes += victim.size().toBytes();
            extraCharge += victim.allocationSize().toBytes();
            return victim;
        }

        /** Attempts every release and preserves the first failure. */
        public void disposeAll() {
            var failure = disposeCollectingFailure(first, null);
            if (rest != null) {
                for (var space : rest) failure = disposeCollectingFailure(Objects.requireNonNull(space), failure);
            }
            CleanupFailures.rethrow(failure);
        }
    }

    /** Detaches enough idle memory to admit a new allocation or return an existing one.
     * For admission, the incoming reservation covers the overlapping part of the old charge.
     * The new allocation cannot start until all victims have been disposed. */
    public @Nullable Eviction detach(long remaining, long incomingBytes, long incomingCharge, boolean returning) {
        int slots = returning ? limit - 1 : limit;
        if (charge <= remaining && idle.size() <= slots) return null;
        int count = Math.max(1, idle.size() - slots);
        if (charge - Objects.requireNonNull(idle.peekFirst()).allocationSize().toBytes() > remaining) {
            int byCharge = remaining <= 0 ? idle.size() : idle.countToFree(charge - remaining);
            count = Math.max(count, byCharge);
        }
        var batch = new Eviction(count);
        if (idle.size() == 0) idle = linear;
        batch.extraBytes = Math.max(0, batch.extraBytes - incomingBytes);
        batch.extraCharge = Math.max(0, batch.extraCharge - incomingCharge);
        return batch;
    }

    /** Makes room for a previously admitted workspace without evicting more than once per return. */
    public @Nullable Eviction makeRoom(Argon2Workspace space) {
        return detach(budget - space.allocationSize().toBytes(), 0, 0, true);
    }

    /** Finishes the accounting for one admission, even when the key lookup failed. */
    public void recordAdmission(boolean checkedOut, boolean attempted) {
        if (attempted) {
            if (checkedOut) hits++;
            else misses++;
        } else if (checkedOut) {
            unusedCheckouts++;
        }
    }

    /** Checks only immutable limits, so the caller can decide before entering the runtime monitor. */
    public boolean fits(long allocationBytes) {
        return limit > 0 && allocationBytes <= budget;
    }

    /** Cache erased private scratch. A zero timeout skips timestamp collection entirely. */
    public boolean offer(Argon2Workspace space, long timeout) {
        if (idle.size() >= limit || space.allocationSize().toBytes() > budget - charge) return false;
        MEMORY_ACCESS.event(space, Events.Action.CACHE);
        if (timeout != 0) MEMORY_ACCESS.cachedAt(space, System.nanoTime());
        idle.addLast(space);
        charge += space.allocationSize().toBytes();
        bytes += space.size().toBytes();
        return true;
    }

    /** Remaining time for the oldest return, zero when due and negative when empty. */
    public long remaining(long timeout) {
        var first = idle.peekFirst();
        return first == null ? -1 : Math.max(0, timeout - (System.nanoTime() - MEMORY_ACCESS.cachedAt(first)));
    }

    /** Removes the oldest expired workspace under the runtime monitor. */
    public Argon2Workspace expireFirst() {
        var space = evictFirst();
        if (idle.size() == 0) idle = linear;
        return space;
    }

    /** Both expiration and capacity pressure debit and report each victim exactly once. */
    private Argon2Workspace evictFirst() {
        var space = idle.removeFirst();
        debit(space);
        evictions++;
        MEMORY_ACCESS.event(space, Events.Action.EVICT);
        return space;
    }

    /** Removes one idle allocation for shutdown without recording a replacement eviction. */
    public @Nullable Argon2Workspace takeLast() {
        var space = idle.pollLast();
        if (idle.size() == 0) idle = linear;
        if (space != null) debit(space);
        return space;
    }
}
