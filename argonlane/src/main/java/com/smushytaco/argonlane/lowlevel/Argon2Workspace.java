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

package com.smushytaco.argonlane.lowlevel;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.MemoryAllocationException;
import com.smushytaco.argonlane.exception.MemoryLockException;
import com.smushytaco.argonlane.internal.Access;
import com.smushytaco.argonlane.internal.Buffers;
import com.smushytaco.argonlane.internal.ffm.AllocationCleanup;
import com.smushytaco.argonlane.internal.ffm.Native;
import com.smushytaco.argonlane.internal.jfr.Events;
import com.smushytaco.argonlane.internal.runtime.WorkspaceIndex;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordBuffers;
import com.smushytaco.argonlane.platform.FailureStage;
import com.smushytaco.argonlane.platform.MemoryLockResult;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandles;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.lang.ref.WeakReference;
import java.util.Objects;
import java.util.function.Consumer;

/** Exclusive native scratch space. Ordinary derivation wipes it before returning. */
public final class Argon2Workspace implements AutoCloseable {
    static {
        Access.MEMORY.bind(MethodHandles.lookup(), new Access.Memory() {
            @Override
            public Argon2LowLevel lowLevel(Argon2 engine) {
                return new Argon2LowLevel(engine);
            }

            @Override
            public Argon2Blocks blocks(Argon2Workspace space) {
                return new Argon2Blocks(space);
            }

            @Override
            public long allocationBytes(long bytes, MemoryLock lock) {
                return Argon2Workspace.allocationBytes(bytes, lock);
            }

            @Override
            public Argon2Workspace allocate(Argon2Parameters parameters, MemoryLock lock, Argon2Runtime runtime, Arena arena) {
                return Argon2Workspace.allocate(parameters, lock, runtime, arena);
            }

            @Override
            public void use(Argon2Workspace space, Consumer<MemorySegment> action) {
                space.use(action);
            }

            @Override
            public void closeErased(Argon2Workspace space) {
                space.closeErased();
            }

            @Override
            public void event(Argon2Workspace space, Events.Action action) {
                space.cacheEvent(action);
            }

            @Override
            public long cachedAt(Argon2Workspace space) {
                return space.cachedAt;
            }

            @Override
            public void cachedAt(Argon2Workspace space, long timestamp) {
                space.cachedAt = timestamp;
            }

            @Override
            public WorkspaceIndex.@Nullable Link link(Argon2Workspace space) {
                return space.cacheLink;
            }

            @Override
            public void link(Argon2Workspace space, WorkspaceIndex.Link link) {
                space.cacheLink = link;
            }

            @Override
            public <T> boolean verifyTag(Argon2LowLevel low, MemorySegment password, MemorySegment salt,
                    T expected, int length, Access.TagCopy<T> copy) {
                return low.verifyTag(password, salt, expected, length, copy);
            }

            @Override
            public <T> boolean admittedVerification(Argon2LowLevel low, MemorySegment pool, Access.Operation call,
                    MemorySegment password, MemorySegment salt, T expected, int length, Access.TagCopy<T> copy, long charge) {
                return low.admittedVerification(pool, call, password, salt, expected, length, copy, charge);
            }

            @Override
            public byte[] admittedTag(Argon2LowLevel low, MemorySegment pool, Access.Operation call,
                        MemorySegment password, MemorySegment salt, int length, long charge) {
                return low.admittedTag(pool, call, password, salt, length, charge);
            }
        });
    }

    /** Avoid initializing the engine for standalone workspace allocation. */
    private static final class Refunds {
        private static final Access.Engine ENGINE_ACCESS = Access.ENGINE.get(MethodHandles.lookup());
    }

    private final @Nullable Arena arena;
    private final @Nullable Argon2Workspace parent;
    private final MemorySegment segment;
    private final MemorySize size;
    private final MemorySize allocationSize;
    private final MemoryLockResult lockResult;
    private final boolean locked;
    private final MemoryLock policy;
    private final Cleaner.@Nullable Cleanable cleanup;
    private final Access.@Nullable Ticket ticket;
    private @Nullable WeakReference<Argon2Workspace> lease;
    private long leasedBytes;
    private boolean used;
    final @Nullable Argon2Runtime reservation;
    private boolean closed;
    private boolean busy;
    /** Monotonic return time, used only while idle under the owning runtime monitor. */
    long cachedAt;
    /** Allocated only for private scratch returned to an indexed cache. */
    WorkspaceIndex.@Nullable Link cacheLink;

    @SuppressWarnings("java:S1181")
    private Argon2Workspace(
            @Nullable Arena owner,
            MemorySegment memory,
            MemorySize size,
            MemorySize allocationSize,
            MemoryLock lock,
            @Nullable Argon2Runtime reservation) {
        parent = null;
        this.reservation = reservation;
        arena = owner;
        segment = memory;
        this.size = size;
        this.allocationSize = allocationSize;
        policy = lock;
        lockResult = lock == MemoryLock.OFF ? MemoryLockResult.NOT_REQUESTED : Native.get().lockResult(memory, true);
        locked = lockResult.succeeded();
        if (!locked && lock == MemoryLock.REQUIRED)
            throw Events.failure(new MemoryLockException(FailureStage.ALLOCATE, lockResult));
        ticket = reservation == null ? null : Refunds.ENGINE_ACCESS.reserve(reservation, size.toBytes(), allocationSize.toBytes());
        try {
            Events.workspace(owner == null ? Events.Action.WRAP : Events.Action.ALLOCATE,
                    memory.byteSize(), allocationSize.toBytes(), policy, locked);
            cleanup = owner == null ? null : AllocationCleanup.register(this, owner, memory, locked, ticket);
        } catch (RuntimeException | Error failure) {
            if (ticket != null) ticket.cancel();
            if (locked) Native.get().lock(memory, false);
            throw failure;
        }
    }

    /**
     * Allocates the aligned block count on the native heap.
     *
     * @param p Argon2 parameters
     * @return new storage owned by the caller
     * @throws MemoryAllocationException if native storage cannot be allocated
     */
    public static Argon2Workspace allocate(Argon2Parameters p) {
        return allocate(p, MemoryLock.OFF);
    }

    /**
     * Allocates a workspace with explicit locking policy.
     *
     * @param p Argon2 parameters
     * @param lock page locking policy
     * @return new storage owned by the caller
     * @throws MemoryAllocationException if native storage cannot be allocated
     * @throws MemoryLockException if required page locking fails
     */
    public static Argon2Workspace allocate(Argon2Parameters p, MemoryLock lock) {
        return allocate(p, lock, null, Arena.ofShared());
    }

    /** Exact allocation request including rounding and the maximum alignment offset. */
    static long allocationBytes(long bytes, MemoryLock lock) {
        long alignment = alignment(lock);
        if (bytes > Long.MAX_VALUE - (alignment - 1))
            throw new IllegalArgumentException("Aligned allocation exceeds the supported size");
        long rounded = (bytes + (alignment - 1)) & -alignment;
        return rounded + alignment - 1;
    }

    private static long alignment(MemoryLock lock) {
        return lock == MemoryLock.OFF ? Argon2Blocks.BLOCK_ALIGNMENT : Buffers.LOCK_ALIGNMENT;
    }

    /** Takes ownership of a fresh shared arena, including on setup failure. */
    @SuppressWarnings("java:S1181")
    static Argon2Workspace allocate(
            Argon2Parameters p, MemoryLock lock, @Nullable Argon2Runtime reservation, Arena arena) {
        try {
            var size = p.workspaceSize();
            Objects.requireNonNull(lock);
            var charge = MemorySize.ofBytes(allocationBytes(size.toBytes(), lock));
            var memory = Buffers.allocateWorkspace(arena, size.toBytes(), charge.toBytes(), alignment(lock));
            return new Argon2Workspace(arena, memory, size, charge, lock, reservation);
        } catch (RuntimeException | Error e) {
            arena.close();
            throw e;
        }
    }

    /**
     * Borrows exclusive writable native memory aligned to {@link Argon2Blocks#BLOCK_ALIGNMENT}
     * bytes. Keep its arena open until the workspace is closed.
     *
     * @param memory exclusive working memory
     * @return a view that clears the borrowed storage on close
     */
    public static Argon2Workspace wrap(MemorySegment memory) {
        if (!memory.isNative()
                || memory.isReadOnly()
                || memory.address() == 0
                || memory.address() % Argon2Blocks.BLOCK_ALIGNMENT != 0
                || memory.byteSize() == 0
                || memory.byteSize() % Argon2Blocks.BLOCK_BYTES != 0
                || !Buffers.isAccessible(memory))
            throw new IllegalArgumentException("Expected writable aligned native blocks");
        return new Argon2Workspace(null, memory, MemorySize.ofBytes(memory.byteSize()),
                MemorySize.ZERO, MemoryLock.OFF, null);
    }

    /** Borrows the prefix while the parent is exclusively leased. */
    private Argon2Workspace(Argon2Workspace owner, long bytes) {
        parent = owner;
        arena = null;
        cleanup = null;
        ticket = null;
        reservation = owner.reservation;
        policy = owner.policy;
        lockResult = owner.lockResult;
        locked = owner.locked;
        segment = owner.segment.asSlice(0, bytes);
        size = bytes == owner.size.toBytes() ? owner.size : MemorySize.ofBytes(bytes);
        allocationSize = MemorySize.ZERO;
        Events.workspace(Events.Action.WRAP, bytes, 0, policy, locked);
    }

    /**
     * Exclusively leases the prefix needed by a smaller or equal profile. Closing the
     * view clears that prefix and returns access to this workspace. The tail remains
     * untouched until the owner is cleared or closed. The original allocation, page lock
     * and any runtime reservation stay with the owner. Use try-with-resources.
     *
     * @param parameters profile defining the exact size of the view
     * @return a borrowed workspace with no separate allocation charge
     * @throws IllegalArgumentException if the requested prefix does not fit
     * @throws IllegalStateException if this workspace is busy or closed
     */
    public synchronized Argon2Workspace view(Argon2Parameters parameters) {
        long bytes = Access.workspaceBytes(parameters);
        if (bytes > idle().byteSize()) throw new IllegalArgumentException("Workspace view exceeds capacity");
        var view = new Argon2Workspace(this, bytes);
        lease = new WeakReference<>(view);
        leasedBytes = bytes;
        return view;
    }

    /** Returns the exclusive lease without releasing the owner's memory or charge. */
    private synchronized void returnView() {
        lease = null;
        leasedBytes = 0;
    }

    /**
     * Number of available blocks.
     *
     * @return the number of available 1024-byte blocks
     */
    public long blockCount() {
        return size.toBytes() / Argon2Blocks.BLOCK_BYTES;
    }

    /**
     * Reports the original allocation result even after close. Use {@link #isLocked()} for current state.
     * @return page lock outcome inherited by views, including any best-effort failure
     */
    public MemoryLockResult memoryLockResult() {
        return lockResult;
    }

    /**
     * Whether page locking succeeded.
     *
     * @return true only while open with a successful page lock
     */
    public synchronized boolean isLocked() {
        return !closed && locked;
    }

    /**
     * Whether this lease has ended.
     *
     * @return whether this resource has been released
     */
    public synchronized boolean isClosed() {
        return closed;
    }

    @SuppressWarnings("DataFlowIssue")
    synchronized MemorySegment idle() {
        if (closed || busy || !segment.scope().isAlive())
            throw new IllegalStateException("Closed or occupied workspace");
        // Reclaim a dropped lease on the next owner access, on a thread permitted
        // to wipe even a confined caller segment. Nested views retain their parents.
        if (lease != null) {
            if (!lease.refersTo(null)) throw new IllegalStateException("Occupied workspace");
            PasswordBuffers.wipe(segment.asSlice(0, leasedBytes));
            returnView();
        }
        return segment;
    }

    void use(Consumer<MemorySegment> task) {
        synchronized (this) {
            idle();
            if (used) Events.workspace(Events.Action.REUSE, size.toBytes(), allocationSize.toBytes(), policy, locked);
            used = true;
            busy = true;
        }
        try {
            task.accept(segment);
        } finally {
            synchronized (this) {
                busy = false;
            }
            Reference.reachabilityFence(this);
        }
    }

    /** Clears all blocks when idle. */
    public synchronized void clear() {
        try {
            PasswordBuffers.wipe(idle());
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    void cacheEvent(Events.Action action) {
        Events.workspace(action, size.toBytes(), allocationSize.toBytes(), policy, locked);
    }

    /** Only for private, exact-size allocations already erased by the Rust guard. */
    synchronized void closeErased() {
        if (arena == null || reservation != null || busy) throw new IllegalStateException("Not private scratch");
        if (!closed) {
            try {
                releaseStorage();
            } finally {
                Reference.reachabilityFence(this);
            }
        }
    }

    /** Clears the backing memory, releasing owned allocations. Rejects close while busy. */
    @Override
    public synchronized void close() {
        if (closed) return;
        try {
            clear();
            releaseStorage();
        } finally {
            Reference.reachabilityFence(this);
        }
    }

    private void releaseStorage() {
        closed = true;
        if (parent != null) {
            parent.returnView();
            Events.workspace(Events.Action.RELEASE, size.toBytes(), 0, policy, locked);
            return;
        }
        try {
            if (locked) Native.get().unlockOrThrow(segment);
        } finally {
            if (arena != null) arena.close();
            if (cleanup != null) cleanup.clean();
            try {
                if (ticket != null) ticket.run();
            } finally {
                Events.workspace(Events.Action.RELEASE, size.toBytes(), allocationSize.toBytes(), policy, locked);
            }
        }
    }

    /**
     * Returns the logical size of the accessible block storage.
     *
     * @return the logical size of the accessible block storage
     */
    public MemorySize size() {
        return size;
    }

    /**
     * Returns the owned allocation including padding, or zero for borrowed storage.
     *
     * @return the owned allocation including padding, or zero for borrowed storage
     */
    public MemorySize allocationSize() {
        return allocationSize;
    }
}
