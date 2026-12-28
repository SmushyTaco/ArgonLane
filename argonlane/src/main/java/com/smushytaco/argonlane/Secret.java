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

import com.smushytaco.argonlane.config.Argon2Limits;
import com.smushytaco.argonlane.exception.MemoryAllocationException;
import com.smushytaco.argonlane.exception.MemoryLockException;
import com.smushytaco.argonlane.internal.Buffers;
import com.smushytaco.argonlane.internal.SensitiveRegion;
import com.smushytaco.argonlane.internal.ffm.AllocationCleanup;
import com.smushytaco.argonlane.internal.runtime.CleanupFailures;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.platform.MemoryLockResult;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.ref.Cleaner;
import java.lang.ref.Reference;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.function.Supplier;

/** Native secret copy with deterministic erasure. The caller still owns the original. */
public final class Secret implements AutoCloseable {
    private final Arena arena;
    private final MemorySegment bytes;
    private final Cleaner.Cleanable cleanup;
    private int users;

    private final SensitiveRegion region;

    /** Creates a managed key and transfers ownership only after the derivation succeeds. */
    static Secret derive(long length, SensitiveRegion.Account account, Consumer<MemorySegment> derive) {
        return initialize(length, Arena::ofShared, account.policy(), account, derive);
    }

    @SuppressWarnings("java:S1181")
    private Secret(long length, Supplier<Arena> arenas, MemoryLock policy,
            SensitiveRegion.@Nullable Account account) {
        if (length < 1 || length > Argon2Limits.MAX_SECRET_LENGTH)
            throw new IllegalArgumentException("Invalid secret length");
        Objects.requireNonNull(policy);
        arena = arenas.get();
        region = new SensitiveRegion(arena, length, policy, account);
        try {
            bytes = region.pages().asSlice(0, length);
            cleanup = AllocationCleanup.register(this, arena, region.pages(),
                    region.result().succeeded(), region.ticket());
        } catch (RuntimeException | Error error) {
            CleanupFailures.closeAfterFailure(error, region);
            throw error;
        }
    }

    /**
     * Makes an independent secret copy with its own locking policy outside runtime budgets.
     * @param data nonempty source, still owned by the caller
     * @param locking page protection applied before copying
     * @return caller-owned secret
     * @throws MemoryLockException if required locking fails
     */
    public static Secret copyOf(byte[] data, MemoryLock locking) {
        return copyOf(MemorySegment.ofArray(data), locking);
    }

    /**
     * Makes an independent secret copy with its own locking policy outside runtime budgets.
     * @param data nonempty live source accessible on the current thread
     * @param locking page protection applied before copying
     * @return caller-owned secret
     * @throws MemoryLockException if required locking fails
     */
    public static Secret copyOf(MemorySegment data, MemoryLock locking) {
        return copy(data, Arena::ofShared, locking, null);
    }

    static Secret managed(MemorySegment data, SensitiveRegion.Account account) {
        return copy(data, Arena::ofShared, account.policy(), account);
    }

    /** Checks the current protection of the underlying pages.
     * @return whether the secret is still open and its pages were successfully locked
     */
    public synchronized boolean isLocked() { return !isClosed() && region.result().succeeded(); }

    /** Reports the outcome at allocation time.
     * @return original lock outcome, retained after close
     */
    public MemoryLockResult memoryLockResult() { return region.result(); }

    /**
     * Makes an independent secret copy.
     *
     * @param data source bytes to copy
     * @return a new instance with the supplied data
     * @throws IllegalArgumentException if the input is empty
     * @throws MemoryAllocationException if native storage cannot be allocated
     */
    public static Secret copyOf(byte[] data) {
        return copyOf(MemorySegment.ofArray(data));
    }

    /**
     * Makes an independent secret copy. Keep the source alive and accessible to this
     * thread until the copy finishes. Invalid sources are rejected before allocation.
     *
     * @param data source bytes to copy
     * @return a new instance with the supplied data
     * @throws IllegalArgumentException if the source is empty, too large, closed or inaccessible
     * @throws MemoryAllocationException if native storage cannot be allocated
     */
    public static Secret copyOf(MemorySegment data) {
        return copyOf(data, Arena::ofShared);
    }

    /** Validates the source before obtaining the destination arena. */
    static Secret copyOf(MemorySegment data, Supplier<Arena> arenas) {
        return copy(data, arenas, MemoryLock.OFF, null);
    }

    private static Secret copy(MemorySegment data, Supplier<Arena> arenas, MemoryLock policy,
            SensitiveRegion.@Nullable Account account) {
        Buffers.checkInput(data);
        return initialize(data.byteSize(), arenas, policy, account, out -> out.copyFrom(data));
    }

    /** Populates unpublished storage and closes it on any unchecked failure. */
    @SuppressWarnings("java:S1181")
    private static Secret initialize(long length, Supplier<Arena> arenas, MemoryLock policy,
            SensitiveRegion.@Nullable Account account, Consumer<MemorySegment> writer) {
        var secret = new Secret(length, arenas, policy, account);
        try {
            writer.accept(secret.bytes);
            return secret;
        } catch (RuntimeException | Error failure) {
            CleanupFailures.closeAfterFailure(failure, secret);
            throw failure;
        }
    }

    /**
     * Returns the secret length.
     *
     * @return the secret length
     */
    public long length() {
        return bytes.byteSize();
    }

    /**
     * Returns whether this object has been destroyed.
     *
     * @return whether this object has been destroyed
     */
    public boolean isClosed() {
        return !arena.scope().isAlive();
    }

    void use(Consumer<MemorySegment> action) {
        synchronized (this) {
            if (isClosed()) throw new IllegalStateException("Secret closed");
            users++;
        }
        try {
            action.accept(bytes);
        } finally {
            synchronized (this) {
                users--;
            }
            Reference.reachabilityFence(this);
        }
    }

    /**
     * Copies to an explicit caller-owned buffer which the caller must clear.
     *
     * @param destination writable caller-owned destination
     */
    public void copyTo(MemorySegment destination) {
        use(destination::copyFrom);
    }

    /** Wipes the copy before releasing it. Rejects concurrent close during a read. */
    @Override
    public synchronized void close() {
        if (isClosed()) return;
        if (users != 0) throw new IllegalStateException("Secret in use");
        try {
            region.close();
        } finally {
            if (isClosed()) cleanup.clean();
            Reference.reachabilityFence(this);
        }
    }

    /** Returns a redacted label. */
    @Override
    public String toString() {
        return "Secret[redacted]";
    }
}
