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

package com.smushytaco.argonlane.internal;

import com.smushytaco.argonlane.exception.MemoryLockException;
import com.smushytaco.argonlane.internal.ffm.Native;
import com.smushytaco.argonlane.internal.jfr.Events;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.password.PasswordBuffers;
import com.smushytaco.argonlane.platform.FailureStage;
import com.smushytaco.argonlane.platform.MemoryLockResult;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;

/** Owns entire OS pages. Never unlock a page that another allocation may still be using. */
public final class SensitiveRegion implements AutoCloseable {
    /** Runtime accounting shared by temporary buffers and escaping secrets. */
    public interface Account {
        /** Returns the active policy.
         * @return sensitive memory locking preference
         */
        MemoryLock policy();
        /**
         * Whether ordinary input staging can assume a pooled workspace. A fresh
         * workspace can pack a heap snapshot into its own allocation instead.
         * @return whether the owning runtime enables workspace reuse
         */
        default boolean poolsWorkspaces() { return false; }
        /** Reserves whole pages before allocation.
         * @param bytes page charge
         * @return a single-use refund
         */
        Runnable reserve(long bytes);
        /** Records a completed lock attempt.
         * @param result operating system outcome
         */
        void recordLockResult(MemoryLockResult result);
    }

    private final Arena arena;
    private final MemorySegment pages;
    private final MemoryLockResult result;
    private final @Nullable Runnable ticket;

    /**
     * Takes ownership of a fresh arena even on failure. No secret bytes may be copied before return.
     * @param arena dedicated storage owner
     * @param length positive payload size
     * @param policy requested protection
     * @param account optional runtime budget
     */
    @SuppressWarnings({"java:S1141", "java:S1181"})
    public SensitiveRegion(Arena arena, long length, MemoryLock policy, @Nullable Account account) {
        this.arena = arena;
        Runnable refund = null;
        try {
            long page = policy == MemoryLock.OFF ? 1 : Native.get().pageSize();
            long charge = Math.addExact(length, page - 1) & -page;
            if (account != null && policy != MemoryLock.OFF) refund = account.reserve(charge);
            ticket = refund;
            pages = Buffers.allocate(arena, charge, page);
            result = policy == MemoryLock.OFF ? MemoryLockResult.NOT_REQUESTED
                    : Native.get().lockResult(pages, true);
            try {
                if (account != null && policy != MemoryLock.OFF) account.recordLockResult(result);
                if (policy != MemoryLock.OFF && !result.succeeded()) {
                    if (policy == MemoryLock.REQUIRED)
                        throw Events.failure(new MemoryLockException(FailureStage.ALLOCATE, result));
                    Events.lockFallback();
                }
            } catch (RuntimeException | Error failure) {
                if (result.succeeded()) Native.get().lock(pages, false);
                throw failure;
            }
        } catch (RuntimeException | Error failure) {
            arena.close();
            if (refund != null) refund.run();
            throw failure;
        }
    }

    /** Exposes the isolated region.
     * @return dedicated pages, including any padding
     */
    public MemorySegment pages() { return pages; }

    /** Reports page protection.
     * @return lock outcome at allocation
     */
    public MemoryLockResult result() { return result; }

    /** Returns the optional cleaner refund.
     * @return accounting credit for the fallback cleaner, if managed
     */
    public @Nullable Runnable ticket() { return ticket; }

    /** Erases all bytes before unlocking, freeing storage and returning credit. */
    @Override
    public void close() {
        try {
            try {
                PasswordBuffers.wipe(pages);
            } finally {
                if (result.succeeded()) Native.get().unlockOrThrow(pages);
            }
        } finally {
            arena.close();
            if (ticket != null) ticket.run();
        }
    }
}
