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

import com.smushytaco.argonlane.exception.Argon2Exception;
import com.smushytaco.argonlane.internal.Buffers;
import com.smushytaco.argonlane.platform.MemoryLockResult;
import com.smushytaco.argonlane.platform.NativeDiagnostics;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.util.Optional;
import java.util.function.Supplier;

/** Inspects the native bridge without constructing a worker pool. */
public final class NativeProbe {
    private NativeProbe() {}

    /** One native page operation, independent of the probe's allocation strategy. */
    @FunctionalInterface
    interface PageLock {
        /**
         * Changes the lock state of a live region.
         * @param memory region to lock or unlock
         * @param acquire true to lock, false to unlock
         * @return the operating system outcome
         */
        MemoryLockResult lockResult(MemorySegment memory, boolean acquire);
    }

    /**
     * Unlocks only after a successful lock, preserving the first failure.
     * @param bridge native page operations
     * @param page isolated region owned by the caller
     * @return the lock failure or the result of unlocking the region
     */
    static MemoryLockResult probeRegion(PageLock bridge, MemorySegment page) {
        var lock = bridge.lockResult(page, true);
        return lock.succeeded() ? bridge.lockResult(page, false) : lock;
    }

    /**
     * Tests a lock and unlock without retaining storage or using password material.
     * @param bytes logical region
     * @param charge admitted allocation including isolation and alignment
     * @return outcome of both operations
     */
    public static MemoryLockResult probeMemoryLock(long bytes, long charge) {
        var bridge = Native.get();
        try (var arena = Arena.ofConfined()) {
            var page = Buffers.allocateWorkspace(arena, bytes, charge, Buffers.LOCK_ALIGNMENT);
            return probeRegion(bridge, page);
        }
    }

    /**
     * Checks loading and page locking without creating a worker pool.
     *
     * @return a diagnostic snapshot
     */
    public static NativeDiagnostics inspect() {
        return inspect(Arena::ofConfined);
    }

    /**
     * Separates bridge loading failures from probe allocation failures.
     *
     * @param arenas arena factory for the temporary lock probe
     * @return a diagnostic snapshot
     */
    public static NativeDiagnostics inspect(Supplier<Arena> arenas) {
        boolean supported = Native.platformSupported();
        boolean access = Native.class.getModule().isNativeAccessEnabled();
        Native bridge;
        try {
            bridge = Native.get();
        } catch (Argon2Exception failure) {
            return new NativeDiagnostics(Native.PLATFORM, supported, access, false, false,
                    Optional.of(failure.reason()), Native.RUST_CRYPTO, Native.ABI);
        }
        return new NativeDiagnostics(Native.PLATFORM, supported, access, true, probe(bridge, arenas),
                Optional.empty(), Native.RUST_CRYPTO, Native.ABI);
    }

    private static boolean probe(Native bridge, Supplier<Arena> arenas) {
        // Isolate the test page from unrelated allocations, including on 64 KiB page systems.
        try (var arena = arenas.get()) {
            var page = Buffers.allocate(arena, Buffers.LOCK_ALIGNMENT, Buffers.LOCK_ALIGNMENT).asSlice(0, 1);
            return probeRegion(bridge, page).succeeded();
        } catch (Argon2Exception _) {
            return false;
        }
    }
}
