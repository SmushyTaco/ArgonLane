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

import com.smushytaco.argonlane.config.WorkerScheduling;
import com.smushytaco.argonlane.internal.ffm.Native;

import java.lang.foreign.MemorySegment;
import java.lang.ref.Reference;
import java.util.ArrayDeque;

/** Owns native pools. Only the runtime's admission monitor may lease or return a handle. */
public final class WorkerGroups implements AutoCloseable {
    private final ArrayDeque<MemorySegment> available;
    private final ArrayDeque<Runnable> releases;
    private final boolean shared;

    /** Creates native worker pools for the selected scheduling mode and slot count. */
    @SuppressWarnings("java:S1181")
    public WorkerGroups(WorkerScheduling mode, int workers, int slots) {
        shared = mode == WorkerScheduling.SHARED;
        int count = shared ? 1 : slots;
        if (workers % count != 0)
            throw new IllegalArgumentException("Isolated workers must divide evenly across admission slots");
        available = new ArrayDeque<>(count);
        releases = new ArrayDeque<>(count);
        try {
            var bridge = Native.get();
            for (int i = 0; i < count; i++) {
                var handle = bridge.pool(workers / count);
                releases.addLast(bridge.manage(this, handle));
                available.addLast(handle);
            }
        } catch (RuntimeException | Error failure) {
            CleanupFailures.closeAfterFailure(failure, this);
            throw failure;
        }
    }

    /** Leases a worker handle while the runtime holds the admission monitor. */
    public MemorySegment acquire() {
        return shared ? available.getFirst() : available.removeFirst();
    }

    /** Returns a worker handle while the runtime holds the admission monitor. */
    public void release(MemorySegment handle) {
        if (!shared) available.addLast(handle);
    }

    /** Closes every native group once all leases have returned, even after a partial startup. */
    @Override
    @SuppressWarnings("java:S1181")
    public void close() {
        Throwable failure = null;
        available.clear();
        while (!releases.isEmpty()) {
            try {
                releases.removeFirst().run();
            } catch (RuntimeException | Error problem) {
                failure = CleanupFailures.combine(failure, problem);
            }
        }
        Reference.reachabilityFence(this);
        CleanupFailures.rethrow(failure);
    }
}
