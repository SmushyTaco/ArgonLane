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

import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import org.jspecify.annotations.Nullable;

import java.util.Objects;

/** A bounded ring avoids iterator allocation and handles FIFO hits without shifting. */
final class WorkspaceRing implements WorkspaceCache.Storage {
    private final @Nullable Argon2Workspace[] slots;
    private final int mask;
    private int head;
    private int count;

    /** Rounds the small cache limit up to a power of two for wraparound. */
    WorkspaceRing(int limit) {
        int capacity = limit <= 1 ? 1 : Integer.highestOneBit(limit - 1) << 1;
        slots = new Argon2Workspace[capacity];
        mask = capacity - 1;
    }

    @Override public int size() { return count; }

    @Override
    public int countToFree(long bytes) {
        for (int i = 0; i < count; i++) {
            bytes -= Objects.requireNonNull(slots[(head + i) & mask]).allocationSize().toBytes();
            if (bytes <= 0) return i + 1;
        }
        return count;
    }

    @Override public @Nullable Argon2Workspace peekFirst() { return slots[head]; }

    @Override
    public void addLast(Argon2Workspace space) {
        slots[(head + count) & mask] = space;
        count++;
    }

    @Override
    public Argon2Workspace removeFirst() {
        var space = Objects.requireNonNull(slots[head]);
        slots[head] = null;
        head = (head + 1) & mask;
        count--;
        return space;
    }

    @Override
    public @Nullable Argon2Workspace pollLast() {
        if (count == 0) return null;
        count--;
        int tail = (head + count) & mask;
        var space = slots[tail];
        slots[tail] = null;
        return space;
    }

    @Override
    @SuppressWarnings("java:S1994")
    public @Nullable Argon2Workspace claim(long requested, long now, long timeout) {
        for (int i = 0; i < count; i++) {
            int at = (head + i) & mask;
            var space = Objects.requireNonNull(slots[at]);
            if (!WorkspaceCache.isReusable(space, requested, now, timeout)) continue;
            if (i == 0) return removeFirst();
            // Keep duplicate sizes in return order, including across wraparound.
            count--;
            int tail = (head + count) & mask;
            while (at != tail) {
                int next = (at + 1) & mask;
                slots[at] = slots[next];
                at = next;
            }
            slots[tail] = null;
            return space;
        }
        return null;
    }
}
