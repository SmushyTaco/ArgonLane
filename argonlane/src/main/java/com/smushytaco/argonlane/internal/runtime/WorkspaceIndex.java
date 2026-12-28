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
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import org.jspecify.annotations.Nullable;

import java.lang.invoke.MethodHandles;
import java.util.ArrayDeque;
import java.util.NoSuchElementException;

/**
 * Size lookup for large, heterogeneous private caches. The runtime monitor protects both
 * the global return order and the return order within each bucket. A workspace retains its
 * detached link for reuse, but never references another workspace while checked out.
 */
public final class WorkspaceIndex implements WorkspaceCache.Storage {
    private static final Access.Memory MEMORY_ACCESS = Access.MEMORY.get(MethodHandles.lookup());

    /** One link per indexed workspace, allocated only when it first enters the index. */
    public static final class Link {
        final Argon2Workspace space;
        @Nullable Link previous;
        @Nullable Link next;
        @Nullable Link bucketPrevious;
        @Nullable Link bucketNext;

        /** Creates a detached link for one private workspace. */
        Link(Argon2Workspace space) {
            this.space = space;
        }
    }

    // Adjacent head and tail slots let duplicate sizes stay FIFO even across resizes.
    private @Nullable Link[] buckets;
    private @Nullable Link first;
    private @Nullable Link last;
    private int size;

    /** Builds from an existing deque without changing the caller's ownership of its contents. */
    WorkspaceIndex(ArrayDeque<Argon2Workspace> idle) {
        buckets = new Link[Math.min(1 << 28, Integer.highestOneBit(idle.size())) * 4];
        // Allocate before linking so a failed promotion leaves the deque intact.
        for (var space : idle) linkFor(space);
        for (var space : idle) addLast(space);
    }

    @Override public int size() { return size; }

    @Override
    public int countToFree(long bytes) {
        int count = 0;
        for (var node = first; node != null; node = node.next) {
            count++;
            bytes -= node.space.allocationSize().toBytes();
            if (bytes <= 0) break;
        }
        return count;
    }

    @Override public @Nullable Argon2Workspace peekFirst() { return first == null ? null : first.space; }

    /** Mix block counts before masking so aligned and power-of-two sizes spread across buckets. */
    private int bucket(long bytes) {
        long mixed = (bytes / Argon2Blocks.BLOCK_BYTES) * 0x9e3779b97f4a7c15L;
        return Long.hashCode(mixed) << 1 & (buckets.length - 1);
    }

    /** Appends in return order when inserting or rebuilding the table. */
    private void appendToBucket(Link link) {
        int head = bucket(link.space.size().toBytes());
        var tail = buckets[head + 1];
        link.bucketPrevious = tail;
        link.bucketNext = null;
        if (tail == null) buckets[head] = link;
        else tail.bucketNext = link;
        buckets[head + 1] = link;
    }

    /** Returns the sole link associated with this private allocation. */
    private static Link linkFor(Argon2Workspace space) {
        var link = MEMORY_ACCESS.link(space);
        if (link == null) {
            link = new Link(space);
            MEMORY_ACCESS.link(space, link);
        }
        return link;
    }

    /** Grows from observed occupancy, independently of the configured capacity. */
    @Override
    public void addLast(Argon2Workspace space) {
        var link = linkFor(space);
        if (size == buckets.length / 2 && buckets.length < (1 << 30)) {
            buckets = new Link[buckets.length * 2];
            for (var node = first; node != null; node = node.next) appendToBucket(node);
        }
        link.previous = last;
        if (last == null) first = link;
        else last.next = link;
        last = link;
        appendToBucket(link);
        size++;
    }

    /** Skips collisions and entries awaiting expiration without changing their deadlines. */
    @Override
    public @Nullable Argon2Workspace claim(long bytes, long now, long timeout) {
        for (var node = buckets[bucket(bytes)]; node != null; node = node.bucketNext) {
            var space = node.space;
            if (WorkspaceCache.isReusable(space, bytes, now, timeout)) return unlink(node);
        }
        return null;
    }

    /** Removes the oldest entry for eviction or expiration. */
    @Override
    public Argon2Workspace removeFirst() {
        if (first == null) throw new NoSuchElementException();
        return unlink(first);
    }

    /** Drains in reverse order during shutdown. */
    @Override
    public @Nullable Argon2Workspace pollLast() {
        return last == null ? null : unlink(last);
    }

    /** Detaches both orderings without retaining other idle allocations. */
    private Argon2Workspace unlink(Link node) {
        if (node.previous == null) first = node.next;
        else node.previous.next = node.next;
        if (node.next == null) last = node.previous;
        else node.next.previous = node.previous;
        int head = bucket(node.space.size().toBytes());
        if (node.bucketPrevious == null) buckets[head] = node.bucketNext;
        else node.bucketPrevious.bucketNext = node.bucketNext;
        if (node.bucketNext == null) buckets[head + 1] = node.bucketPrevious;
        else node.bucketNext.bucketPrevious = node.bucketPrevious;
        node.previous = node.next = node.bucketPrevious = node.bucketNext = null;
        size--;
        return node.space;
    }
}
