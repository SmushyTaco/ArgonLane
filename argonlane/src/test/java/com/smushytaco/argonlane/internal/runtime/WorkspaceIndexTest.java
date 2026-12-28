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

import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.lowlevel.WorkspaceFixture;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.*;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** Compares the private idle cache with an ordered list through promotion, growth and removal. */
@NullMarked
class WorkspaceIndexTest {
    /** Holds all storage for deterministic cleanup even if a model assertion fails. */
    @SuppressWarnings("java:S6665")
    private static final class Fixture implements AutoCloseable {
        final ArrayList<Argon2Workspace> owned = new ArrayList<>();
        final ArrayList<Argon2Workspace> returned = new ArrayList<>();
        final ArrayList<Argon2Workspace> disposed = new ArrayList<>();
        final WorkspaceCache cache;

        Fixture() {
            this(Integer.MAX_VALUE);
        }

        Fixture(int limit) {
            cache = new WorkspaceCache(limit, Long.MAX_VALUE, disposed::add);
        }

        Argon2Workspace add(int size, long timeout) {
            var parameters = Argon2Parameters.builder().parallelism(1).memory(MemorySize.ofKiB(8 + 4L * size)).build();
            var space = Argon2Workspace.allocate(parameters);
            owned.add(space);
            offer(space, timeout);
            return space;
        }

        void offer(Argon2Workspace space, long timeout) {
            assertTrue(cache.offer(space, timeout));
            returned.add(space);
        }

        void checkAccounting() {
            assertEquals(returned.size(), cache.snapshot().idleWorkspaces());
            assertEquals(returned.stream().mapToLong(space -> space.size().toBytes()).sum(), cache.bytes());
            assertEquals(returned.stream().mapToLong(space -> space.allocationSize().toBytes()).sum(), cache.charge());
        }

        @Override public void close() {
            owned.forEach(Argon2Workspace::close);
        }
    }

    /** The exact deadline is stale, and disabling expiration bypasses even an old timestamp. */
    @Test
    void reuseDeadlineIsExclusive() {
        try (var f = new Fixture(2)) {
            var space = f.add(0, 100);
            long now = WorkspaceFixture.cachedAt(space) + 100;
            long bytes = space.size().toBytes();
            assertTrue(WorkspaceCache.isReusable(space, bytes, now - 1, 100));
            assertFalse(WorkspaceCache.isReusable(space, bytes, now, 100));
            assertFalse(WorkspaceCache.isReusable(space, bytes, now + 1, 100));
            assertTrue(WorkspaceCache.isReusable(space, bytes, now + 1, 0));
            assertFalse(WorkspaceCache.isReusable(space, bytes + 1, now - 1, 0));
        }
    }

    /** Exercise the ring, expandable queue and promoted index with identical duplicate sizes. */
    @Test
    @SuppressWarnings("resource")
    void expirationAndPressureDebitEachVictimOnceAcrossStorageTypes() {
        long timeout = TimeUnit.MINUTES.toNanos(1);
        for (int count : new int[]{3, 8, 40}) {
            try (var f = new Fixture(count == 3 ? 3 : 64)) {
                var expired = f.add(0, timeout);
                WorkspaceFixture.age(expired, timeout);
                for (int i = 1; i < count - 1; i++) f.add(i, timeout);
                var fresh = f.add(0, timeout);
                assertSame(fresh, f.cache.claim(expired.size().toBytes(), timeout));
                f.returned.remove(fresh);
                assertSame(expired, f.cache.expireFirst());
                f.returned.removeFirst();
                var batch = f.cache.detach(0, 0, 0, false);
                assertNotNull(batch);
                assertEquals(f.returned.stream().mapToLong(w -> w.allocationSize().toBytes()).sum(), batch.charge());
                batch.disposeAll();
                assertEquals(f.returned, f.disposed);
                f.returned.clear();
                f.checkAccounting();
                assertEquals(count - 1, f.cache.snapshot().evictions());
                f.offer(fresh, timeout);
                assertSame(fresh, f.cache.claim(fresh.size().toBytes(), timeout));
            }
        }
    }

    /** Exercise wraparound, middle removals, full capacity and both ends of small queues. */
    @Test
    void smallCachesMatchTheReferenceOrder() {
        var random = new Random(76);
        for (int limit : new int[]{1, 2, 3, 4, 7, 16, 31}) {
            try (var f = new Fixture(limit)) {
                for (int i = 0; i < limit; i++) f.add(i % 9, 0);
                for (int i = 0; i < 500; i++) {
                    long bytes = f.returned.get(random.nextInt(limit)).size().toBytes();
                    var expected = f.returned.stream().filter(s -> s.size().toBytes() == bytes).findFirst().orElseThrow();
                    assertSame(expected, f.cache.claim(bytes, 0));
                    f.returned.remove(expected);
                    f.offer(expected, 0);
                    if (i % 3 == 0) {
                        var first = f.returned.removeFirst();
                        assertSame(first, f.cache.expireFirst());
                        f.offer(first, 0);
                    }
                    assertNull(f.cache.claim(bytes + 1024, 0));
                }
                f.checkAccounting();
                while (!f.returned.isEmpty()) assertSame(f.returned.removeLast(), f.cache.takeLast());
                assertNull(f.cache.takeLast());
                assertEquals(-1, f.cache.remaining(0));
                f.checkAccounting();
            }
        }
    }

    /** Large limits and repeated head hits alone must not build an index. */
    @Test
    void promotionRequiresDemandAndDrainedCachesStartSmallAgain() {
        try (var f = new Fixture()) {
            for (int i = 0; i < 31; i++) f.add(0, 0);
            assertNull(f.cache.claim(1L << 20, 0));
            var last = f.add(0, 0);
            for (int i = 0; i < 64; i++) {
                var first = f.returned.removeFirst();
                assertSame(first, f.cache.claim(first.size().toBytes(), 0));
                f.offer(first, 0);
            }
            for (var space : f.returned) assertNull(WorkspaceFixture.link(space));
            assertNull(f.cache.claim(1L << 20, 0));
            assertNotNull(WorkspaceFixture.link(last));
            var first = f.returned.removeFirst();
            assertSame(first, f.cache.claim(first.size().toBytes(), 0));
            var link = Objects.requireNonNull(WorkspaceFixture.link(first));
            assertNull(link.next);
            assertNull(link.previous);
            assertNull(link.bucketNext);
            assertNull(link.bucketPrevious);
            f.offer(first, 0);
            assertSame(link, WorkspaceFixture.link(first));
            while (!f.returned.isEmpty()) assertSame(f.returned.removeFirst(), f.cache.expireFirst());
            var fresh = f.add(1, 0);
            assertNull(WorkspaceFixture.link(fresh));
            f.checkAccounting();
        }
    }

    /** Repeated exact-size checkouts must select the oldest match, even across bucket collisions. */
    @Test
    void orderAndAccountingMatchTheLinearModel() {
        var random = new Random(42);
        try (var f = new Fixture()) {
            for (int i = 0; i < 180; i++) {
                f.add(i % 73, 0);
                if (i == 39) assertNull(f.cache.claim(1L << 25, 0));
            }
            for (int i = 0; i < 2_000; i++) {
                var chosen = f.returned.get(random.nextInt(f.returned.size()));
                long bytes = chosen.size().toBytes();
                var expected = f.returned.stream().filter(s -> s.size().toBytes() == bytes).findFirst().orElseThrow();
                assertSame(expected, f.cache.claim(bytes, 0));
                f.returned.remove(expected);
                f.offer(expected, 0);
                assertNull(f.cache.claim(bytes + 1024, 0));
                if (i % 50 == 0) f.checkAccounting();
            }
            for (int i = 0; i < 35; i++) assertSame(f.returned.removeFirst(), f.cache.expireFirst());
            f.checkAccounting();
            var last = new ArrayList<>(f.returned);
            Collections.reverse(last);
            for (var expected : last) assertSame(expected, f.cache.takeLast());
            f.returned.clear();
            assertNull(f.cache.takeLast());
            assertEquals(-1, f.cache.remaining(0));
            f.checkAccounting();
        }
    }

    /** Expired duplicates must stay available for disposal, never for reuse. */
    @Test
    @SuppressWarnings("resource")
    void expiredDuplicatesAndGlobalEvictionsPreserveOrdering() {
        long timeout = TimeUnit.MINUTES.toNanos(1);
        try (var f = new Fixture()) {
            var expired = f.add(0, timeout);
            WorkspaceFixture.age(expired, timeout);
            for (int i = 1; i < 40; i++) f.add(i, timeout);
            var fresh = f.add(0, timeout);
            assertSame(fresh, f.cache.claim(expired.size().toBytes(), timeout));
            f.returned.remove(fresh);
            assertNull(f.cache.claim(expired.size().toBytes(), timeout));
            assertEquals(0, f.cache.remaining(timeout));
            assertSame(expired, f.cache.expireFirst());
            f.returned.removeFirst();
            f.offer(fresh, timeout);
            assertTrue(f.cache.remaining(timeout) > 0);
            var expected = new ArrayList<>(f.returned.subList(0, 9));
            long charge = expected.stream().mapToLong(space -> space.allocationSize().toBytes()).sum();
            var batch = f.cache.detach(f.cache.charge() - charge, 0, 0, false);
            assertNotNull(batch);
            assertEquals(charge, batch.charge());
            f.returned.subList(0, 9).clear();
            f.checkAccounting();
            batch.disposeAll();
            assertEquals(expected, f.disposed);
            assertEquals(10, f.cache.snapshot().evictions());
            for (var victim : expected) assertNull(f.cache.claim(victim.size().toBytes(), timeout));
            assertSame(fresh, f.cache.claim(fresh.size().toBytes(), timeout));
        }
    }

    /** The oldest allocation covers a slot, the exact charge boundary or both, even after promotion. */
    @Test
    @SuppressWarnings("resource")
    void oneVictimPreservesOwnershipAndCharges() {
        for (int capacity : new int[]{1, 4, 32, 256}) {
            try (var f = new Fixture(capacity)) {
                var first = f.add(1, 0);
                for (int i = 1; i < capacity; i++) f.add(0, 0);
                assertNull(f.cache.claim(1L << 24, 0));
                long remaining = f.cache.charge() - first.allocationSize().toBytes();
                var batch = f.cache.detach(remaining, first.size().toBytes() - 7, first.allocationSize().toBytes() - 12, true);
                assertNotNull(batch);
                assertEquals(7, batch.bytes());
                assertEquals(12, batch.charge());
                assertTrue(f.disposed.isEmpty());
                f.returned.removeFirst();
                f.checkAccounting();
                batch.disposeAll();
                assertEquals(List.of(first), f.disposed);
                assertNull(f.cache.detach(remaining, 0, 0, true));
                f.offer(first, 0);
                var slotOnly = f.cache.makeRoom(first);
                assertNotNull(slotOnly);
                slotOnly.disposeAll();
                assertSame(f.returned.removeFirst(), f.disposed.getLast());
                f.checkAccounting();
            }
        }
    }

    /** One byte over the first victim requires another. Disposal must still visit both in order. */
    @Test
    void multipleVictimsRetainTheFirstErrorAndSuppressLaterOnes() {
        var firstError = new IllegalStateException();
        var secondError = new AssertionError();
        var seen = new ArrayList<Argon2Workspace>();
        var cache = new WorkspaceCache(4, Long.MAX_VALUE, space -> {
            seen.add(space);
            if (seen.size() == 1) throw firstError;
            throw secondError;
        });
        var p = Argon2Parameters.builder().parallelism(1).memory(MemorySize.ofKiB(8)).build();
        try (var first = Argon2Workspace.allocate(p); var next = Argon2Workspace.allocate(p)) {
            assertTrue(cache.offer(first, 0));
            assertTrue(cache.offer(next, 0));
            var batch = cache.detach(next.allocationSize().toBytes() - 1, first.size().toBytes(), first.allocationSize().toBytes(), false);
            assertNotNull(batch);
            assertEquals(next.allocationSize().toBytes(), batch.charge());
            assertEquals(next.size().toBytes(), batch.bytes());
            assertEquals(0, cache.charge());
            assertEquals(2, cache.snapshot().evictions());
            assertSame(firstError, assertThrows(IllegalStateException.class, batch::disposeAll));
            assertArrayEquals(new Throwable[]{secondError}, firstError.getSuppressed());
            assertEquals(List.of(first, next), seen);
        }
    }

    /** Byte pressure can require a mixed-size FIFO prefix in any storage representation. */
    @Test
    void partiallyCoveredPrefixMatchesReturnOrder() {
        for (int capacity : new int[]{5, 32, 128}) {
            try (var f = new Fixture(capacity)) {
                for (int i = 0; i < Math.min(40, capacity); i++) f.add(i % 4, 0);
                for (int i = 0; i < 3; i++) {
                    var head = f.returned.removeFirst();
                    assertSame(head, f.cache.claim(head.size().toBytes(), 0));
                    f.offer(head, 0);
                }
                if (capacity == 128) assertNull(f.cache.claim(1L << 24, 0));
                var prefix = new ArrayList<>(f.returned.subList(0, 3));
                long needed = prefix.stream().mapToLong(space -> space.allocationSize().toBytes()).sum();
                var batch = f.cache.detach(f.cache.charge() - needed, 0, 0, false);
                assertNotNull(batch);
                assertEquals(needed, batch.charge());
                f.returned.subList(0, 3).clear();
                f.checkAccounting();
                batch.disposeAll();
                assertEquals(prefix, f.disposed);
                var all = f.cache.detach(0, 0, 0, false);
                assertNotNull(all);
                all.disposeAll();
                assertEquals(f.returned, f.disposed.subList(3, f.disposed.size()));
            }
        }
    }
}
