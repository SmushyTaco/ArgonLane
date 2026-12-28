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
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Checks failure identity and continued disposal across multiple independent native resources. */
@NullMarked
class CleanupFailuresTest {
    /** Repeated instances cannot suppress themselves or replace the original failure. */
    @Test
    void preservesTheOriginalAndOrderedSuppressedFailures() {
        CleanupFailures.rethrow(null);
        var first = new IllegalStateException();
        var second = new AssertionError();
        var third = new IllegalArgumentException();
        assertSame(first, CleanupFailures.combine(null, first));
        assertSame(first, CleanupFailures.combine(first, first));
        assertSame(first, CleanupFailures.combine(first, second));
        assertSame(first, CleanupFailures.combine(first, third));
        assertSame(first, assertThrows(IllegalStateException.class, () -> CleanupFailures.rethrow(first)));
        assertArrayEquals(new Throwable[]{second, third}, first.getSuppressed());
    }

    /** A close attempt runs once even when it throws the very same failure. */
    @Test
    void failedInitializationPreservesIdentityAndCloseOrder() {
        var primary = new IllegalStateException();
        var checked = new Exception();
        var fatal = new AssertionError();
        var releases = new AtomicInteger();
        CleanupFailures.closeAfterFailure(primary, releases::incrementAndGet);
        CleanupFailures.closeAfterFailure(primary, () -> { throw checked; });
        CleanupFailures.closeAfterFailure(primary, () -> {
            releases.incrementAndGet();
            throw primary;
        });
        CleanupFailures.closeAfterFailure(primary, () -> { throw fatal; });
        assertEquals(2, releases.get());
        assertArrayEquals(new Throwable[]{checked, fatal}, primary.getSuppressed());
    }

    /** A successful release leaves the caller's accumulated outcome unchanged. */
    @Test
    void successfulDisposalPreservesThePriorOutcome() {
        var releases = new AtomicInteger();
        var cache = new WorkspaceCache(2, Long.MAX_VALUE, space -> {
            releases.incrementAndGet();
            space.close();
        });
        var prior = new IllegalStateException("operation");
        var profile = Argon2Parameters.builder().memory(MemorySize.ofKiB(8)).parallelism(1).build();
        try (var first = Argon2Workspace.allocate(profile); var second = Argon2Workspace.allocate(profile)) {
            assertNull(cache.disposeCollectingFailure(first, null));
            assertSame(prior, cache.disposeCollectingFailure(second, prior));
            assertTrue(first.isClosed());
            assertTrue(second.isClosed());
            assertEquals(2, releases.get());
            assertEquals(0, prior.getSuppressed().length);
        }
    }

    /** A repeated error from a callback must not skip the final victim in a batch. */
    @Test
    void repeatedErrorStillDrainsTheBatch() {
        var calls = new AtomicInteger();
        var first = new AssertionError();
        var last = new IllegalStateException();
        var cache = new WorkspaceCache(3, Long.MAX_VALUE, _ -> {
            if (calls.incrementAndGet() < 3) throw first;
            throw last;
        });
        var profile = Argon2Parameters.builder().memory(MemorySize.ofKiB(8)).parallelism(1).build();
        try (var a = Argon2Workspace.allocate(profile);
                var b = Argon2Workspace.allocate(profile);
                var c = Argon2Workspace.allocate(profile)) {
            assertTrue(cache.offer(a, 0));
            assertTrue(cache.offer(b, 0));
            assertTrue(cache.offer(c, 0));
            var batch = cache.detach(0, 0, 0, false);
            assertNotNull(batch);
            assertSame(first, assertThrows(AssertionError.class, batch::disposeAll));
            assertArrayEquals(new Throwable[]{last}, first.getSuppressed());
            assertEquals(3, calls.get());
            assertEquals(0, cache.charge());
        }
    }
}
