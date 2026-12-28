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

import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.ref.Reference;

import static org.junit.jupiter.api.Assertions.*;

/** Both cleaner paths must close storage before returning capacity, including on failure. */
@NullMarked
class FinalizerTest {
    private static MethodHandle task(Runnable action) throws ReflectiveOperationException {
        return MethodHandles.publicLookup().findVirtual(Runnable.class, "run", MethodType.methodType(void.class))
                .bindTo(action);
    }

    private static Runnable step(StringBuilder trace, char name, char failAt) {
        return () -> {
            trace.append(name);
            if (name == failAt) throw new IllegalStateException("cleanup");
        };
    }

    private static void execute(boolean detached, StringBuilder trace, char fault) throws Throwable {
        var wipe = step(trace, 'W', fault);
        var unlock = step(trace, 'U', fault);
        var close = step(trace, 'C', fault);
        var refund = step(trace, 'R', fault);
        if (detached) {
            var cleanup = AllocationCleanup.cleanupSteps(task(wipe), task(unlock), task(close), task(refund));
            cleanup.invokeExact();
        } else AllocationCleanup.cleanDirect(wipe, unlock, close, refund);
    }

    @Test
    void ticketlessCleanupClosesOnlyItsOwnArenaAndNeverRefundsAnotherAllocation() {
        var owner = new Object();
        var refunds = new StringBuilder();
        Runnable ticket = () -> refunds.append('R');
        var first = Arena.ofShared();
        var reserved = Arena.ofShared();
        var last = Arena.ofShared();
        var a = AllocationCleanup.register(owner, first, first.allocate(8), false, null);
        var b = AllocationCleanup.register(owner, reserved, reserved.allocate(8), false, ticket);
        var c = AllocationCleanup.register(owner, last, last.allocate(8), false, null);
        try {
            c.clean();
            assertFalse(last.scope().isAlive());
            assertTrue(first.scope().isAlive());
            a.clean();
            assertFalse(first.scope().isAlive());
            assertTrue(reserved.scope().isAlive());
            assertTrue(refunds.isEmpty());
            b.clean();
            b.clean();
            assertFalse(reserved.scope().isAlive());
            assertEquals("R", refunds.toString());
        } finally {
            a.clean();
            b.clean();
            c.clean();
            Reference.reachabilityFence(ticket);
            Reference.reachabilityFence(owner);
        }
    }

    @Test
    void eraseOrUnlockFailureStillClosesButFailedCloseNeverRefunds() throws Throwable {
        for (boolean detached : new boolean[]{false, true}) {
            var success = new StringBuilder();
            execute(detached, success, '-');
            assertEquals("WUCR", success.toString());
            for (char fault : new char[]{'W', 'U', 'C', 'R'}) {
                var trace = new StringBuilder();
                assertThrows(IllegalStateException.class, () -> execute(detached, trace, fault));
                assertEquals(fault == 'C' ? "WUC" : "WUCR", trace.toString());
            }
        }
    }
}
