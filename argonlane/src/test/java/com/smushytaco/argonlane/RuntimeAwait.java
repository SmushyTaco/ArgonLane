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

import org.awaitility.core.ConditionFactory;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.time.Duration;
import java.util.concurrent.Future;

import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/** Bounded waits for observable runtime state, shared with the JFR tests. */
@NullMarked
public final class RuntimeAwait {
    private RuntimeAwait() {}

    /**
     * Checks immediately, then polls without intercepting exceptions from unrelated threads.
     *
     * @param description state expected by the test
     * @return a fresh wait with a five-second deadline
     */
    static ConditionFactory awaitState(String description) {
        return await(description).dontCatchUncaughtExceptions()
                .pollDelay(Duration.ZERO).pollInterval(Duration.ofMillis(1)).atMost(Duration.ofSeconds(5));
    }

    /**
     * Waits for the admission queue to reach the specified depth.
     *
     * @param runtime runtime under test
     * @param count expected number of queued operations
     */
    static void awaitQueue(Argon2Runtime runtime, int count) {
        awaitQueue(runtime, count, null);
    }

    /**
     * Waits for the expected queue depth, failing early if the waiting task finishes.
     *
     * @param runtime runtime under test
     * @param count expected number of queued operations
     * @param pending task that must remain pending, or null to check only the queue depth
     */
    public static void awaitQueue(Argon2Runtime runtime, int count, @Nullable Future<?> pending) {
        awaitState("admission queue depth").failFast(() -> {
            assertFalse(Thread.currentThread().isInterrupted(), "Queue wait interrupted");
            if (pending != null) assertFalse(pending.isDone(), "Task finished before reaching the expected queue depth");
        }).untilAsserted(() -> assertEquals(count, runtime.statistics().queuedOperations()));
    }

    /**
     * Waits until the runtime rejects new admissions, even if shutdown is still draining work.
     *
     * @param runtime runtime under test
     */
    static void awaitClosed(Argon2Runtime runtime) {
        awaitState("runtime closed to new admissions").until(runtime::isClosed);
    }
}
