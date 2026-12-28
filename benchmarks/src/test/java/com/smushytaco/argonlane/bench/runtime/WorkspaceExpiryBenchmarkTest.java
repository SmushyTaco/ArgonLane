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

package com.smushytaco.argonlane.bench.runtime;

import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.*;

/** Checks benchmark output ownership across the timer and contention controls. */
@NullMarked
class WorkspaceExpiryBenchmarkTest {
    @ParameterizedTest
    @ValueSource(longs = {0, 1, 60000})
    void timeoutAndSlotCountPreserveDerivation(long millis) {
        var expected = derive(1, millis);
        assertEquals(32, expected.length);
        assertArrayEquals(expected, derive(2, 0));
    }

    /** Run two consecutive calls against the same cache and check that outputs are independent. */
    private static byte[] derive(int slots, long millis) {
        var benchmark = new WorkspaceExpiryBenchmark();
        benchmark.memoryKiB = 64;
        benchmark.slots = slots;
        benchmark.idleMillis = millis;
        benchmark.setup();
        try {
            var first = benchmark.checkout();
            var second = benchmark.checkout();
            assertNotSame(first, second);
            assertArrayEquals(first, second);
            return first;
        } finally {
            benchmark.close();
        }
    }
}
