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

package com.smushytaco.argonlane.bench.memory;

import com.smushytaco.argonlane.memory.MemoryLock;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.*;

/** Ensures the measurement variants preserve output ownership and verification outcomes. */
@NullMarked
class SegmentBenchmarkTest {
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void freshResultsAndVerificationBoundaries(boolean pooled) {
        var shared = new SegmentBenchmark.Shared();
        shared.memoryKiB = 64;
        shared.policy = MemoryLock.OFF;
        shared.pooled = pooled;
        shared.setup();
        var benchmark = new SegmentBenchmark();
        try {
            var fresh = benchmark.freshViews(shared);
            var prepared = benchmark.preparedInputs(shared);
            var copied = benchmark.copiedOutput(shared);
            assertNotSame(fresh, prepared);
            assertNotSame(prepared, copied);
            assertArrayEquals(fresh, prepared);
            assertArrayEquals(prepared, copied);
            for (int size : new int[]{20, 47, 48, 257}) {
                var fixture = new SegmentBenchmark.VerificationInput();
                fixture.passwordBytes = size;
                fixture.setup(shared);
                try {
                    assertTrue(benchmark.rawMatch(shared, fixture));
                    assertTrue(benchmark.rawPeppered(shared, fixture));
                    assertFalse(benchmark.rawMismatch(shared, fixture));
                } finally {
                    fixture.clear();
                }
            }
        } finally {
            benchmark.close();
            shared.close();
        }
    }
}
