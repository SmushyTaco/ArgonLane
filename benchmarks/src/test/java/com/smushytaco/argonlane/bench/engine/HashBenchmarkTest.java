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

package com.smushytaco.argonlane.bench.engine;

import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/** Confirms that prepared views follow the current contents of the reusable arrays. */
@NullMarked
class HashBenchmarkTest {
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    @SuppressWarnings("DataFlowIssue")
    void preparedViewsUseTheSameBuffersAndResultsAsArrayDerivation(boolean pooled) {
        var benchmark = new HashBenchmark();
        benchmark.memory = 1;
        benchmark.lanes = 4;
        benchmark.workers = 4;
        benchmark.slots = 2;
        benchmark.passes = 2;
        benchmark.pooled = pooled;
        benchmark.setup();
        try {
            var input = new HashBenchmark.Views();
            input.setup(benchmark);
            try {
                for (int i = 1; i <= 2; i++) {
                    input.password[0] = (byte) i;
                    input.salt[0] = (byte) (i + 1);
                    var expected = benchmark.reuse(input).clone();
                    Arrays.fill(input.out, (byte) 0);
                    assertSame(input.out, benchmark.fresh(input));
                    assertArrayEquals(expected, input.out);
                    Arrays.fill(input.out, (byte) 0);
                    assertSame(input.out, benchmark.wrappedViews(input));
                    assertArrayEquals(expected, input.out);
                    Arrays.fill(input.out, (byte) 0);
                    assertSame(input.out, benchmark.preparedViews(input));
                    assertArrayEquals(expected, input.out);
                }
            } finally {
                input.close();
            }
        } finally {
            benchmark.close();
        }
    }
}
