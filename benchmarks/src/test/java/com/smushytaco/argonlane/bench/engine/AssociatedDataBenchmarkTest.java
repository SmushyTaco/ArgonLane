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

import com.smushytaco.argonlane.config.AssociatedData;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

/** Checks the benchmark matrix before comparing per-operation allocations. */
@NullMarked
class AssociatedDataBenchmarkTest {
    /** Every fixture must produce distinct results and allow reuse without retaining output after teardown. */
    @Test
    void casesExerciseDifferentInputsAndReleaseTheirOutputs() {
        var tags = new HashSet<String>();
        var words = new HashSet<Long>();
        for (boolean keyed : new boolean[]{false, true}) {
            for (int length : new int[]{0, AssociatedData.MAX_LENGTH}) {
                var fixture = new AssociatedDataBenchmark();
                fixture.keyed = keyed;
                fixture.contextBytes = length;
                fixture.setup();
                byte[] output;
                try {
                    output = fixture.deriveInto();
                    var tag = HexFormat.of().formatHex(output);
                    assertTrue(tags.add(tag));
                    long first = fixture.fillMemory();
                    assertTrue(words.add(first));
                    assertTrue(fixture.verifyEncoded());
                    assertEquals(tag, HexFormat.of().formatHex(fixture.deriveInto()));
                    assertEquals(first, fixture.fillMemory());
                } finally {
                    fixture.close();
                }
                assertArrayEquals(new byte[32], output);
            }
        }
    }
}
