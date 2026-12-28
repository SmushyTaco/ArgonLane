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

package com.smushytaco.argonlane.bench.comparison;

import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import static com.smushytaco.argonlane.bench.comparison.AllocationReport.Sample;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/** Checks steady-state estimates without depending on an actual allocation rate. */
@NullMarked
class AllocationReportTest {
    /** A high last iteration is preserved separately and never enters the pre-final median. */
    @Test
    void separatesLastIterationAndPreservesRawOrder() {
        double[] values = {2088, 2092, 2086, 6702};
        var sample = Sample.of(4, values);
        assertEquals(new Sample("final-spike", 2088, 6702), sample);
        assertArrayEquals(new double[]{2088, 2092, 2086, 6702}, values);
        assertEquals(new Sample("ok", 200, 230), Sample.of(5, 201, 199, 200, 200, 230));
        assertEquals("ok", Sample.of(4, 0, 0, 0, 16).status());
        assertEquals("final-spike", Sample.of(4, 0, 0, 0, 17).status());
    }

    /** A noisy, incomplete or invalid trial must not be reported as stable. */
    @Test
    void marksUnusableSamples() {
        assertEquals("noisy", Sample.of(4, 1, 50, 51, 300).status());
        assertEquals("incomplete", Sample.of(5, 1, 2, 3, 4).status());
        assertEquals("insufficient", Sample.of(3, 1, 2, 3).status());
        for (double value : new double[]{-1, Double.NaN, Double.POSITIVE_INFINITY})
            assertEquals("invalid", Sample.of(4, 1, value, 1, 1).status());
    }
}
