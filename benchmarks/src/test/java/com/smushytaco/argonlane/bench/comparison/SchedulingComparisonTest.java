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

import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

/** Tests comparison decisions without depending on machine load or timing. */
@NullMarked
class SchedulingComparisonTest {
    @Test
    void bothAlignedSlotsFitExactly() {
        assertEquals(134_217_854L, SchedulingComparison.BUDGET.toBytes());
    }

    @Test
    void stableAndBoundaryValuesAreAccepted() {
        assertFalse(MeasurementQuality.of(20, 20, 20, 23).drift());
        assertTrue(SchedulingComparison.drift(20, 17));
        assertFalse(SchedulingComparison.drift(23, 20));
        assertFalse(SchedulingComparison.drift(20, 23));
        assertTrue(SchedulingComparison.drift(20, 23.01));
        assertTrue(SchedulingComparison.drift(20, 16.99));
    }

    @Test
    void detectsUniformSlowdownAndTransitionsEvenInFirstRound() {
        assertTrue(MeasurementQuality.of(48, 19, 48, 48).drift());
        assertTrue(MeasurementQuality.of(19, 19, 19, 48).drift());
        assertTrue(MeasurementQuality.of(19, 19, 48, 19).drift());
        assertTrue(MeasurementQuality.of(19, 48, 48, 48).drift());
        assertTrue(SchedulingComparison.drift(34, 83));
        assertTrue(SchedulingComparison.drift(83, 34));
        assertTrue(SchedulingComparison.drift(34, Double.NaN));
        assertTrue(SchedulingComparison.drift(Double.NaN, 34));
        assertTrue(SchedulingComparison.drift(0, 0));
    }

    @Test
    void requiresMatchingEnvironmentAndStableCompletedBaseline() {
        var host = new Properties();
        host.setProperty("affinity", "0x5555");
        host.setProperty("topology", "example");
        host.setProperty("workers", "4");
        var saved = new Properties();
        saved.putAll(host);
        assertFalse(SchedulingComparison.compatible(host, saved));
        saved.setProperty("status", "inconclusive");
        assertFalse(SchedulingComparison.compatible(host, saved));
        saved.setProperty("status", "stable");
        assertTrue(SchedulingComparison.compatible(host, saved));
        saved.setProperty("affinity", "0xff0000");
        assertFalse(SchedulingComparison.compatible(host, saved));
        saved.putAll(host);
        saved.setProperty("workers", "8");
        assertFalse(SchedulingComparison.compatible(host, saved));
    }
}
