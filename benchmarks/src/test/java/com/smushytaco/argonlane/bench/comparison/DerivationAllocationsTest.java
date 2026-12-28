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

import com.smushytaco.argonlane.exception.MemoryLockException;
import com.smushytaco.argonlane.platform.FailureStage;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Checks lifecycle attribution without assuming a particular JVM object layout or JIT tier. */
@NullMarked
class DerivationAllocationsTest {
    @ParameterizedTest
    @EnumSource
    void reportsAllBlocksSeparatelyFromWarmupAndShutdown(DerivationAllocations.Mode mode) {
        List<String> rows;
        try {
            rows = DerivationAllocations.measure(mode, 1, 2, 3);
        } catch (MemoryLockException refused) {
            if (mode.protectedInputs() && refused.stage() == FailureStage.ALLOCATE)
                Assumptions.abort("Host refused temporary page locking");
            throw refused;
        }
        assertEquals("mode,memoryMiB,phase,operations,bytes,bytesPerOp,jvmBytes,jvmBytesPerOp", rows.getFirst());
        String[] phases = {"setup", "first", "warmup", "steady-1", "steady-2", "steady-3", "steady-4", "teardown"};
        assertEquals(phases.length + 1, rows.size());
        for (int i = 0; i < phases.length; i++) {
            var fields = rows.get(i + 1).split(",");
            assertEquals(mode.name(), fields[0]);
            assertEquals("1", fields[1]);
            assertEquals(phases[i], fields[2]);
            int count = switch (phases[i]) {
                case "warmup" -> 2 * mode.clients();
                case "first", "setup", "teardown" -> 1;
                default -> 3 * mode.clients();
            };
            assertEquals(count, Integer.parseInt(fields[3]));
            long bytes = Long.parseLong(fields[4]);
            assertTrue(bytes >= 0);
            long jvm = Long.parseLong(fields[6]);
            assertTrue(jvm >= 0);
            assertEquals((double) jvm / count, Double.parseDouble(fields[7]));
            assertEquals((double) bytes / count, Double.parseDouble(fields[5]));
        }
    }

    /** Splitting warmup preserves the requested total and leaves the steady blocks untouched. */
    @Test
    void isolatesTheObservedSpecializationCall() {
        var rows = DerivationAllocations.measure(DerivationAllocations.Mode.FRESH, 1, 129, 2);
        assertTrue(rows.get(3).contains(",warmup,126,"));
        assertTrue(rows.get(4).contains(",call-128,1,"));
        assertTrue(rows.get(5).contains(",warmup-rest,2,"));
        assertTrue(rows.get(6).contains(",steady-1,2,"));
        assertTrue(rows.getLast().contains(",teardown,1,"));
    }

    @Test
    void rejectsEmptyMeasurementWindows() {
        var mode = DerivationAllocations.Mode.FRESH;
        assertThrows(IllegalArgumentException.class, () -> DerivationAllocations.measure(mode, 1, 0, 1));
        assertThrows(IllegalArgumentException.class, () -> DerivationAllocations.measure(mode, 1, 1, 0));
        assertThrows(IllegalArgumentException.class, () -> DerivationAllocations.measure(mode, 0, 1, 1));
    }
}
