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

import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Checks every disposal is observed and long eligible admissions reuse one timer. */
@NullMarked
class WorkspaceReturnBenchmarkTest {
    @Test
    void timerIdentityIsStableAcrossEmptyIntervals() {
        var trial = new WorkspaceReturnBenchmark();
        try {
            trial.cacheable = true;
            trial.gapMillis = 4;
            var counts = new WorkspaceReturnBenchmark.Counts();
            var first = trial.returns(counts).clone();
            assertEquals(4, counts.expirations);
            assertEquals(1, counts.timers);
            trial.cacheable = false;
            var control = new WorkspaceReturnBenchmark.Counts();
            assertArrayEquals(first, trial.returns(control));
            assertEquals(4, control.expirations);
            assertTrue(control.timers >= 1 && control.timers <= 4);
        } finally {
            trial.close();
        }
    }
}
