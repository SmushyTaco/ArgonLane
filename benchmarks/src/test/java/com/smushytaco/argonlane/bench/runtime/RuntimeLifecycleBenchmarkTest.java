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
import org.junit.jupiter.api.Test;

/** Ensures the shutdown fixture uses a fresh owned runtime for every invocation. */
@NullMarked
class RuntimeLifecycleBenchmarkTest {
    /** Exercises both pooled and uncached lifetimes outside the JMH harness. */
    @Test
    void closesEveryRuntime() {
        var fixture = new RuntimeLifecycleBenchmark();
        var state = new RuntimeLifecycleBenchmark.Warmed();
        for (boolean reuse : new boolean[]{true, false}) {
            fixture.pooling = reuse;
            fixture.createAndClose();
            fixture.firstUseAndClose();
            for (int i = 0; i < 2; i++) {
                state.prepare(fixture);
                fixture.closeWarmed(state);
                state.checkClosed();
            }
        }
    }
}
