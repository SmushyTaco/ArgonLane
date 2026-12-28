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

import com.smushytaco.argonlane.bench.comparison.MixedWorkspaceComparison.Mix;
import com.smushytaco.argonlane.bench.comparison.MixedWorkspaceComparison.Sample;
import com.smushytaco.argonlane.bench.comparison.MixedWorkspaceComparison.Snapshot;
import com.smushytaco.argonlane.bench.comparison.MixedWorkspaceComparison.Start;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.WorkspaceCacheStats;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.*;

/** Validates phase selection and comparison decisions independently of operating system scheduling. */
@NullMarked
class MixedWorkspaceComparisonTest {
    @Test
    void cacheFitsExactlyTwoWorkspacesOfEachSize() {
        try (var runtime = MixedWorkspaceComparison.Profile.RETAIN.settings().build()) {
            var small = Argon2Parameters.builder().memory(MemorySize.ofMiB(32)).build();
            var large = Argon2Parameters.builder().memory(MemorySize.ofMiB(64)).build();
            var pair = runtime.workspaceCharge(small).plus(runtime.workspaceCharge(large));
            assertEquals(pair.multipliedBy(2), runtime.maxCachedMemory());
        }
    }

    private static int[] initial(Start start) {
        return IntStream.range(0, 4).map(start::initial).toArray();
    }

    @Test
    void controlsSelectTheIntendedFirstWave() {
        assertArrayEquals(new int[]{0, 0, 0, 0}, initial(Start.GROUPED));
        assertArrayEquals(new int[]{0, 1, 0, 1}, initial(Start.STAGGERED));
        assertArrayEquals(initial(Start.STAGGERED), initial(Start.FREE));
    }

    @Test
    void windowExcludesWarmupAndDrainAndOrdersSamplesByCompletion() {
        var begin = new Snapshot(100, new WorkspaceCacheStats(0, MemorySize.ZERO, 5, 7, 0, 4));
        var end = new Snapshot(1_000_000_100, new WorkspaceCacheStats(0, MemorySize.ZERO, 8, 8, 0, 6));
        var samples = new ArrayList<>(List.of(new Sample(0, begin.time(), 100),
                new Sample(1, end.time(), 4_000_000), new Sample(0, 10_000_000, 1_000_000),
                new Sample(1, 30_000_000, 3_000_000), new Sample(0, 20_000_000, 2_000_000),
                new Sample(1, end.time() + 1, 100)));
        var row = MixedWorkspaceComparison.summarize(samples, begin, end);
        assertEquals(4, row.count());
        assertEquals(4.0, row.rate());
        assertEquals(2.5, row.mean());
        assertEquals(2.0, row.median());
        assertEquals(4.0, row.p95());
        assertEquals(4.0, row.p99());
        assertEquals(3, row.hits());
        assertEquals(1, row.misses());
        assertEquals(2, row.evictions());
        assertEquals(new Mix(.5, 1.0 / 3, .75), row.mix());
    }

    @Test
    void equalSizeSharesDoNotHideOrderingOrCacheChanges() {
        var reference = new Mix(.5, .25, .625);
        assertTrue(reference.matches(new Mix(.49, .28, .59)));
        assertFalse(reference.matches(new Mix(.5, .75, .625)));
        assertFalse(reference.matches(new Mix(.5, .25, .125)));
        assertFalse(reference.matches(new Mix(.7, .25, .625)));
        assertFalse(reference.matches(new Mix(.5, .25, Double.NaN)));
        assertFalse(new Mix(1, 0, 1).matches(new Mix(1.01, 0, 1)));
    }

    @Test
    void missingOrInvalidBaselinesCannotPassAsMatchedWorkloads() {
        var data = new Properties();
        var reference = new Mix(.5, .75, .125);
        reference.store(data, "STAGGERED.1");
        assertEquals(reference, Mix.read(data, "STAGGERED.1"));
        assertFalse(reference.matches(Mix.read(data, "STAGGERED.2")));
        data.setProperty("STAGGERED.1.switches", "broken");
        assertFalse(reference.matches(Mix.read(data, "STAGGERED.1")));
        data.remove("STAGGERED.1.switches");
        assertFalse(reference.matches(Mix.read(data, "STAGGERED.1")));
    }
}
