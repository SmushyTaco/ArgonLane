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

import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.bench.comparison.LibraryBenchmark.Route;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.ArrayList;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** Tests benchmark contracts with small synthetic inputs and deterministic measurements. */
@NullMarked
class LibraryBenchmarkTest {
    /** The benchmark must not override any setting of either production preset. */
    @ParameterizedTest
    @EnumSource(value = Route.class, names = {"DEFAULT", "SUSTAINED"})
    void usesUnmodifiedPresets(Route route) {
        try (var benchmark = new LibraryBenchmark();
                var expected = Argon2Runtime.builder().sustainedLoad(route == Route.SUSTAINED).build()) {
            benchmark.route = route;
            benchmark.start();
            var actual = benchmark.runtime();
            assertEquals(expected.workerThreads(), actual.workerThreads());
            assertEquals(expected.workerScheduling(), actual.workerScheduling());
            assertEquals(expected.maxConcurrentOperations(), actual.maxConcurrentOperations());
            assertEquals(expected.workspacePooling(), actual.workspacePooling());
            assertEquals(expected.workspaceMemoryBudget(), actual.workspaceMemoryBudget());
            assertEquals(expected.maxCachedMemory(), actual.maxCachedMemory());
            assertEquals(expected.maxCachedWorkspaces(), actual.maxCachedWorkspaces());
        }
    }

    /** Each route must return an independent result matching the shared reference. */
    @ParameterizedTest
    @EnumSource(Route.class)
    void equivalentOutputsAndFreshArrays(Route route) {
        if (route == Route.ARGON_JVM) {
            String os = System.getProperty("os.name");
            assumeTrue(System.getProperty("os.arch").equals("amd64") &&
                    (os.startsWith("Windows") || os.equals("Linux") && !System.getProperty(
                            "argonlane.test.platform", "").startsWith("linux-musl")));
        }
        try (var benchmark = new LibraryBenchmark(); var input = new LibraryBenchmark.Input()) {
            benchmark.route = route;
            benchmark.warmupProfile();
            input.start(benchmark);
            var first = benchmark.derive(input);
            var second = benchmark.derive(input);
            assertNotSame(first, second);
            assertEquals(32, first.length);
            assertArrayEquals(first, second);
        }
    }

    /** Validate round weighting, allocation medians and the absence of invented concurrent latency. */
    @Test
    void fourProfilesUseIndependentRoundRatesAndMedianAllocation() {
        var labels = Map.of("ARGON_JVM", "reference");
        var rows = new ArrayList<String>();
        for (var profile : new String[]{"64-3-4-1", "64-3-4-4", "64-3-1-1", "19-2-1-1"}) {
            for (int i = 0; i < 4; i++) {
                rows.add(profile + ",ARGON_JVM,1," + i + ",10,1000000000,100,200");
                rows.add(profile + ",ARGON_JVM,2," + i + ",60,2000000000,1200,2400");
            }
        }
        var result = LibraryComparison.tables(labels, rows);
        assertEquals(4, result.lines().filter(s -> s.startsWith("## ")).count());
        assertEquals(3, result.lines().filter(s -> s.contains("| 20.00 | 50.00 | 15 | 30 | 1.00×")).count());
        assertTrue(result.contains("| 20.00 | — | 15 | 30 | 1.00×"));
        rows.removeLast();
        assertThrows(IllegalArgumentException.class, () -> LibraryComparison.tables(labels, rows));
    }
}
