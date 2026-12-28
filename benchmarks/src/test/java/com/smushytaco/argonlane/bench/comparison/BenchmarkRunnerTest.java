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
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.infra.BenchmarkParams;
import org.openjdk.jmh.infra.IterationParams;
import org.openjdk.jmh.results.*;
import org.openjdk.jmh.runner.IterationType;
import org.openjdk.jmh.runner.WorkloadParams;
import org.openjdk.jmh.runner.options.TimeValue;

import java.util.List;
import java.util.concurrent.TimeUnit;

import static com.smushytaco.argonlane.bench.comparison.BenchmarkRunner.Quality;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Protects per-trial reporting without depending on wall-clock timings in CI. */
@NullMarked
class BenchmarkRunnerTest {
    /** The threshold includes exactly 15 percent and is independent of fork order. */
    @Test
    void detectsBetweenForkDrift() {
        assertEquals("ok", Quality.of(2, 115, 100).status());
        assertEquals("drift", Quality.of(2, 100, 115.01).status());
        assertEquals("drift", Quality.of(3, 48, 19, 48).status());
        assertEquals("0.0", Quality.of(2, 42, 42).spread());
    }

    /** An incomplete, invalid or single-process sample must never be presented as stable. */
    @Test
    void reportsUnusableSamplesWithoutInventingASpread() {
        assertEquals(new Quality("insufficient", ""), Quality.of(0, 12));
        assertEquals(new Quality("insufficient", ""), Quality.of(1, 12));
        assertEquals(new Quality("incomplete", ""), Quality.of(3, 12, 12));
        for (double invalid : new double[]{0, -1, Double.NaN, Double.POSITIVE_INFINITY})
            assertEquals(new Quality("invalid", ""), Quality.of(2, invalid, 1));
    }

    /** Each synthetic fork has two measurements and an unrelated secondary metric. */
    private static BenchmarkResult fork(BenchmarkParams params, long first, long second) {
        return new BenchmarkResult(params, List.of(iteration(params, first), iteration(params, second)));
    }

    /** Constructs one primary nanoseconds-per-operation sample and a secondary control. */
    private static IterationResult iteration(BenchmarkParams params, long nanos) {
        var row = new IterationResult(params, params.getMeasurement(), new IterationResultMetaData(1, 1));
        row.addResult(new AverageTimeResult(ResultRole.PRIMARY, "trial", 1, nanos, TimeUnit.NANOSECONDS));
        row.addResult(new AverageTimeResult(ResultRole.SECONDARY, "control", 1, 999, TimeUnit.NANOSECONDS));
        return row;
    }

    /** Ties a constructed GC secondary result to its JVM, including the untouched JMH mean. */
    @Test
    void keepsTheUnadjustedAggregateAlongsidePerForkEstimates() {
        var time = TimeValue.seconds(1);
        var params = new BenchmarkParams("allocation", "target", true, 1, new int[]{1}, List.of(),
                2, 1, new IterationParams(IterationType.WARMUP, 1, time, 1),
                new IterationParams(IterationType.MEASUREMENT, 4, time, 1),
                Mode.AverageTime, new WorkloadParams(), TimeUnit.NANOSECONDS, 1,
                "java", List.of(), "25", "vm", "25", "1.37", time);
        var first = new BenchmarkResult(params, List.of(allocation(params, 10), allocation(params, 11),
                allocation(params, 12), allocation(params, 103)));
        var second = new BenchmarkResult(params, List.of(allocation(params, 20), allocation(params, 20),
                allocation(params, 20), allocation(params, 20)));
        var rows = AllocationReport.rows(List.of(new RunResult(params, List.of(first, second))));
        assertEquals(3, rows.size());
        assertTrue(rows.get(1).endsWith(",1,final-spike,27.0,11.0,103.0,92.0"), rows::toString);
        assertTrue(rows.get(2).endsWith(",2,ok,27.0,20.0,20.0,0.0"), rows::toString);
    }

    /** Adds the normalized allocation metric independently of elapsed time. */
    private static IterationResult allocation(BenchmarkParams params, int bytes) {
        var row = iteration(params, 10);
        row.addResult(new ScalarResult("gc.alloc.rate.norm", bytes, "B/op", AggregationPolicy.AVG));
        return row;
    }

    /** The report compares fork scores independently even when individual iterations are noisy. */
    @Test
    void isolatesTrialsAndUsesOnlyPrimaryForkScores() {
        var time = TimeValue.seconds(1);
        var params = new BenchmarkParams("trial", "target", true, 1, new int[]{1}, List.of(),
                2, 1, new IterationParams(IterationType.WARMUP, 1, time, 1),
                new IterationParams(IterationType.MEASUREMENT, 2, time, 1),
                Mode.AverageTime, new WorkloadParams(), TimeUnit.NANOSECONDS, 1,
                "java", List.of(), "25", "vm", "25", "1.37", time);
        var first = new RunResult(params, List.of(fork(params, 1, 19), fork(params, 10, 10)));
        var second = new RunResult(params, List.of(fork(params, 30, 50), fork(params, 60, 60)));
        assertEquals(1, AllocationReport.rows(List.of(first, second)).size());
        var rows = BenchmarkRunner.report(List.of(first, second));
        assertEquals(3, rows.size());
        assertTrue(rows.get(1).endsWith(",2,2,ok,0.0,10.0 10.0"), rows::toString);
        assertTrue(rows.get(2).endsWith(",2,2,drift,50.0,40.0 60.0"), rows::toString);
    }
}
