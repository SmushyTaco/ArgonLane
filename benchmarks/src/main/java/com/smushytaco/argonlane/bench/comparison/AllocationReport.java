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
import org.openjdk.jmh.results.RunResult;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;

/** Per-JVM allocation diagnostics, separate from the unmodified JMH aggregates. */
@NullMarked
final class AllocationReport {
    private static final String METRIC = "gc.alloc.rate.norm";

    private AllocationReport() {}

    /** A robust pre-final estimate and the last measurement, in bytes per operation. */
    @SuppressWarnings("java:S6665")
    record Sample(String status, double steady, double last) {
        /** Only flag a large final increase over a sufficiently stable, complete window. */
        static Sample of(int expected, double... values) {
            if (values.length == 0 || values.length != expected)
                return new Sample("incomplete", Double.NaN, Double.NaN);
            for (double value : values) {
                if (!Double.isFinite(value) || value < 0)
                    return new Sample("invalid", Double.NaN, Double.NaN);
            }
            int n = values.length - 1;
            double last = values[n];
            if (n < 3) return new Sample("insufficient", Double.NaN, last);
            double[] earlier = Arrays.copyOf(values, n);
            Arrays.sort(earlier);
            double median = earlier[(n - 1) / 2] / 2 + earlier[n / 2] / 2;
            double margin = Math.max(16, median * 0.15);
            String status;
            if (earlier[n - 1] - earlier[0] > margin) status = "noisy";
            else if (last - median > margin) status = "final-spike";
            else status = "ok";
            return new Sample(status, median, last);
        }
    }

    /** Leaves unavailable numbers blank, including estimates with too few iterations. */
    private static String number(double value) {
        return Double.isFinite(value) ? Double.toString(value) : "";
    }

    /** Returns one row per measured JVM when the GC profiler reported normalized allocations. */
    static List<String> rows(Collection<RunResult> results) {
        var lines = new ArrayList<String>();
        lines.add("benchmark,threads,fork,status,jmhBytesPerOp,steadyBytesPerOp,lastBytesPerOp,deltaBytesPerOp");
        for (var result : results) {
            var aggregate = result.getSecondaryResults().get(METRIC);
            if (aggregate == null) continue;
            var params = result.getParams();
            int fork = 0;
            for (var trial : result.getBenchmarkResults()) {
                double[] values = trial.getIterationResults().stream().mapToDouble(iteration -> {
                    var metric = iteration.getSecondaryResults().get(METRIC);
                    return metric == null ? Double.NaN : metric.getScore();
                }).toArray();
                var sample = Sample.of(params.getMeasurement().getCount(), values);
                lines.add(params.id() + "," + params.getThreads() + "," + ++fork + "," + sample.status()
                        + "," + number(aggregate.getScore()) + "," + number(sample.steady())
                        + "," + number(sample.last()) + "," + number(sample.last() - sample.steady()));
                if (sample.status().equals("final-spike"))
                    System.getLogger(AllocationReport.class.getName()).log(System.Logger.Level.WARNING,
                            "High final-iteration allocations for " + params.id() + ", fork " + fork
                                    + " (" + sample.steady() + " to " + sample.last() + " B/op)");
            }
        }
        return lines;
    }
}
