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

import com.smushytaco.argonlane.bench.comparison.MixedWorkspaceComparison.Phases;
import com.smushytaco.argonlane.bench.comparison.MixedWorkspaceComparison.Sample;
import com.smushytaco.argonlane.bench.comparison.MixedWorkspaceComparison.Scenario;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/** Breaks down completed synthetic requests after the measurement window and control have ended. */
@NullMarked
final class MixedWorkspaceTails {
    private MixedWorkspaceTails() {}

    /** Sibling summary for each window, including separate rows for each observed workspace size. */
    static Path summaryPath(Path file) {
        return file.resolveSibling(file.getFileName() + ".tails.csv");
    }

    /** Sibling timing-only export. Never includes inputs, hashes or wall-clock timestamps. */
    static Path samplesPath(Path file) {
        return file.resolveSibling(file.getFileName() + ".samples.csv");
    }

    /** The tail includes every request tied at the nearest-rank p99 threshold. */
    @SuppressWarnings("java:S6665")
    record Tail(int count, double median, double p95, double p99, int tailCount, double tailMean,
                double largeFraction, @Nullable Phases phases) {}

    /** Sorts a separate view so raw samples retain completion order. Durations are in milliseconds. */
    static Tail summarize(List<Sample> samples) {
        if (samples.isEmpty()) throw new IllegalArgumentException("Empty window");
        var sorted = samples.stream().sorted(Comparator.comparingLong(Sample::duration)).toList();
        int n = sorted.size();
        int start = MeasurementQuality.p99Index(n);
        long threshold = sorted.get(start).duration();
        while (start > 0 && sorted.get(start - 1).duration() == threshold) start--;
        var tail = sorted.subList(start, n);
        return new Tail(n, sorted.get((n - 1) / 2).duration() / 1e6,
                sorted.get(n - 1 - n / 20).duration() / 1e6, threshold / 1e6, tail.size(),
                tail.stream().mapToLong(Sample::duration).average().orElseThrow() / 1e6,
                tail.stream().mapToInt(Sample::profile).average().orElseThrow(), Phases.of(tail));
    }

    /** Opens a sample writer only when explicitly enabled. */
    static @Nullable BufferedWriter openSamples(Path file, boolean enabled) throws IOException {
        return enabled ? Files.newBufferedWriter(samplesPath(file)) : null;
    }

    /** Writes one header to each enabled output. */
    static void headers(BufferedWriter summary, @Nullable BufferedWriter raw) throws IOException {
        summary.write("round,profile,start,observed,sizeMiB,count,p50Ms,p95Ms,p99Ms,aboveP99,tailCount,"
                + "tailMeanMs,tailLargeFraction,tailAdmissionMs,tailQueueMs,tailExecutionMs,tailReleaseMs\n");
        if (raw != null) raw.write("round,profile,start,observed,sizeMiB,endOffsetNs,elapsedNs,"
                + "admissionNs,queueNs,executionNs,releaseNs\n");
    }

    /** Exports only the filtered window. Queue time is already included in admission time. */
    static void write(BufferedWriter summary, @Nullable BufferedWriter raw, int round, Scenario scenario,
            List<Sample> samples, long origin) throws IOException {
        String prefix = round + "," + scenario.profile() + "," + scenario.start() + "," + scenario.observed() + ",";
        row(summary, prefix, "all", samples);
        row(summary, prefix, "32", samples.stream().filter(s -> s.profile() == 0).toList());
        row(summary, prefix, "64", samples.stream().filter(s -> s.profile() == 1).toList());
        if (raw == null) return;
        for (var s : samples) {
            var r = s.report();
            String phases = r == null ? ",,," : r.admissionTime().toNanos() + "," + r.queueTime().toNanos()
                    + "," + r.executionTime().toNanos() + "," + r.releaseTime().toNanos();
            raw.write(prefix + (s.profile() == 0 ? 32 : 64) + "," + (s.end() - origin)
                    + "," + s.duration() + "," + phases + "\n");
        }
    }

    /** Omits absent sizes and leaves unobserved phase columns blank. */
    private static void row(BufferedWriter target, String prefix, String size, List<Sample> samples)
            throws IOException {
        if (samples.isEmpty()) return;
        var t = summarize(samples);
        var p = t.phases();
        var phases = p == null ? ",,," : String.format(Locale.ROOT, "%.6f,%.6f,%.6f,%.6f",
                p.admission(), p.queue(), p.execution(), p.release());
        target.write(String.format(Locale.ROOT, "%s%s,%d,%.6f,%.6f,%.6f,%d,%d,%.6f,%.6f,%s%n",
                prefix, size, t.count(), t.median(), t.p95(), t.p99(), MeasurementQuality.aboveP99(t.count()),
                t.tailCount(), t.tailMean(), t.largeFraction(), phases));
    }
}
