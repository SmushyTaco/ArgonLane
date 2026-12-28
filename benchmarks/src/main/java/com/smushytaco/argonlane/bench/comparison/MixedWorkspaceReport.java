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
import com.smushytaco.argonlane.bench.comparison.MixedWorkspaceComparison.Scenario;
import com.smushytaco.argonlane.bench.comparison.MixedWorkspaceComparison.Window;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Properties;
import java.util.stream.Stream;

/** Keeps successful file creation separate from the validity of the measurements in that file. */
@NullMarked
final class MixedWorkspaceReport {
    private final Path file;
    private final Properties data;
    private final @Nullable Properties prior;
    private final boolean mismatch;
    private String quality;

    @SuppressWarnings("java:S1192")
    MixedWorkspaceReport(Path file, Properties environment, @Nullable Path baseline) throws IOException {
        this.file = file;
        data = environment;
        if (baseline != null && (same(baseline, file) || same(baseline, sidecar(file))
                || same(baseline, MixedWorkspaceTails.summaryPath(file))
                || same(baseline, MixedWorkspaceTails.samplesPath(file))))
            throw new IllegalArgumentException("Choose a separate report for the new run");
        prior = baseline == null ? null : read(baseline);
        mismatch = prior != null && !compatible(data, prior);
        quality = prior == null ? "reference" : "comparable";
    }

    private static boolean same(Path input, Path output) throws IOException {
        return input.toAbsolutePath().normalize().equals(output.toAbsolutePath().normalize())
                || Files.exists(output) && Files.isSameFile(input, output);
    }

    static Path sidecar(Path file) {
        return file.resolveSibling(file.getFileName() + ".properties");
    }

    static Properties read(Path file) throws IOException {
        var data = new Properties();
        try (var stream = Files.newInputStream(file)) { data.load(stream); }
        return data;
    }

    /** A partial, mismatched or legacy reference cannot establish a valid comparison. */
    @SuppressWarnings("java:S1192")
    static boolean compatible(Properties current, Properties reference) {
        return "complete".equals(reference.getProperty("completion"))
                && "stable".equals(reference.getProperty("status"))
                && ("reference".equals(reference.getProperty("comparison"))
                        || "comparable".equals(reference.getProperty("comparison")))
                && sameEnvironment(current, reference);
    }

    static boolean sameEnvironment(Properties current, Properties reference) {
        return !current.containsKey("metadata.error") && !reference.containsKey("metadata.error")
                && !"unknown".equals(current.getProperty("topology"))
                && Stream.of("platform", "jdk", "os", "processors", "workers", "seconds",
                        "workload", "rounds", "native.sha256", "topology", "affinity", "cpu")
                        .allMatch(k -> current.containsKey(k) && current.getProperty(k).equals(reference.getProperty(k)));
    }

    BufferedWriter open() throws IOException {
        Files.createDirectories(file.toAbsolutePath().getParent());
        data.setProperty("completion", "incomplete");
        data.setProperty("status", "incomplete");
        data.setProperty("comparison", "pending");
        save(file, data);
        return Files.newBufferedWriter(file);
    }

    /** Separates control instability from differences in request mix and cache behavior. */
    static String compare(Properties current, String key, Properties reference, String priorKey,
            MeasurementQuality quality) {
        if (quality.drift()) return "control-drift";
        return Mix.read(current, key).matches(Mix.read(reference, priorKey)) ? "comparable" : "mix-mismatch";
    }

    private static final String HEADER = "round,profile,start,observed,count,opsPerSecond,meanMs,p50Ms,p95Ms,p99Ms,"
            + "hits,misses,evictions,largeFraction,switchFraction,hitFraction,controlBeforeMs,controlAfterMs,"
            + "meanAdmissionMs,meanQueueMs,meanExecutionMs,meanReleaseMs,p99ReleaseMs,"
            + "controlSpreadPct,aboveP99,p99IsMaximumRank,comparison";

    void recordWindow(BufferedWriter csv, int round, Scenario scenario, Window row, double before, double after)
            throws IOException {
        String key = scenario.key() + "." + round;
        row.mix().store(data, key);
        data.setProperty(key + ".before", Double.toString(before));
        data.setProperty(key + ".after", Double.toString(after));
        data.setProperty(key + ".p99", Double.toString(row.p99()));
        data.setProperty(key + ".p50", Double.toString(row.median()));
        data.setProperty(key + ".mean", Double.toString(row.mean()));
        data.setProperty(key + ".p95", Double.toString(row.p95()));
        int above = MeasurementQuality.aboveP99(row.count());
        data.setProperty(key + ".count", Integer.toString(row.count()));
        data.setProperty(key + ".aboveP99", Integer.toString(above));
        var reference = prior == null ? data : prior;
        String priorKey = prior == null ? scenario.key() + ".1" : key;
        var controls = MeasurementQuality.controls(data, key, reference, priorKey);
        data.setProperty(key + ".controlSpreadPct", Double.toString(controls.spreadPercent()));
        String status = mismatch ? "environment-mismatch" : compare(data, key, reference, priorKey, controls);
        if (prior == null && status.equals("comparable")) status = round == 1 ? "reference" : "within-run";
        if (!status.equals("reference") && !status.equals("within-run") && !status.equals("comparable")) {
            if (quality.equals("reference") || quality.equals("comparable")) quality = status;
            else if (!quality.equals(status)) quality = "multiple-mismatches";
        }
        if (!data.containsKey("rows")) csv.write(HEADER + "\n");
        data.setProperty("rows", Integer.toString(Integer.parseInt(data.getProperty("rows", "0")) + 1));
        data.setProperty(key + ".comparison", status);
        var p = row.phases();
        String phase = p == null ? ",,,," : String.format(Locale.ROOT, "%.6f,%.6f,%.6f,%.6f,%.6f",
                p.admission(), p.queue(), p.execution(), p.release(), p.release99());
        csv.write(String.format(Locale.ROOT,
                "%d,%s,%s,%b,%d,%.4f,%.4f,%.4f,%.4f,%.4f,%d,%d,%d,%.5f,%.5f,%.5f,%.4f,%.4f,%s,%.5f,%d,%b,%s%n",
                round, scenario.profile(), scenario.start(), scenario.observed(), row.count(), row.rate(), row.mean(),
                row.median(), row.p95(), row.p99(), row.hits(), row.misses(), row.evictions(), row.mix().large(),
                row.mix().switches(), row.mix().hits(), before, after, phase, controls.spreadPercent(),
                above, above == 0, status));
        csv.flush();
    }

    /** Called after the CSV has closed successfully. */
    void finish() throws IOException {
        if (!data.containsKey("rows")) throw new IllegalStateException("No measurements");
        data.setProperty("completion", "complete");
        data.setProperty("comparison", quality);
        data.setProperty("status", quality.equals("reference") || quality.equals("comparable") ? "stable" : "inconclusive");
        save(file, data);
    }

    static void save(Path file, Properties values) throws IOException {
        try (var output = Files.newOutputStream(sidecar(file))) {
            values.store(output, "ArgonLane mixed workspace measurements");
        }
    }
}
