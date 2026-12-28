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
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.Main;
import org.openjdk.jmh.results.RunResult;
import org.openjdk.jmh.results.format.ResultFormatType;
import org.openjdk.jmh.runner.Runner;
import org.openjdk.jmh.runner.RunnerException;
import org.openjdk.jmh.runner.options.CommandLineOptionException;
import org.openjdk.jmh.runner.options.CommandLineOptions;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.stream.Collectors;

/** Runs JMH and checks primary scores across measured forks after all timed work has finished. */
@NullMarked
public final class BenchmarkRunner {
    private BenchmarkRunner() {}

    /**
     * Preserves JMH's command line, output formats and informational commands.
     * Explicit result files receive separate fork and allocation reports. For JSON, an optional
     * {@code ARGONLANE_JMH_BASELINE} enables session comparison. Use {@code --compare old.json new.json}
     * to compare two saved sessions without running JMH.
     *
     * @param args JMH command-line options
     * @throws IOException if JMH or the companion report cannot be written
     * @throws RunnerException if the JMH trial fails
     */
    static void main(String[] args) throws IOException, RunnerException {
        if (args.length == 3 && args[0].equals("--compare")) {
            SessionComparison.compare(Path.of(args[1]), Path.of(args[2]));
            return;
        }
        CommandLineOptions options;
        try {
            options = new CommandLineOptions(args);
        } catch (CommandLineOptionException _) {
            Main.main(args); // Let JMH explain invalid arguments and set its exit status.
            return;
        }
        if (options.shouldHelp() || options.shouldList() || options.shouldListWithParams()
                || options.shouldListProfilers() || options.shouldListResultFormats()) {
            Main.main(args);
            return;
        }
        String baseline = System.getenv("ARGONLANE_JMH_BASELINE");
        run(options, baseline == null ? null : Path.of(baseline));
    }

    /** Runs one measurement with an optional saved baseline and manages its companion reports. */
    static void run(CommandLineOptions options, @Nullable Path baseline) throws IOException, RunnerException {
        Path result = options.getResult().hasValue() ? Path.of(options.getResult().get()) : null;
        boolean json = options.getResultFormat().orElse(ResultFormatType.TEXT) == ResultFormatType.JSON;
        if (baseline != null) {
            if (!json || result == null)
                throw new IllegalArgumentException("JMH baseline comparison requires -rf json -rff <new file>");
            if (!Files.isRegularFile(baseline) || (Files.exists(result) && Files.isSameFile(baseline, result)))
                throw new IllegalArgumentException("Choose an existing baseline distinct from the result file");
        }
        // JMH can overwrite the raw file even if a later trial or reporting step fails.
        if (result != null) SessionComparison.invalidate(result, baseline);
        var results = new Runner(options).run();
        var lines = report(results);
        var allocations = AllocationReport.rows(results);
        if (result == null || !Files.isRegularFile(result)) return;
        Files.write(Path.of(result + ".forks.csv"), lines);
        Files.write(Path.of(result + ".allocations.csv"), allocations);
        if (json) {
            var host = TrialEnvironment.host();
            host.setProperty("profilers", options.getProfilers().toString());
            SessionComparison.save(result, host);
            if (baseline != null) SessionComparison.compare(baseline, result);
        }
    }

    /** Classifies one parameter combination. A single JVM cannot establish agreement across forks. */
    @SuppressWarnings("java:S6665")
    record Quality(String status, String spread) {
        /** Applies the shared 15 percent limit only to complete, positive observations. */
        static Quality of(int forks, double... scores) {
            if (scores.length != Math.max(1, forks)) return new Quality("incomplete", "");
            var quality = MeasurementQuality.of(scores);
            if (!Double.isFinite(quality.ratio())) return new Quality("invalid", "");
            if (forks < 2) return new Quality("insufficient", "");
            return new Quality(quality.drift() ? "drift" : "ok", Double.toString(quality.spreadPercent()));
        }
    }

    /** Uses JMH's primary score per measured JVM so profiler metrics and warmups never enter the spread. */
    static List<String> report(Collection<RunResult> results) {
        var lines = new ArrayList<String>();
        lines.add("benchmark,threads,unit,requestedForks,measuredResults,status,spreadPercent,scores");
        for (var result : results) {
            var params = result.getParams();
            double[] scores = result.getBenchmarkResults().stream()
                    .mapToDouble(fork -> fork.getPrimaryResult().getScore()).toArray();
            var quality = Quality.of(params.getForks(), scores);
            String state = quality.status();
            String values = Arrays.stream(scores).mapToObj(Double::toString).collect(Collectors.joining(" "));
            String unit = result.getPrimaryResult().getScoreUnit();
            lines.add(params.id() + "," + params.getThreads() + "," + unit + "," + params.getForks()
                    + "," + scores.length + "," + state + "," + quality.spread() + "," + values);
            if (!state.equals("ok") && !state.equals("insufficient")) {
                System.getLogger(BenchmarkRunner.class.getName()).log(System.Logger.Level.WARNING,
                        "JMH fork " + state + " for " + params.id() + " (" + params.getThreads()
                                + " threads), scores [" + values + "] " + unit + ". Check before comparing.");
            }
        }
        return lines;
    }
}
