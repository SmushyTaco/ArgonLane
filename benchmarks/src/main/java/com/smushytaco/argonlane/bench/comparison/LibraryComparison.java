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

import com.smushytaco.argonlane.bench.comparison.LibraryBenchmark.Route;
import com.sun.management.ThreadMXBean;
import org.jspecify.annotations.NullMarked;

import java.io.File;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static java.util.Objects.requireNonNull;

/** Runs the four standard profiles in isolated JVMs and writes raw samples and Markdown tables. */
@NullMarked
public final class LibraryComparison {
    private static final List<String> CASES = List.of("64-3-4-1", "64-3-4-4", "64-3-1-1", "19-2-1-1");
    private static final ThreadMXBean METER = requireNonNull(ManagementFactory.getPlatformMXBean(ThreadMXBean.class));
    private static final int INTERVALS = 4;

    private LibraryComparison() {}

    /**
     * Launches the suite or a single isolated measurement process.
     * @param args output directory, standard BC JAR and three display versions, or child arguments
     * @throws Exception if an output differs or a trial fails
     */
    @SuppressWarnings("ExtractMethodRecommender")
    static void main(String[] args) throws Exception {
        if (args[0].equals("--trial")) {
            trial(Route.valueOf(args[1]), Integer.parseInt(args[2]), Path.of(args[3]));
            return;
        }
        var output = Files.createDirectories(Path.of(args[0]));
        var labels = new LinkedHashMap<String, String>();
        labels.put("DEFAULT", "ArgonLane default");
        labels.put("POOLED", "ArgonLane pooled");
        labels.put("SUSTAINED", "ArgonLane sustainedLoad()");
        labels.put("WORKSPACE", "ArgonLane caller workspace");
        labels.put("SEGMENTS", "ArgonLane wrapped segments");
        labels.put("PREPARED", "ArgonLane prepared inputs");
        labels.put("COPIED", "ArgonLane copied output");
        labels.put("ARGON_JVM", "argon2-jvm " + args[2]);
        for (var suffix : List.of("", "_LTS")) {
            String bc = suffix.isEmpty() ? "BC " + args[3] : "BC LTS " + args[4];
            labels.put("BC_READY" + suffix, bc + " initialized");
            labels.put("BC_FRESH" + suffix, bc + " fresh");
        }
        var modes = List.copyOf(labels.keySet());
        String classpath = System.getProperty("java.class.path");
        String regular = Arrays.stream(classpath.split(Pattern.quote(File.pathSeparator)))
                .map(p -> Path.of(p).getFileName().toString().startsWith("bcprov-lts8on-") ? args[1] : p)
                .collect(Collectors.joining(File.pathSeparator));
        if (regular.equals(classpath)) throw new IllegalStateException("Missing LTS provider");
        var csv = new ArrayList<String>();
        csv.add("profile,route,round,block,operations,nanos,callerBytes,jvmBytes");
        for (int round = 1; round <= 2; round++) {
            for (String mode : round == 1 ? modes : modes.reversed()) {
                var file = output.resolve(mode + "-" + round + ".csv");
                boolean standard = mode.equals("BC_FRESH") || mode.equals("BC_READY");
                var child = new ProcessBuilder(ProcessHandle.current().info().command().orElseThrow(),
                        "--enable-native-access=ALL-UNNAMED", "-Xms1g", "-Xmx2g", "-cp",
                        standard ? regular : classpath, LibraryComparison.class.getName(),
                        "--trial", mode.replace("_LTS", ""), Integer.toString(round), file.toString())
                        .inheritIO().start();
                if (child.waitFor() != 0) throw new IllegalStateException("Failed trial " + mode);
                var rows = Files.readAllLines(file);
                if (rows.size() != CASES.size() * INTERVALS) throw new IllegalStateException("Incomplete trial");
                for (var row : rows) csv.add(row.replace(",ROUTE,", "," + mode + ","));
            }
        }
        Files.write(output.resolve("samples.csv"), csv);
        Files.writeString(output.resolve("comparison.md"), tables(labels, csv.subList(1, csv.size())));
    }

    private static void trial(Route route, int round, Path file) throws Exception {
        if (!METER.isThreadAllocatedMemorySupported()) throw new UnsupportedOperationException("Heap counters unavailable");
        if (!METER.isThreadAllocatedMemoryEnabled()) METER.setThreadAllocatedMemoryEnabled(true);
        try (var warm = new LibraryBenchmark(); var input = new LibraryBenchmark.Input()) {
            warm.route = route;
            warm.warmupProfile();
            input.start(warm);
            var expected = warm.derive(input);
            for (int i = 0; i < 20_000; i++) {
                if (!Arrays.equals(expected, warm.derive(input))) throw new AssertionError("Warmup mismatch");
            }
        }
        var rows = new ArrayList<String>();
        for (String profile : round == 1 ? CASES : CASES.reversed()) {
            try (var trial = new LibraryBenchmark()) {
                int split = profile.lastIndexOf('-');
                trial.route = route;
                trial.profile = profile.substring(0, split);
                trial.start();
                int count = Integer.parseInt(profile.substring(split + 1));
                try (var workers = Executors.newFixedThreadPool(count)) {
                    var block = new Block(count);
                    var tasks = new ArrayList<Future<?>>();
                    for (int i = 0; i < count; i++) {
                        int index = i;
                        tasks.add(workers.submit(() -> {
                            try (var input = new LibraryBenchmark.Input()) {
                                input.start(trial);
                                for (int step = -2; step < INTERVALS; step++) {
                                    block.measure(index, trial, input, step < 0 ? 250_000_000L : 600_000_000L);
                                    if (step >= 0 && index == 0) rows.add(profile + ",ROUTE," + round + ","
                                            + step + "," + block.row());
                                }
                            }
                            return null;
                        }));
                    }
                    for (var task : tasks) task.get();
                }
            }
        }
        Files.write(file, rows);
    }

    /** Reuse the same client threads for warmup and measurement, excluding setup and reporting. */
    @SuppressWarnings("java:S6665")
    private static final class Block {
        private final CyclicBarrier start;
        private final CyclicBarrier end;
        private final long[] caller;
        private final long[] calls;
        private long nanos;
        private long bytes;

        Block(int clients) {
            caller = new long[clients];
            calls = new long[clients];
            start = new CyclicBarrier(clients, () -> {
                bytes = METER.getTotalThreadAllocatedBytes();
                nanos = System.nanoTime();
            });
            end = new CyclicBarrier(clients, () -> {
                nanos = System.nanoTime() - nanos;
                bytes = METER.getTotalThreadAllocatedBytes() - bytes;
            });
        }

        void measure(int index, LibraryBenchmark trial, LibraryBenchmark.Input input, long duration) throws Exception {
            byte[] expected = trial.derive(input);
            start.await(60, TimeUnit.SECONDS);
            long before = METER.getCurrentThreadAllocatedBytes();
            long count = 0;
            do {
                if (!Arrays.equals(expected, trial.derive(input))) throw new AssertionError("Tag changed");
                count++;
            } while (System.nanoTime() - nanos < duration);
            caller[index] = METER.getCurrentThreadAllocatedBytes() - before;
            calls[index] = count;
            end.await(60, TimeUnit.SECONDS);
        }

        String row() {
            return Arrays.stream(calls).sum() + "," + nanos + "," + Arrays.stream(caller).sum() + "," + bytes;
        }
    }

    /** Aggregates the two round rates and eight per-operation allocation samples for one row. */
    @SuppressWarnings("java:S6665")
    private record Score(String label, double rate, double caller, double jvm) {
        private static double median(double[] samples) {
            Arrays.sort(samples);
            return (samples[INTERVALS - 1] + samples[INTERVALS]) / 2;
        }

        static Score of(String label, List<String> rows) {
            if (rows.size() != INTERVALS * 2) throw new IllegalArgumentException("Incomplete measurements");
            var operations = new long[2];
            var nanos = new long[2];
            var caller = new double[rows.size()];
            var jvm = new double[rows.size()];
            for (int i = 0; i < rows.size(); i++) {
                var fields = rows.get(i).split(",");
                int round = Integer.parseInt(fields[2]) - 1;
                long count = Long.parseLong(fields[4]);
                operations[round] += count;
                nanos[round] += Long.parseLong(fields[5]);
                caller[i] = Double.parseDouble(fields[6]) / count;
                jvm[i] = Double.parseDouble(fields[7]) / count;
            }
            double rate = 5e8 * ((double) operations[0] / nanos[0] + (double) operations[1] / nanos[1]);
            return new Score(label, rate, median(caller), median(jvm));
        }
    }

    /**
     * Formats four throughput-ranked tables from unrounded measurements.
     * @param labels route identifiers and human-readable library names
     * @param rows comma-separated samples without the header
     * @return one Markdown table per profile
     * @throws IllegalArgumentException if any profile is incomplete
     */
    @SuppressWarnings("java:S3457")
    static String tables(Map<String, String> labels, List<String> rows) {
        var result = new StringBuilder();
        for (String profile : CASES) {
            var scores = new HashMap<String, Score>();
            labels.forEach((mode, label) -> scores.put(mode, Score.of(label, rows.stream()
                    .filter(s -> s.startsWith(profile + "," + mode + ",")).toList())));
            double baseline = requireNonNull(scores.get("ARGON_JVM")).rate;
            var parts = profile.split("-");
            result.append("## %s MiB · passes %s · lanes %s · clients %s\n\n".formatted((Object[]) parts))
                    .append("| Library and mode | Hashes/s | ms/hash | Caller B/op | JVM B/op | vs argon2-jvm |\n")
                    .append("|---|---:|---:|---:|---:|---:|\n");
            for (Score score : scores.values().stream().sorted(Comparator.comparingDouble(Score::rate).reversed()).toList()) {
                String ms = profile.endsWith("-1") ? String.format(Locale.ROOT, "%.2f", 1000 / score.rate) : "—";
                result.append(String.format(Locale.ROOT, "| %s | %.2f | %s | %,.0f | %,.0f | %.2f× |\n",
                        score.label, score.rate, ms, score.caller, score.jvm, score.rate / baseline));
            }
            result.append('\n');
        }
        return result.toString();
    }
}
