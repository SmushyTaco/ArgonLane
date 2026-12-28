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

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.config.WorkerScheduling;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.OperationReport;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Closed-loop comparison of shared and isolated groups at constant memory and CPU budgets.
 * Alternates trial order, measuring the same four-lane record for one and four clients.
 * Independent of the JMH benchmarks, this records queue and service timings for each window.
 */
@NullMarked
public final class SchedulingComparison {
    /** Exact charge for both 64 MiB slots, shared with the trial metadata. */
    static final MemorySize BUDGET = Argon2Runtime.workspaceCharge(
            Argon2Parameters.builder().memory(MemorySize.ofMiB(64)).build(), MemoryLock.OFF).multipliedBy(2);

    private static final char[] INPUT = "synthetic benchmark input".toCharArray();

    private SchedulingComparison() {}

    @SuppressWarnings("java:S6665")
    private record Sample(long start, long wall, long queue, long execution, long release) {}

    @SuppressWarnings("java:S6665")
    private static final class Recorder implements Argon2Listener {
        private final ThreadLocal<@Nullable OperationReport> last = new ThreadLocal<>();

        @Override
        public void onCompleted(OperationReport report) {
            last.set(report);
        }

        private List<Sample> measure(Argon2 engine, String hash, CyclicBarrier gate, long[] window)
                throws Exception {
            var samples = new ArrayList<Sample>();
            try {
                gate.await(30, TimeUnit.SECONDS);
                while (true) {
                    long start = System.nanoTime();
                    if (start - window[1] >= 0) return samples;
                    if (!engine.verify(INPUT, hash)) throw new AssertionError("Verification failed");
                    long elapsed = System.nanoTime() - start;
                    if (start - window[0] < 0) continue;
                    var report = Objects.requireNonNull(last.get());
                    samples.add(new Sample(start - window[0], elapsed, report.queueTime().toNanos(),
                            report.executionTime().toNanos(), report.releaseTime().toNanos()));
                }
            } finally {
                last.remove();
            }
        }
    }

    private static List<Sample> trial(int workers, WorkerScheduling mode, int clients, int seconds)
            throws Exception {
        var recorder = new Recorder();
        try (var runtime = Argon2Runtime.builder().workerThreads(workers).workerScheduling(mode)
                .maxConcurrentOperations(2).workspacePooling(true).workspaceMemoryBudget(BUDGET)
                .admissionTimeout(Duration.ofSeconds(30)).listener(recorder).build();
                var executor = Executors.newFixedThreadPool(clients)) {
            var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofMiB(64)).iterations(3).parallelism(4).build();
            String hash = engine.hash(INPUT, new byte[16]);
            recorder.last.remove();
            var window = new long[2];
            var gate = new CyclicBarrier(clients, () -> {
                window[0] = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(1500);
                window[1] = window[0] + TimeUnit.SECONDS.toNanos(seconds);
            });
            var pending = new ArrayList<Future<List<Sample>>>();
            for (int i = 0; i < clients; i++)
                pending.add(executor.submit(() -> recorder.measure(engine, hash, gate, window)));
            var samples = new ArrayList<Sample>();
            for (var job : pending) samples.addAll(job.get());
            if (samples.isEmpty()) throw new IllegalStateException("Increase the measurement window");
            return samples;
        }
    }

    private static double percentile(long[] sorted, int rank) {
        return sorted[(int) Math.ceil(sorted.length * rank / 100.0) - 1] / 1e6;
    }

    /** Aggregated window with an independent check for speed changes during measurement. */
    @SuppressWarnings("java:S6665")
    private record Window(WorkerScheduling mode, String phase, int clients, int count,
            double median, double p99, double queue, double execution, double release,
            double firstHalf, double secondHalf) {}

    private static Window window(int workers, WorkerScheduling mode, String phase, int seconds)
            throws Exception {
        int clients = "loaded".equals(phase) ? 4 : 1;
        var samples = trial(workers, mode, clients, seconds);
        var wall = samples.stream().mapToLong(Sample::wall).sorted().toArray();
        long split = TimeUnit.SECONDS.toNanos(seconds) / 2;
        // Under load, use mean service cost so queue variance does not dominate the drift signal.
        return new Window(mode, phase, clients, wall.length, percentile(wall, 50), percentile(wall, 99),
                samples.stream().mapToLong(Sample::queue).average().orElseThrow() / 1e6,
                samples.stream().mapToLong(Sample::execution).average().orElseThrow() / 1e6,
                samples.stream().mapToLong(Sample::release).average().orElseThrow() / 1e6,
                samples.stream().filter(s -> s.start < split).mapToLong(Sample::execution)
                        .average().orElse(Double.NaN) / 1e6,
                samples.stream().filter(s -> s.start >= split).mapToLong(Sample::execution)
                        .average().orElse(Double.NaN) / 1e6);
    }

    /** Missing or invalid measurements cannot establish a stable control. */
    static boolean drift(double reference, double value) {
        return MeasurementQuality.of(reference, value).drift();
    }

    /** Requires a complete, stable reference with the same environment and workload. */
    @SuppressWarnings("java:S1192")
    static boolean compatible(Properties environment, Properties prior) {
        if (!"stable".equals(prior.getProperty("status"))) return false;
        for (var key : environment.stringPropertyNames())
            if (!environment.getProperty(key).equals(prior.getProperty(key))) return false;
        return !environment.containsKey("metadata.error") && !"unknown".equals(environment.getProperty("topology"));
    }

    /**
     * Writes six timed windows per round and a companion environment and reference file.
     * A pair is inconclusive if any control drifts, including a change during a window.
     *
     * @param args CSV path, even worker count, even rounds, seconds per window and optional
     *             prior CSV's properties file
     * @throws Exception if configuration, measurement or writing the report fails
     */
    static void main(String[] args) throws Exception {
        if (args.length != 4 && args.length != 5) throw new IllegalArgumentException("Expected four or five arguments");
        Path file = Path.of(args[0]).toAbsolutePath().normalize();
        Path sidecar = file.resolveSibling(file.getFileName() + ".properties");
        int workers = Integer.parseInt(args[1]);
        int rounds = Integer.parseInt(args[2]);
        int seconds = Integer.parseInt(args[3]);
        if (workers < 2 || workers % 2 != 0 || seconds < 1 || rounds < 2 || rounds % 2 != 0)
            throw new IllegalArgumentException("Use positive even workers and rounds, and positive seconds");
        var environment = TrialEnvironment.capture(workers, seconds);
        environment.setProperty("controlFormat", "all-endpoints-v1");
        environment.setProperty("rounds", Integer.toString(rounds));
        var prior = new Properties();
        boolean compare = args.length == 5;
        if (compare) {
            Path input = Path.of(args[4]).toAbsolutePath().normalize();
            if (input.equals(file) || input.equals(sidecar)
                    || (Files.exists(file) && Files.isSameFile(input, file))
                    || (Files.exists(sidecar) && Files.isSameFile(input, sidecar)))
                throw new IllegalArgumentException("Choose a separate report for the new run");
            try (var stream = Files.newInputStream(input)) { prior.load(stream); }
        }
        Files.createDirectories(file.getParent());
        boolean mismatch = compare && !compatible(environment, prior);
        boolean unstableRun = mismatch;
        environment.setProperty("status", "incomplete");
        save(environment, sidecar);
        try (var csv = Files.newBufferedWriter(file)) {
            csv.write("round,workers,clients,scheduling,count,opsPerSecond,p50Ms,p99Ms,"
                    + "meanQueueMs,meanExecutionMs,meanReleaseMs,controlDrift,phase,"
                    + "firstHalfExecutionMs,secondHalfExecutionMs,windowDrift,controlSpreadPct,"
                    + "aboveP99,p99IsMaximumRank,comparison\n");
            for (int round = 0; round < rounds; round++) {
                var first = round % 2 == 0 ? WorkerScheduling.SHARED : WorkerScheduling.ISOLATED;
                var second = round % 2 == 0 ? WorkerScheduling.ISOLATED : WorkerScheduling.SHARED;
                var windows = new ArrayList<Window>();
                var spreads = new EnumMap<WorkerScheduling, Double>(WorkerScheduling.class);
                boolean changed = false;
                for (String phase : List.of("before", "loaded", "after")) {
                    for (var mode : List.of(first, second)) {
                        var sample = window(workers, mode, phase, seconds);
                        windows.add(sample);
                        changed |= drift(sample.firstHalf, sample.secondHalf);
                        String key = mode.name() + "." + (round + 1);
                        environment.setProperty(key + "." + phase, Double.toString(sample.median));
                        if (phase.equals("after")) {
                            var controls = MeasurementQuality.controls(environment, key,
                                    compare ? prior : environment, compare ? key : mode.name() + ".1");
                            spreads.put(mode, controls.spreadPercent());
                            changed |= controls.drift();
                        }
                    }
                }
                unstableRun |= changed;
                String status = comparisonStatus(mismatch, changed, compare);
                for (var w : windows) {
                    csv.write(String.format(Locale.ROOT,
                            "%d,%d,%d,%s,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%b,%s,%.3f,%.3f,%b,%.5f,%d,%b,%s%n",
                            round + 1, workers, w.clients, w.mode, w.count, w.count / (double) seconds,
                            w.median, w.p99, w.queue, w.execution, w.release, changed, w.phase,
                            w.firstHalf, w.secondHalf, drift(w.firstHalf, w.secondHalf), spreads.get(w.mode),
                            MeasurementQuality.aboveP99(w.count), w.count < 100, status));
                }
                csv.flush();
            }
        }
        environment.setProperty("status", unstableRun ? "inconclusive" : "stable");
        save(environment, sidecar);
    }

    private static String comparisonStatus(boolean mismatch, boolean changed, boolean compare) {
        if (mismatch) return "environment-mismatch";
        if (changed) return "inconclusive";
        return compare ? "comparable" : "within-run";
    }

    private static void save(Properties values, Path file) throws IOException {
        try (var output = Files.newOutputStream(file)) {
            values.store(output, "ArgonLane scheduling controls in milliseconds");
        }
    }
}
