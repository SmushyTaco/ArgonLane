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
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.report.WorkspaceCacheStats;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;

/**
 * Measures four continuously active clients under admission or return pressure.
 * Only initial enqueue order is controlled. Scheduling remains unrestricted during
 * warmup and measurement, so comparisons also check the observed completion mix.
 */
@NullMarked
public final class MixedWorkspaceComparison {
    /** Retain two 32 MiB workspaces and two 64 MiB workspaces, including alignment. */
    private static final MemorySize CACHE_LIMIT = pairCharge(32).plus(pairCharge(64));

    private static MemorySize pairCharge(int memoryMiB) {
        var parameters = Argon2Parameters.builder().memory(MemorySize.ofMiB(memoryMiB)).build();
        return Argon2Runtime.workspaceCharge(parameters, MemoryLock.OFF).multipliedBy(2);
    }

    private MixedWorkspaceComparison() {}

    /** Each client alternates sizes, starting with the specified phase. */
    @SuppressWarnings("java:S6665")
    enum Start {
        GROUPED, STAGGERED, FREE;

        int initial(int client) {
            return this == GROUPED ? 0 : client & 1;
        }
    }

    /** A single verification with the client-observed end and elapsed time in nanoseconds. */
    @SuppressWarnings("java:S6665")
    record Sample(int profile, long end, long duration, @Nullable OperationReport report) {
        Sample(int profile, long end, long duration) { this(profile, end, duration, null); }
    }
    /** Cache totals sampled under the runtime lock at a measurement boundary. */
    @SuppressWarnings("java:S6665")
    record Snapshot(long time, WorkspaceCacheStats stats) {
        @SuppressWarnings({"SynchronizationOnLocalVariableOrMethodParameter", "java:S2445"})
        static Snapshot take(Argon2Runtime runtime) {
            synchronized (runtime) {
                return new Snapshot(System.nanoTime(), runtime.workspaceCacheStats());
            }
        }
    }

    /** Fractions of large requests, changes between adjacent completions and cache hits. */
    @SuppressWarnings("java:S6665")
    record Mix(double large, double switches, double hits) {
        boolean matches(Mix other) {
            return close(large, other.large) && close(switches, other.switches) && close(hits, other.hits);
        }

        private static boolean close(double a, double b) {
            return a >= 0 && b >= 0 && a <= 1 && b <= 1 && Math.abs(a - b) <= 0.10;
        }

        void store(Properties data, String key) {
            data.setProperty(key + ".large", Double.toString(large));
            data.setProperty(key + ".switches", Double.toString(switches));
            data.setProperty(key + ".hits", Double.toString(hits));
        }

        static Mix read(Properties data, String key) {
            try {
                return new Mix(Double.parseDouble(data.getProperty(key + ".large", "NaN")),
                        Double.parseDouble(data.getProperty(key + ".switches", "NaN")),
                        Double.parseDouble(data.getProperty(key + ".hits", "NaN")));
            } catch (NumberFormatException _) {
                return new Mix(Double.NaN, Double.NaN, Double.NaN);
            }
        }
    }

    /** Completed calls, latency in milliseconds and independent counter deltas for one interval. */
    @SuppressWarnings("java:S6665")
    record Window(int count, double rate, double mean, double median, double p95, double p99,
            long hits, long misses, long evictions, Mix mix, @Nullable Phases phases) {}

    /** Samples completed calls and independently counts cache events between the same two snapshots. */
    static Window summarize(List<Sample> samples, Snapshot begin, Snapshot end) {
        samples.removeIf(s -> s.end - begin.time <= 0 || s.end - end.time > 0);
        samples.sort(Comparator.comparingLong(Sample::end));
        int n = samples.size();
        long hits = end.stats.hits() - begin.stats.hits();
        long misses = end.stats.misses() - begin.stats.misses();
        long evictions = end.stats.evictions() - begin.stats.evictions();
        // A completion can update cache counters just before its client samples the clock.
        if (n < 2 || hits + misses == 0 || Math.abs(hits + misses - n) > 4)
            throw new IllegalStateException("Insufficient or inconsistent window");
        int switches = 0;
        int large = 0;
        for (int i = 0; i < n; i++) {
            large += samples.get(i).profile;
            if (i > 0 && samples.get(i).profile != samples.get(i - 1).profile) switches++;
        }
        var mix = new Mix((double) large / n, (double) switches / (n - 1), (double) hits / (hits + misses));
        long[] sorted = samples.stream().mapToLong(Sample::duration).sorted().toArray();
        return new Window(n, n * 1e9 / (end.time - begin.time),
                Arrays.stream(sorted).average().orElseThrow() / 1e6, sorted[(n - 1) / 2] / 1e6,
                sorted[(int) Math.ceil(n * .95) - 1] / 1e6, sorted[MeasurementQuality.p99Index(n)] / 1e6,
                hits, misses, evictions, mix, Phases.of(samples));
    }

    /** Per-call phase costs, only sampled when the timing observer is enabled. */
    @SuppressWarnings("java:S6665")
    record Phases(double admission, double queue, double execution, double release, double release99) {
        static @Nullable Phases of(List<Sample> samples) {
            if (samples.getFirst().report == null) return null;
            long admission = 0;
            long queue = 0;
            long execution = 0;
            long release = 0;
            long[] releases = new long[samples.size()];
            for (int i = 0; i < samples.size(); i++) {
                var report = Objects.requireNonNull(samples.get(i).report);
                admission += report.admissionTime().toNanos();
                queue += report.queueTime().toNanos();
                execution += report.executionTime().toNanos();
                releases[i] = report.releaseTime().toNanos();
                release += releases[i];
            }
            Arrays.sort(releases);
            double scale = samples.size() * 1e6;
            return new Phases(admission / scale, queue / scale, execution / scale, release / scale,
                    releases[MeasurementQuality.p99Index(releases.length)] / 1e6);
        }
    }

    /** Each active thread receives its own synchronous observation. */
    @SuppressWarnings("java:S6665")
    private static final class Timing implements Argon2Listener {
        private final ThreadLocal<@Nullable OperationReport> report = new ThreadLocal<>();

        @Override
        public void onCompleted(OperationReport value) { report.set(value); }

        OperationReport take() {
            var value = Objects.requireNonNull(report.get());
            report.remove();
            return value;
        }
    }

    /** Total memory and idle-cache limits. The initial reservation leaves only 16 MiB. */
    @SuppressWarnings("java:S6665")
    enum Profile {
        ADMISSION(80, 4), RETURN(256, 1), TWO(256, 2), RETAIN(256, 4);

        final int budget;
        final int entries;

        Profile(int budget, int entries) {
            this.budget = budget;
            this.entries = entries;
        }

        Argon2Runtime.Builder settings() {
            return Argon2Runtime.builder().workerThreads(4).maxConcurrentOperations(2)
                    .admissionTimeout(Duration.ofSeconds(10)).workspacePooling(true).workspaceMemoryBudget(MemorySize.ofMiB(budget))
                    .maxCachedWorkspaces(entries).maxCachedMemory(CACHE_LIMIT);
        }

        Argon2Parameters gate() {
            return Argon2Parameters.builder().memory(MemorySize.ofMiB(budget - 16L)).build();
        }
    }

    private static List<Sample> client(Argon2 engine, PasswordHash[] hashes, byte[] input, int index,
            AtomicBoolean stop, @Nullable Timing timing) {
        var samples = new ArrayList<Sample>();
        while (!stop.get()) {
            int profile = index++ & 1;
            long start = System.nanoTime();
            if (!engine.verify(input, hashes[profile])) throw new AssertionError("Synthetic verification failed");
            long end = System.nanoTime();
            samples.add(new Sample(profile, end, end - start, timing == null ? null : timing.take()));
        }
        return samples;
    }

    /** Samples are retained only until the post-window diagnostics have been written. */
    @SuppressWarnings("java:S6665")
    private record Trial(Window window, List<Sample> samples, long origin) {}

    /** A temporary reservation prevents any verification from starting before all four are queued. */
    private static Trial trial(Profile profile, Start start, int seconds, boolean observed, WorkerScheduling mode) throws Exception {
        var stop = new AtomicBoolean();
        var settings = profile.settings().workerScheduling(mode);
        var timing = observed ? new Timing() : null;
        if (timing != null) settings.listener(timing);
        try (var runtime = settings.build(); var threads = Executors.newFixedThreadPool(4)) {
            var large = Argon2.builder().runtime(runtime).memory(MemorySize.ofMiB(64)).iterations(3).parallelism(4).build();
            var small = large.toBuilder().memory(MemorySize.ofMiB(32)).build();
            byte[] input = {1, 2, 3};
            PasswordHash[] hashes = {small.hashParsed(input, new byte[16]), large.hashParsed(input, new byte[16])};
            var jobs = new ArrayList<Future<List<Sample>>>();
            Snapshot begin;
            Snapshot end;
            try {
                try (var _ = runtime.allocateWorkspace(profile.gate())) {
                    long completed = runtime.statistics().completedOperations();
                    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                    for (int i = 0; i < 4; i++) {
                        int index = start.initial(i);
                        jobs.add(threads.submit(() -> client(large, hashes, input, index, stop, timing)));
                        if (start != Start.FREE || i == 3) awaitQueued(runtime, i + 1, deadline);
                    }
                    var stats = runtime.statistics();
                    if (stats.activeOperations() != 0 || stats.completedOperations() != completed)
                        throw new IllegalStateException("Initial reservation failed to hold the first wave");
                }
                TimeUnit.SECONDS.sleep(3);
                begin = Snapshot.take(runtime);
                TimeUnit.SECONDS.sleep(seconds);
                end = Snapshot.take(runtime);
            } finally {
                stop.set(true);
            }
            var samples = new ArrayList<Sample>();
            for (var job : jobs) samples.addAll(job.get());
            var window = summarize(samples, begin, end);
            return new Trial(window, samples, begin.time());
        }
    }

    private static void awaitQueued(Argon2Runtime runtime, int expected, long deadline) throws InterruptedException {
        while (runtime.statistics().queuedOperations() < expected) {
            if (System.nanoTime() - deadline >= 0) throw new IllegalStateException("Could not establish initial queue");
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(1));
        }
    }

    /** Median latency of one client on a fresh runtime, independent of cache pressure and instrumentation. */
    private static double control() {
        try (var runtime = Profile.RETAIN.settings().build()) {
            var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofMiB(64)).iterations(3).parallelism(4).build();
            byte[] input = {1, 2, 3};
            var hash = engine.hashParsed(input, new byte[16]);
            var times = new ArrayList<Long>();
            long start = System.nanoTime();
            long now = start;
            while (now - start < 1_500_000_000L) {
                long began = now;
                if (!engine.verify(input, hash)) throw new AssertionError("Control verification failed");
                now = System.nanoTime();
                if (began - start >= 500_000_000L) times.add(now - began);
            }
            if (times.size() < 3) throw new IllegalStateException("Insufficient control samples");
            times.sort(null);
            return times.get((times.size() - 1) / 2) / 1e6;
        }
    }

    /** A distinct workload, independent of its position in the run order. */
    @SuppressWarnings("java:S6665")
    record Scenario(Profile profile, Start start, boolean observed) {
        String key() { return profile + "." + start + "." + observed; }
    }

    @SuppressWarnings("java:S1192")
    static List<Scenario> scenarios(String profiles, String starts, String observation) {
        List<Boolean> modes = switch (observation) {
            case "both" -> List.of(false, true);
            case "true" -> List.of(true);
            case "false" -> List.of(false);
            default -> throw new IllegalArgumentException("Use true, false or both for mixedObserved");
        };
        var scenarios = new ArrayList<Scenario>();
        for (String p : profiles.split(",", -1)) {
            var profile = Profile.valueOf(p.strip().toUpperCase(Locale.ROOT));
            for (String s : starts.split(",", -1)) {
                var start = Start.valueOf(s.strip().toUpperCase(Locale.ROOT));
                for (boolean observed : modes) scenarios.add(new Scenario(profile, start, observed));
            }
        }
        if (scenarios.stream().distinct().count() != scenarios.size())
            throw new IllegalArgumentException("Duplicate scenario");
        return List.copyOf(scenarios);
    }

    /**
     * Measures the selected cache profiles, starts and observer modes. Reverses scenario
     * order each round to balance instrumentation order. An optional reference JAR
     * selects paired runs in fresh JVMs instead of comparing saved measurements.
     *
     * @param args output CSV, positive rounds, seconds per window and optional baseline properties
     * @throws Exception if verification, timing, process launch or report I/O fails
     */
    static void main(String[] args) throws Exception {
        if (args.length != 3 && args.length != 4) throw new IllegalArgumentException("Expected three or four arguments");
        var file = Path.of(args[0]).toAbsolutePath().normalize();
        int rounds = Integer.parseInt(args[1]);
        int seconds = Integer.parseInt(args[2]);
        if (rounds < 1 || seconds < 1) throw new IllegalArgumentException("Use positive rounds and seconds");
        var scenarios = scenarios(System.getProperty("mixed.profiles", "admission"),
                System.getProperty("mixed.starts", "grouped,staggered,free"),
                System.getProperty("mixed.observed", "false"));
        var mode = WorkerScheduling.valueOf(System.getProperty("mixed.scheduling", "shared").toUpperCase(Locale.ROOT));
        boolean raw = switch (System.getProperty("mixed.raw", "false")) {
            case "true" -> true;
            case "false" -> false;
            default -> throw new IllegalArgumentException("Use true or false for mixedRaw");
        };
        String reference = System.getProperty("mixed.reference");
        if (reference != null) {
            if (args.length == 4) throw new IllegalArgumentException("Choose one baseline source");
            MixedWorkspacePairs.run(file, Path.of(reference), rounds, seconds, scenarios);
            return;
        }
        var environment = TrialEnvironment.capture(4, seconds);
        environment.setProperty("raw", Boolean.toString(raw));
        environment.setProperty("scheduling", mode.name());
        environment.setProperty("workload", "mixed-v5 " + mode + " 32/64MiB t3 p4 slots2 cache"
                + CACHE_LIMIT.toBytes() + "B clients4 warmup3s "
                + scenarios.stream().map(Scenario::key).toList());
        environment.setProperty("rounds", Integer.toString(rounds));
        var report = new MixedWorkspaceReport(file, environment, args.length == 4 ? Path.of(args[3]) : null);
        try (var csv = report.open();
                var summary = Files.newBufferedWriter(MixedWorkspaceTails.summaryPath(file));
                var samples = MixedWorkspaceTails.openSamples(file, raw)) {
            MixedWorkspaceTails.headers(summary, samples);
            for (int i = 0; i < rounds; i++) {
                boolean reverse = (i % 2 == 1) ^ Boolean.getBoolean("mixed.reverse");
                for (var scenario : reverse ? scenarios.reversed() : scenarios) {
                    double before = control();
                    var trial = trial(scenario.profile, scenario.start, seconds, scenario.observed, mode);
                    report.recordWindow(csv, i + 1, scenario, trial.window(), before, control());
                    MixedWorkspaceTails.write(summary, samples, i + 1, scenario, trial.samples(), trial.origin());
                }
            }
        }
        report.finish();
    }
}
