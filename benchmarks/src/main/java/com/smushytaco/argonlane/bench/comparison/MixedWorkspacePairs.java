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
import com.smushytaco.argonlane.bench.comparison.MixedWorkspaceComparison.Scenario;
import org.apache.commons.math3.distribution.TDistribution;
import org.jspecify.annotations.NullMarked;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.jar.JarFile;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Runs the same harness against two core JARs in separate, sequential JVMs. */
@NullMarked
final class MixedWorkspacePairs {
    private MixedWorkspacePairs() {}

    /** Alternates build order independently of the observer order, which reverses every round. */
    static boolean referenceFirst(int round) {
        return round % 4 == 1 || round % 4 == 0;
    }

    /** Standard error of the paired mean in milliseconds, using independent pairs as units. */
    static double standardError(List<Double> changes) {
        int n = changes.size();
        if (n < 2) return Double.NaN;
        double mean = changes.stream().mapToDouble(Double::doubleValue).average().orElseThrow();
        double squares = changes.stream().mapToDouble(x -> (x - mean) * (x - mean)).sum();
        return Math.sqrt(squares / n / (n - 1));
    }

    /**
     * Summarizes independent paired window differences (current minus reference, milliseconds).
     * A two-sided Student interval is an estimate for one metric, not a release gate. Excluded
     * comparisons remain visible and prevent a directional conclusion for the full run.
     */
    static void summarize(Properties result, String key, List<Double> values, int rounds) {
        int n = values.size();
        result.setProperty(key + ".pairs", Integer.toString(n));
        result.setProperty(key + ".excluded", Integer.toString(rounds - n));
        result.setProperty(key + ".effect", "insufficient-pairs");
        if (n == 0) return;
        double mean = values.stream().mapToDouble(Double::doubleValue).average().orElseThrow();
        result.setProperty(key + ".meanDeltaMs", Double.toString(mean));
        if (n < 2) return;
        double error = standardError(values);
        double margin = new TDistribution(n - 1.0).inverseCumulativeProbability(0.975) * error;
        double lower = mean - margin;
        double upper = mean + margin;
        result.setProperty(key + ".standardErrorMs", Double.toString(error));
        result.setProperty(key + ".ci95LowerMs", Double.toString(lower));
        result.setProperty(key + ".ci95UpperMs", Double.toString(upper));
        String effect = "uncertain";
        if (n != rounds) effect = "excluded-pairs";
        else if (error == 0) effect = "zero-variance";
        else if (lower > 0) effect = "higher-latency";
        else if (upper < 0) effect = "lower-latency";
        result.setProperty(key + ".effect", effect);
    }

    private static Properties fork(Path file, Path core, int round, int seconds) throws Exception {
        var current = Path.of(Argon2Runtime.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        var dependencies = Arrays.stream(System.getProperty("java.class.path").split(Pattern.quote(File.pathSeparator)))
                .filter(entry -> !Path.of(entry).toAbsolutePath().normalize().equals(current.toAbsolutePath().normalize()))
                .collect(Collectors.joining(File.pathSeparator));
        var command = new ArrayList<>(List.of(ProcessHandle.current().info().command().orElseThrow(),
                "--enable-native-access=ALL-UNNAMED", "-Dmixed.reverse=" + (round % 2 == 0)));
        for (var key : List.of("mixed.profiles", "mixed.starts", "mixed.observed", "mixed.raw", "mixed.scheduling")) {
            String value = System.getProperty(key);
            if (value != null) command.add("-D" + key + "=" + value);
        }
        command.addAll(List.of("-cp", core + File.pathSeparator + dependencies,
                MixedWorkspaceComparison.class.getName(), file.toString(), "1", Integer.toString(seconds)));
        var process = new ProcessBuilder(command).inheritIO().start();
        try {
            if (process.waitFor() != 0) throw new IOException("Benchmark child failed for " + file);
        } catch (InterruptedException interrupted) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
            throw interrupted;
        }
        return MixedWorkspaceReport.read(MixedWorkspaceReport.sidecar(file));
    }

    /** Keeps shorter trials useful for mean latency without treating their maximum as p99 evidence. */
    @SuppressWarnings("java:S1192")
    static String metricStatus(String status, String metric, int previous, int current) {
        if (status.equals("comparable") && metric.equals("p99")
                && MeasurementQuality.aboveP99(Math.min(previous, current)) == 0)
            return "insufficient-tail";
        return status;
    }

    /** Reads only the active platform's payload and verifies its declared digest without loading it. */
    private static String nativeDigest(Path file, String entry) throws IOException {
        try (var jar = new JarFile(file.toFile())) {
            if (jar.getEntry("com/smushytaco/argonlane/Argon2Runtime.class") == null)
                throw new IOException("Expected an ArgonLane core JAR at " + file);
            var manifest = jar.getEntry("META-INF/argonlane/digests");
            var resource = jar.getEntry("META-INF/argonlane/" + entry);
            if (manifest == null || resource == null || resource.getSize() <= 0)
                throw new IOException("Missing native manifest or payload for " + entry + " in " + file);
            var digests = new Properties();
            try (var in = jar.getInputStream(manifest)) {
                digests.load(in);
            }
            var hash = MessageDigest.getInstance("SHA-256");
            try (var in = jar.getInputStream(resource)) {
                byte[] block = new byte[16384];
                for (int count; (count = in.read(block)) != -1;) hash.update(block, 0, count);
            }
            var actual = HexFormat.of().formatHex(hash.digest());
            if (!actual.equals(digests.getProperty(entry)))
                throw new IOException("Missing or incorrect native digest for " + entry + " in " + file);
            return actual;
        } catch (NoSuchAlgorithmException | IllegalArgumentException failure) {
            throw new IOException("Cannot check native digest in " + file, failure);
        }
    }

    /** Records preflight failures before creating a run directory or launching a child JVM. */
    @SuppressWarnings("java:S1192")
    static void preflight(Path file, Path reference, Path current, String entry, Properties result) throws IOException {
        try {
            String before = nativeDigest(reference, entry);
            String after = nativeDigest(current, entry);
            result.setProperty("reference.sha256", before);
            result.setProperty("current.sha256", after);
            if (!before.equals(after))
                throw new IOException("Different native libraries for " + entry
                        + ". Compare builds containing the same host binary.");
        } catch (IOException failure) {
            result.setProperty("completion", "aborted");
            result.setProperty("comparison", "native-preflight");
            result.setProperty("status", "inconclusive");
            result.setProperty("rows", "0");
            result.setProperty("reason", failure.toString());
            MixedWorkspaceReport.save(file, result);
            throw failure;
        }
    }

    /** Writes every pair including excluded measurements and summarizes only valid differences. */
    static void run(Path file, Path reference, int rounds, int seconds, List<Scenario> scenarios) throws Exception {
        if (rounds < 2 || rounds % 2 != 0) throw new IllegalArgumentException("Use a positive even pair count");
        var current = Path.of(Argon2Runtime.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        for (var output : List.of(file, MixedWorkspaceReport.sidecar(file))) {
            if (Files.exists(output) && (Files.isSameFile(reference, output) || Files.isSameFile(current, output)))
                throw new IllegalArgumentException("Benchmark output must be separate from the input builds");
        }
        Files.createDirectories(file.toAbsolutePath().getParent());
        var directory = file.resolveSibling(file.getFileName() + ".runs");
        var result = new Properties();
        result.setProperty("scheduling", System.getProperty("mixed.scheduling", "shared"));
        result.setProperty("raw", System.getProperty("mixed.raw", "false"));
        result.setProperty("completion", "incomplete");
        result.setProperty("status", "incomplete");
        result.setProperty("reference", reference.toAbsolutePath().toString());
        result.setProperty("current", current.toString());
        MixedWorkspaceReport.save(file, result);
        var changes = new LinkedHashMap<String, List<Double>>();
        int excluded = 0;
        try (var csv = Files.newBufferedWriter(file)) {
            csv.write("round,referenceFirst,scenario,metric,referenceMs,currentMs,deltaMs,controlSpreadPct,"
                    + "referenceCount,currentCount,referenceAboveP99,currentAboveP99,comparison\n");
            var entry = Argon2Runtime.diagnostics().platform() + "/" + System.mapLibraryName("argonlane");
            preflight(file, reference, current, entry, result);
            Files.createDirectories(directory);
            for (int round = 1; round <= rounds; round++) {
                var ref = directory.resolve("reference-" + round + ".csv");
                var test = directory.resolve("current-" + round + ".csv");
                boolean first = referenceFirst(round);
                var a = fork(first ? ref : test, first ? reference : current, round, seconds);
                var b = fork(first ? test : ref, first ? current : reference, round, seconds);
                var baseline = first ? a : b;
                var candidate = first ? b : a;
                boolean compatible = MixedWorkspaceReport.sameEnvironment(candidate, baseline);
                for (var scenario : scenarios) {
                    String key = scenario.key() + ".1";
                    var controls = MeasurementQuality.controls(candidate, key, baseline, key);
                    String status = compatible ? MixedWorkspaceReport.compare(candidate, key, baseline, key, controls)
                            : "environment-mismatch";
                    int oldCount = Integer.parseInt(baseline.getProperty(key + ".count"));
                    int newCount = Integer.parseInt(candidate.getProperty(key + ".count"));
                    int oldTail = MeasurementQuality.aboveP99(oldCount);
                    int newTail = MeasurementQuality.aboveP99(newCount);
                    String prefix = scenario.key() + "." + round;
                    result.setProperty(prefix + ".referenceCount", Integer.toString(oldCount));
                    result.setProperty(prefix + ".currentCount", Integer.toString(newCount));
                    result.setProperty(prefix + ".controlSpreadPct", Double.toString(controls.spreadPercent()));
                    if (!metricStatus(status, "p99", oldCount, newCount).equals("comparable")) excluded++;
                    for (String metric : List.of("mean", "p50", "p95", "p99")) {
                        double previous = MeasurementQuality.number(baseline, key + "." + metric);
                        double next = MeasurementQuality.number(candidate, key + "." + metric);
                        if (!(previous > 0 && next > 0 && Double.isFinite(previous) && Double.isFinite(next)))
                            throw new IOException("Missing child measurement");
                        var deltas = changes.computeIfAbsent(scenario.key() + "." + metric, ignored -> new ArrayList<>());
                        String decision = metricStatus(status, metric, oldCount, newCount);
                        if (decision.equals("comparable")) deltas.add(next - previous);
                        result.setProperty(prefix + "." + metric + ".comparison", decision);
                        csv.write(String.format(Locale.ROOT, "%d,%b,%s,%s,%.5f,%.5f,%.5f,%.5f,%d,%d,%d,%d,%s%n",
                                round, first, scenario.key(), metric, previous, next, next - previous,
                                controls.spreadPercent(), oldCount, newCount, oldTail, newTail, decision));
                    }
                }
                csv.flush();
            }
        }
        changes.forEach((key, values) -> summarize(result, key, values, rounds));
        result.setProperty("completion", "complete");
        result.setProperty("excludedPairs", Integer.toString(excluded));
        result.setProperty("status", excluded == 0 ? "comparable" : "inconclusive");
        result.setProperty("comparison", excluded == 0 ? "comparable" : "mismatch");
        MixedWorkspaceReport.save(file, result);
    }
}
