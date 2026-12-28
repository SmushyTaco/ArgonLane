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
import com.smushytaco.argonlane.bench.comparison.MixedWorkspaceComparison.*;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.OperationReport;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.*;

/** Checks measurement integrity without depending on host speed or scheduling. */
@NullMarked
class MixedWorkspaceReportTest {
    private static final Scenario CASE = new Scenario(Profile.RETURN, Start.FREE, false);

    private static Properties environment() {
        var p = new Properties();
        for (var name : List.of("platform", "jdk", "os", "processors", "workers", "seconds",
                "workload", "rounds", "native.sha256", "topology", "affinity", "cpu"))
            p.setProperty(name, "test");
        return p;
    }

    private static Window window(double switches) {
        return new Window(500, 50, 80, 75, 94, 100, 250, 250, 238, new Mix(.5, switches, .5), null);
    }

    @Test
    void completeFileWithAMismatchIsNotAValidBaseline(@TempDir Path dir) throws IOException {
        var file = dir.resolve("results.csv");
        var writer = new MixedWorkspaceReport(file, environment(), null);
        try (var csv = writer.open()) {
            writer.recordWindow(csv, 1, CASE, window(.25), 20, 20);
            writer.recordWindow(csv, 2, CASE, window(.75), 20, 20);
            writer.recordWindow(csv, 3, CASE, window(.25), 20, 20);
        }
        var sidecar = MixedWorkspaceReport.sidecar(file);
        var unfinished = MixedWorkspaceReport.read(sidecar);
        assertEquals("incomplete", unfinished.getProperty("completion"));
        assertFalse(MixedWorkspaceReport.compatible(environment(), unfinished));
        writer.finish();
        var data = MixedWorkspaceReport.read(sidecar);
        assertEquals("complete", data.getProperty("completion"));
        assertEquals("inconclusive", data.getProperty("status"));
        assertEquals("mix-mismatch", data.getProperty("comparison"));
        assertEquals("within-run", data.getProperty(CASE.key() + ".3.comparison"));
        assertFalse(MixedWorkspaceReport.compatible(environment(), data));
        var lines = Files.readAllLines(file);
        assertTrue(lines.get(2).endsWith(",mix-mismatch"));
        assertEquals(lines.getFirst().split(",").length, lines.get(1).split(",").length);
    }

    @Test
    void controlsIncludeBothEndsInEitherOrder() {
        var a = new Properties();
        var b = new Properties();
        a.setProperty("a.before", "20.9525");
        a.setProperty("a.after", "24.0002");
        b.setProperty("b.before", "18.7174");
        b.setProperty("b.after", "18.8850");
        var forward = MeasurementQuality.controls(a, "a", b, "b");
        assertEquals(forward, MeasurementQuality.controls(b, "b", a, "a"));
        assertTrue(forward.drift());
        assertEquals(28.22, forward.spreadPercent(), .01);
        b.setProperty("b.before", "20");
        b.setProperty("b.after", "20");
        a.setProperty("a.after", "23");
        assertFalse(MeasurementQuality.controls(a, "a", b, "b").drift());
        a.setProperty("a.after", Double.toString(Math.nextUp(23.0)));
        assertTrue(MeasurementQuality.controls(a, "a", b, "b").drift());
        for (var bad : List.of("0", "-1", "NaN", "Infinity", "broken")) {
            a.setProperty("a.after", bad);
            assertTrue(MeasurementQuality.controls(a, "a", b, "b").drift());
        }
        a.remove("a.after");
        assertTrue(MeasurementQuality.controls(a, "a", b, "b").drift());
    }

    @Test
    void smallWindowsCannotSupplyPairedTailEvidence() {
        for (int n : List.of(1, 99, 100, 101, 199, 200, 1000, Integer.MAX_VALUE)) {
            assertEquals((99L * n + 99) / 100 - 1, MeasurementQuality.p99Index(n));
            assertEquals(n / 100, MeasurementQuality.aboveP99(n));
        }
        assertThrows(IllegalArgumentException.class, () -> MeasurementQuality.aboveP99(0));
        assertEquals("insufficient-tail", MixedWorkspacePairs.metricStatus("comparable", "p99", 99, 101));
        assertEquals("insufficient-tail", MixedWorkspacePairs.metricStatus("comparable", "p99", 101, 99));
        assertEquals("comparable", MixedWorkspacePairs.metricStatus("comparable", "p99", 100, 100));
        assertEquals("comparable", MixedWorkspacePairs.metricStatus("comparable", "mean", 99, 99));
        assertEquals("control-drift", MixedWorkspacePairs.metricStatus("control-drift", "p99", 12, 99));
    }

    @Test
    void goodReferenceRejectsChangedHostAndControlDrift(@TempDir Path dir) throws IOException {
        var file = dir.resolve("reference.csv");
        var report = new MixedWorkspaceReport(file, environment(), null);
        try (var csv = report.open()) {
            report.recordWindow(csv, 1, CASE, window(.4), 20, 20);
        }
        report.finish();
        var baseline = MixedWorkspaceReport.sidecar(file);
        var data = MixedWorkspaceReport.read(baseline);
        assertEquals("500", data.getProperty(CASE.key() + ".1.count"));
        assertEquals("5", data.getProperty(CASE.key() + ".1.aboveP99"));
        assertEquals("0.0", data.getProperty(CASE.key() + ".1.controlSpreadPct"));
        assertTrue(MixedWorkspaceReport.compatible(environment(), data));
        var other = environment();
        other.setProperty("topology", "different");
        var path = dir.resolve("changed.csv");
        var changed = new MixedWorkspaceReport(path, other, baseline);
        try (var csv = changed.open()) {
            changed.recordWindow(csv, 1, CASE, window(.4), 20, 20);
        }
        changed.finish();
        assertEquals("environment-mismatch", other.getProperty("comparison"));
        var control = environment();
        var drift = new MixedWorkspaceReport(dir.resolve("drift.csv"), control, baseline);
        try (var csv = drift.open()) {
            drift.recordWindow(csv, 1, CASE, window(.4), 25, 25);
        }
        drift.finish();
        assertEquals("control-drift", control.getProperty("comparison"));
        assertFalse(MixedWorkspaceReport.compatible(environment(), control));
        var own = environment();
        assertThrows(IllegalArgumentException.class, () -> new MixedWorkspaceReport(file, own, baseline));
    }

    @Test
    void controlsAndPhasesAreIndependent() {
        var a = new OperationReport(true, MemorySize.ofBytes(1024), MemorySize.ofBytes(1024), Duration.ofMillis(4), Duration.ofMillis(3),
                Duration.ofMillis(10), Duration.ofMillis(1));
        var b = new OperationReport(true, MemorySize.ofBytes(1024), MemorySize.ofBytes(1024), Duration.ofMillis(2), Duration.ZERO,
                Duration.ofMillis(6), Duration.ofMillis(5));
        assertEquals(new Phases(3, 1.5, 8, 3, 5),
                Phases.of(List.of(new Sample(0, 2, 1, a), new Sample(1, 3, 1, b))));
        assertNull(Phases.of(List.of(new Sample(0, 2, 1))));
    }

    @Test
    void reservationPreventsEvenTheSmallestRequestAtEitherBudget() {
        for (var p : Profile.values()) {
            long available = p.budget * 1048576L - p.gate().workspaceSize().toBytes() - 63;
            assertTrue(available >= 0 && available < 32L * 1048576);
        }
        var modes = MixedWorkspaceComparison.scenarios("admission,return,two,retain", "free", "both");
        assertEquals(List.of(4, 4, 1, 1, 2, 2, 4, 4), modes.stream().map(s -> s.profile().entries).toList());
        assertFalse(modes.getFirst().observed());
        assertTrue(modes.getLast().observed());
        assertThrows(IllegalArgumentException.class,
                () -> MixedWorkspaceComparison.scenarios("return,return", "free", "false"));
    }

    /** Produces data-only test archives. No code from these fixtures is ever loaded. */
    private static Path fixture(Path path, String entry, String digest, boolean extra) throws IOException {
        try (var jar = new JarOutputStream(Files.newOutputStream(path))) {
            jar.putNextEntry(new JarEntry("com/smushytaco/argonlane/Argon2Runtime.class"));
            jar.putNextEntry(new JarEntry("META-INF/argonlane/digests"));
            jar.write((entry + "=" + digest + "\n").getBytes(StandardCharsets.US_ASCII));
            jar.putNextEntry(new JarEntry("META-INF/argonlane/" + entry));
            jar.write('a');
            if (extra) {
                jar.putNextEntry(new JarEntry("META-INF/argonlane/other/unused"));
                jar.write('b');
            }
        }
        return path;
    }

    /** A different target set is fine when both host resources are identical. */
    @Test
    void preflightChecksOnlyTheSelectedPayload(@TempDir Path dir) throws IOException {
        String entry = "host/bridge";
        String sha = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb";
        var one = fixture(dir.resolve("one.jar"), entry, sha, false);
        var many = fixture(dir.resolve("many.jar"), entry, sha, true);
        var bad = fixture(dir.resolve("bad.jar"), entry, "incorrect", false);
        var report = dir.resolve("report.csv");
        var status = new Properties();
        MixedWorkspacePairs.preflight(report, one, many, entry, status);
        assertEquals(sha, status.getProperty("current.sha256"));
        assertThrows(IOException.class, () -> MixedWorkspacePairs.preflight(report, one, bad, entry, status));
        assertThrows(IOException.class, () -> MixedWorkspacePairs.preflight(report, one, many, "missing", status));
        assertEquals("inconclusive", MixedWorkspaceReport.read(MixedWorkspaceReport.sidecar(report)).getProperty("status"));
    }

    /** A valid but incompatible bridge must stop the entire paired run before the first fork. */
    @Test
    void differentNativePayloadAbortsBeforeFork(@TempDir Path dir) throws Exception {
        String entry = Argon2Runtime.diagnostics().platform()
                + "/" + System.mapLibraryName("argonlane");
        var other = fixture(dir.resolve("other.jar"), entry,
                "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb", false);
        var report = dir.resolve("pair.csv");
        var scenarios = List.of(CASE);
        var failure = assertThrows(IOException.class, () -> MixedWorkspacePairs.run(report, other, 2, 1, scenarios));
        assertTrue(failure.getMessage().contains("Different native libraries"));
        assertFalse(Files.exists(dir.resolve("pair.csv.runs")));
        assertEquals(1, Files.readAllLines(report).size());
        assertEquals("0", MixedWorkspaceReport.read(MixedWorkspaceReport.sidecar(report)).getProperty("rows"));
    }

    @Test
    void pairedOrderAndUncertaintyUseIndependentRounds() {
        assertTrue(MixedWorkspacePairs.referenceFirst(1));
        assertFalse(MixedWorkspacePairs.referenceFirst(2));
        assertFalse(MixedWorkspacePairs.referenceFirst(3));
        assertTrue(MixedWorkspacePairs.referenceFirst(4));
        assertTrue(Double.isNaN(MixedWorkspacePairs.standardError(List.of(1.0))));
        assertEquals(1, MixedWorkspacePairs.standardError(List.of(-1.0, 1.0)));
        assertEquals(0, MixedWorkspacePairs.standardError(List.of(4.0, 4.0, 4.0)));
    }

    /** Percentile ties include every request at the cutoff. Quick calls must not bias tail means. */
    @Test
    void tailUsesTheMatchingRequestsAndLeavesCompletionOrderAlone() {
        var quick = new OperationReport(true, MemorySize.ofBytes(1), MemorySize.ofBytes(1), Duration.ofMillis(1), Duration.ZERO,
                Duration.ofMillis(1), Duration.ZERO);
        var slow = new OperationReport(true, MemorySize.ofBytes(1), MemorySize.ofBytes(1), Duration.ofMillis(6), Duration.ofMillis(5),
                Duration.ofMillis(10), Duration.ofMillis(2));
        var samples = new ArrayList<Sample>();
        samples.add(new Sample(1, 10, 20_000_000, slow));
        for (int i = 0; i < 97; i++) samples.add(new Sample(0, 11 + i, 2_000_000, quick));
        samples.add(new Sample(0, 120, 20_000_000, slow));
        samples.add(new Sample(1, 130, 30_000_000, slow));
        var result = MixedWorkspaceTails.summarize(samples);
        assertEquals(10, samples.getFirst().end());
        assertEquals(2.0, result.median());
        assertEquals(2.0, result.p95());
        assertEquals(20.0, result.p99());
        assertEquals(3, result.tailCount());
        assertEquals(70.0 / 3, result.tailMean(), 1e-10);
        assertEquals(2.0 / 3, result.largeFraction());
        assertEquals(new Phases(6, 5, 10, 2, 2), result.phases());
    }

    /** Raw export is opt-in. Unobserved phases remain blank, including in per-size summaries. */
    @Test
    void optionalExportSeparatesSizesAndUsesOffsets(@TempDir Path dir) throws IOException {
        var file = dir.resolve("observations.csv");
        var samples = List.of(new Sample(1, 110, 7), new Sample(0, 125, 4));
        assertNull(MixedWorkspaceTails.openSamples(file, false));
        assertFalse(Files.exists(MixedWorkspaceTails.samplesPath(file)));
        try (var summary = Files.newBufferedWriter(MixedWorkspaceTails.summaryPath(file));
                var raw = MixedWorkspaceTails.openSamples(file, true)) {
            MixedWorkspaceTails.headers(summary, raw);
            MixedWorkspaceTails.write(summary, raw, 2, CASE, samples, 100);
        }
        var rows = Files.readAllLines(MixedWorkspaceTails.summaryPath(file));
        assertEquals(4, rows.size());
        assertTrue(rows.get(1).startsWith("2,RETURN,FREE,false,all,2,"));
        assertTrue(rows.get(2).startsWith("2,RETURN,FREE,false,32,1,"));
        assertTrue(rows.get(3).startsWith("2,RETURN,FREE,false,64,1,"));
        for (var row : rows) assertEquals(17, row.split(",", -1).length);
        assertTrue(rows.getLast().endsWith(",,,,"));
        var raw = Files.readAllLines(MixedWorkspaceTails.samplesPath(file));
        assertEquals(3, raw.size());
        assertEquals("2,RETURN,FREE,false,64,10,7,,,,", raw.get(1));
        assertEquals("2,RETURN,FREE,false,32,25,4,,,,", raw.get(2));
    }

    /** Confidence bounds use the number of eligible paired differences, never request count. */
    @Test
    void confidenceIntervalsAndQualityHaveSeparateMeanings() {
        var p = new Properties();
        var changes = List.of(1.0, 2.0, 3.0, 4.0);
        MixedWorkspacePairs.summarize(p, "higher", changes, 4);
        assertEquals(0.44574, Double.parseDouble(p.getProperty("higher.ci95LowerMs")), 0.0001);
        assertEquals(4.55426, Double.parseDouble(p.getProperty("higher.ci95UpperMs")), 0.0001);
        assertEquals("higher-latency", p.getProperty("higher.effect"));
        MixedWorkspacePairs.summarize(p, "lower", List.of(-4.0, -2.0, -3.0, -1.0), 4);
        assertEquals("lower-latency", p.getProperty("lower.effect"));
        MixedWorkspacePairs.summarize(p, "mixed", List.of(-1.0, 1.0), 2);
        assertEquals("uncertain", p.getProperty("mixed.effect"));
        MixedWorkspacePairs.summarize(p, "excluded", changes, 6);
        assertEquals("excluded-pairs", p.getProperty("excluded.effect"));
        assertEquals("2", p.getProperty("excluded.excluded"));
        MixedWorkspacePairs.summarize(p, "one", List.of(1.0), 2);
        assertEquals("insufficient-pairs", p.getProperty("one.effect"));
        assertNull(p.getProperty("one.ci95LowerMs"));
        MixedWorkspacePairs.summarize(p, "none", List.of(), 4);
        assertNull(p.getProperty("none.meanDeltaMs"));
        MixedWorkspacePairs.summarize(p, "same", List.of(2.0, 2.0), 2);
        assertEquals("zero-variance", p.getProperty("same.effect"));
    }
}
