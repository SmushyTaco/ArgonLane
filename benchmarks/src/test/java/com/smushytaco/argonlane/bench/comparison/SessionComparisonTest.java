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
import org.junit.jupiter.api.io.TempDir;
import org.openjdk.jmh.runner.options.CommandLineOptions;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.*;

/** Compares synthetic sessions independently of machine speed or a locally installed native bridge. */
@NullMarked
class SessionComparisonTest {
    /** One complete JMH trial with two internally consistent JVMs. */
    private static String trial(String name, int score) {
        return """
                {"benchmark":"%s","mode":"avgt","threads":1,"forks":2,"measurementIterations":2,
                 "warmupIterations":1,"params":{"size":"16","keyed":"true"},
                 "primaryMetric":{"score":%d,"scoreUnit":"ms/op","rawData":[[%d,%d],[%d,%d]]}}
                """.formatted(name, score, score, score, score, score);
    }

    /** Writes a local trial with independently adjustable native and OS fingerprints. */
    private static Path write(Path dir, String name, String rows, String nativeId, String os) throws IOException {
        Path report = Files.writeString(dir.resolve(name), "[" + rows + "]");
        var host = new Properties();
        host.setProperty("native.sha256", nativeId);
        host.setProperty("os", os);
        SessionComparison.save(report, host);
        return report;
    }

    /** Reads the companion file and verifies the original data remains unchanged. */
    private static String compare(Path before, Path after) throws IOException {
        String raw = Files.readString(after);
        SessionComparison.compare(before, after);
        assertEquals(raw, Files.readString(after));
        return Files.readString(Path.of(after + ".comparison.csv"));
    }

    /** Reusing a destination without a baseline invalidates only its generated comparison. */
    @Test
    void reusedDestinationRetiresPreviousComparison(@TempDir Path dir) throws IOException {
        Path old = write(dir, "old.json", trial("first", 20), "lib", "os");
        Path now = write(dir, "now.json", trial("first", 23), "lib", "os");
        Path csv = Path.of(now + ".comparison.csv");
        var raw = Files.readString(now);
        assertTrue(compare(old, now).contains("first"));
        SessionComparison.invalidate(now, null);
        SessionComparison.invalidate(now, null);
        assertFalse(Files.exists(csv));
        assertEquals(raw, Files.readString(now));
        write(dir, "now.json", trial("second", 24), "lib", "os");
        assertFalse(Files.exists(csv));
        assertTrue(compare(old, now).contains("second"));
    }

    /** Exercises the actual runner with no timing assertions or dependence on a baseline environment variable. */
    @Test
    void runWithoutBaselineDoesNotKeepUnrelatedScores(@TempDir Path dir) throws Exception {
        Path old = write(dir, "old.json", trial("old", 20), "lib", "os");
        Path now = write(dir, "now.json", trial("old", 24), "lib", "os");
        compare(old, now);
        var options = new CommandLineOptions("MemorySizeBenchmark[.]immutableLiteral$", "-f", "0",
                "-wi", "0", "-i", "1", "-r", "20ms", "-v", "SILENT", "-rf", "json", "-rff", now.toString());
        BenchmarkRunner.run(options, null);
        assertTrue(Files.readString(now).contains("immutableLiteral"));
        assertFalse(Files.exists(Path.of(now + ".comparison.csv")));
        assertTrue(Files.isRegularFile(Path.of(now + ".forks.csv")));
        assertTrue(Files.isRegularFile(Path.of(now + ".allocations.csv")));
    }

    /** A failed standalone comparison must not leave scores from an earlier pair. */
    @Test
    void failedComparisonRetiresPreviousScores(@TempDir Path dir) throws IOException {
        Path old = write(dir, "old.json", trial("a", 20), "lib", "os");
        Path now = write(dir, "now.json", trial("a", 24), "lib", "os");
        compare(old, now);
        Files.writeString(old, "[");
        assertThrows(IllegalArgumentException.class, () -> SessionComparison.compare(old, now));
        assertFalse(Files.exists(Path.of(now + ".comparison.csv")));
    }

    /** A conflicting filename must not cause a baseline or an unrelated file to be removed. */
    @Test
    void protectsInputsAndUnrecognizedFiles(@TempDir Path dir) throws IOException {
        Path old = write(dir, "old.json", trial("a", 20), "lib", "os");
        Path now = write(dir, "now.json", trial("a", 24), "lib", "os");
        String original = compare(old, now);
        Path csv = Path.of(now + ".comparison.csv");
        assertThrows(IllegalArgumentException.class, () -> SessionComparison.invalidate(now, csv));
        assertEquals(original, Files.readString(csv));
        Files.writeString(csv, "unrelated");
        assertThrows(IllegalArgumentException.class, () -> SessionComparison.invalidate(now, null));
        assertEquals("unrelated", Files.readString(csv));
    }

    /** Consistent forks can still differ substantially from a saved session. */
    @Test
    void crossSessionDriftAndBoundary(@TempDir Path dir) throws IOException {
        Path old = write(dir, "old", trial("a", 20) + "," + trial("b", 100), "lib", "os");
        Path now = write(dir, "now", trial("b", 115) + "," + trial("a", 48), "lib", "os");
        String result = compare(old, now);
        assertTrue(result.contains(",matched,drift,20.0,48.0,140.0"), result);
        assertTrue(result.contains(",matched,ok,100.0,115.0,"), result);
        assertThrows(IllegalArgumentException.class, () -> SessionComparison.compare(old, old));
    }

    /** Changes in metadata prevent silent comparison of unrelated trials. */
    @Test
    void distinguishesMissingStaleAndChangedHosts(@TempDir Path dir) throws IOException {
        Path old = write(dir, "old", trial("a", 20), "lib", "os");
        Path now = write(dir, "now", trial("a", 48), "other", "os");
        assertTrue(compare(old, now).contains(",native-changed,incompatible,"));
        write(dir, "now", trial("a", 48), "lib", "other");
        assertTrue(compare(old, now).contains(",changed,incompatible,"));
        Files.writeString(now, "[" + trial("a", 23) + "]");
        assertTrue(compare(old, now).contains(",stale,incompatible,"));
        Path legacy = Files.writeString(dir.resolve("legacy"), "[" + trial("a", 48) + "]");
        assertTrue(compare(old, legacy).contains(",unverified,drift,"));
    }

    /** Absent, duplicated, invalid and incompatible observations have no usable change percentage. */
    @Test
    void rejectsUnmatchedTrials(@TempDir Path dir) throws IOException {
        Path old = write(dir, "old", trial("a", 20), "lib", "os");
        String sample = trial("a", 30);
        Path now = write(dir, "now", sample + "," + sample, "lib", "os");
        assertTrue(compare(old, now).contains(",ambiguous,"));
        write(dir, "now", trial("a", 0), "lib", "os");
        assertTrue(compare(old, now).contains(",invalid,"));
        write(dir, "now", sample.replace("ms/op", "us/op"), "lib", "os");
        assertTrue(compare(old, now).contains(",configuration-changed,"));
        write(dir, "now", sample.replace("warmupIterations\":1", "warmupIterations\":2"), "lib", "os");
        assertTrue(compare(old, now).contains(",configuration-changed,"));
        write(dir, "now", sample.replace(",[30,30]", ""), "lib", "os");
        assertTrue(compare(old, now).contains(",incomplete,"));
        write(dir, "now", sample.replace("\"16\"", "\"32\""), "lib", "os");
        String changed = compare(old, now);
        assertTrue(changed.contains(",missing,") && changed.contains(",new,"), changed);
    }
}
