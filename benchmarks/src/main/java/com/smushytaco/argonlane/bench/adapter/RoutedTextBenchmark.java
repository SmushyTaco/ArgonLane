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

package com.smushytaco.argonlane.bench.adapter;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationResult;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.spring.ArgonLaneEncoders;
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder;
import com.smushytaco.argonlane.spring.ArgonLanePasswordMigrator;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/** Measures Spring verification with short and near-limit UTF-8 and Latin-1 inputs. */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = {"-Xms256m", "-Xmx256m", "--enable-native-access=ALL-UNNAMED"})
@Warmup(iterations = 4, time = 1)
@Measurement(iterations = 5, time = 1)
public class RoutedTextBenchmark {
    /** Creates independent state for a measurement thread. */
    public RoutedTextBenchmark() {}

    /** Encoding used by both the source and destination. */
    @Param({"UTF8", "LATIN1"}) public String encoding = "UTF8";
    /** Number of four-character groups, each occupying five bytes in UTF-8. */
    @Param({"1", "819"}) public int groups = 1;

    @SuppressWarnings("java:S6665")
    private record Fixture(ArgonLanePasswordMigrator router, String input, String stored) {}
    private Fixture fixture = create();

    private Fixture create() {
        var charset = encoding.equals("UTF8") ? StandardCharsets.UTF_8 : StandardCharsets.ISO_8859_1;
        var engine = Argon2.builder().parallelism(1).memory(MemorySize.ofKiB(8)).iterations(1).build();
        var input = "café".repeat(groups);
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(engine, charset)).build();
        return new Fixture(router, input, "{argonlane}" + engine.hash(input.getBytes(charset), new byte[16]));
    }

    /** Prepares and checks a matching record outside the timed section. */
    @Setup
    public void setup() {
        fixture = create();
        if (verify().status() != MigrationStatus.CURRENT) throw new AssertionError("Unexpected migration");
    }

    /**
     * Verifies the synthetic prefixed credential and checks the migration policy.
     * @return the authenticated outcome
     */
    @Benchmark
    public MigrationResult verify() {
        return fixture.router.verifyAndMigrate(fixture.input, fixture.stored);
    }
}
