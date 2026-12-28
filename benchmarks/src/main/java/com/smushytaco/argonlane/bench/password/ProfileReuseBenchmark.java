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

package com.smushytaco.argonlane.bench.password;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationResult;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.password.AssessedVerification;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.UpgradeResult;
import com.smushytaco.argonlane.spring.ArgonLaneEncoders;
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder;
import com.smushytaco.argonlane.spring.ArgonLanePasswordMigrator;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/**
 * Compares plain verification and authenticated follow-up work with the same parsed input.
 * Tiny synthetic parameters isolate adapter costs. Historical matches require a replacement.
 */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = {"-Xms256m", "-Xmx256m", "--enable-native-access=ALL-UNNAMED"})
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class ProfileReuseBenchmark {
    /** Whether the stored profile predates the current iteration count and tag length. */
    @Param({"false", "true"}) public boolean historical;

    @SuppressWarnings({"FieldMayBeFinal", "java:S2933"})
    private String text = "café \ud83c\udf31";
    @SuppressWarnings({"FieldMayBeFinal", "FieldCanBeLocal", "java:S2933"})
    private String malformedText = "bad\ud800";
    private final char[] characters = text.toCharArray();
    private final byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
    private final byte[] incorrect = new byte[bytes.length];
    private final char[] wrongText = new char[characters.length];
    private final Argon2Runtime runtime = Argon2Runtime.builder().workerThreads(1).workspacePooling(true).build();
    private final Argon2 engine = Argon2.builder().runtime(runtime).parallelism(1)
            .memory(MemorySize.ofKiB(8)).iterations(2).outputLength(32).build();
    private final PasswordMigration migration = PasswordMigration.within(engine);
    private final ArgonLanePasswordMigrator router = ArgonLaneEncoders.delegating(
            ArgonLanePasswordEncoder.of(engine)).build();
    private @Nullable PasswordHash stored;
    private @Nullable String tagged;

    /** Initializes one thread-local fixture. */
    public ProfileReuseBenchmark() {}

    /** Prepares records and checks each operation before measurement. */
    @Setup
    public void setup() {
        var writer = historical ? engine.toBuilder().iterations(1).outputLength(16).build() : engine;
        var passwordHash = writer.hashParsed(bytes, new byte[16]);
        stored = passwordHash;
        tagged = "{argonlane}" + passwordHash.encode();
        var expected = historical ? MigrationStatus.MIGRATED : MigrationStatus.CURRENT;
        var result = assess();
        if (!plain() || mismatch() || !result.matches() || result.needsRehash() != historical
                || !result.equals(assessBytes()) || assessMismatch().matches()
                || upgrade().replacement().isPresent() != historical || migrate().status() != expected
                || spring().status() != expected || malformed().authenticated())
            throw new AssertionError("Incorrect benchmark scenario");
    }

    /** Releases cached workspaces and workers. */
    @TearDown
    public void close() { runtime.close(); }

    /**
     * Verifies a matching password without assessing its profile.
     * @return the plain verification control
     */
    @Benchmark
    public boolean plain() { return engine.verify(bytes, requireNonNull(stored)); }

    /**
     * Verifies a same-length mismatch.
     * @return the mismatch control for the same parsed profile and input length
     */
    @Benchmark
    public boolean mismatch() { return engine.verify(incorrect, requireNonNull(stored)); }

    /**
     * Assesses a matching character password.
     * @return authenticated text assessment
     */
    @Benchmark
    public AssessedVerification assess() {
        return engine.verifyAndAssess(characters, requireNonNull(stored));
    }

    /**
     * Assesses the corresponding binary password.
     * @return authenticated binary assessment for the same profile as the UTF-8 text
     */
    @Benchmark
    public AssessedVerification assessBytes() {
        return engine.verifyAndAssess(bytes, requireNonNull(stored));
    }

    /**
     * Exercises the mismatch path with an alternate charset.
     * @return failed assessment with a non-default charset and no policy decision
     */
    @Benchmark
    public AssessedVerification assessMismatch() {
        return engine.verifyAndAssess(wrongText, StandardCharsets.ISO_8859_1, requireNonNull(stored));
    }

    /**
     * Verifies and conditionally upgrades a binary password.
     * @return binary verification and any replacement
     */
    @Benchmark
    public UpgradeResult upgrade() { return engine.verifyAndRehash(bytes, requireNonNull(stored)); }

    /**
     * Migrates a credential from an already parsed hash.
     * @return the outcome for a parsed record
     */
    @Benchmark
    public MigrationResult migrate() {
        return migration.verifyAndMigrate(characters, requireNonNull(stored));
    }

    /**
     * Exercises Spring routing during migration.
     * @return the routed result including the encoder prefix on any replacement
     */
    @Benchmark
    public MigrationResult spring() { return router.verifyAndMigrate(text, tagged); }

    /**
     * Rejects malformed character input.
     * @return rejection of an unpaired surrogate before hashing
     */
    @Benchmark
    public MigrationResult malformed() { return router.verifyAndMigrate(malformedText, tagged); }
}
