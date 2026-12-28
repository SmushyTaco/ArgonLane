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

package com.smushytaco.argonlane.bench.runtime;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.kotlin.RuntimeKt;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.*;
import com.smushytaco.argonlane.password.AssessedVerification;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.UpgradeResult;
import com.smushytaco.argonlane.password.VerificationStatus;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.spring.ArgonLaneEncoders;
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder;
import com.smushytaco.argonlane.spring.ArgonLanePasswordMigrator;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import java.time.Duration;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/** Measures reporting, retention checks and Spring routing without timing native hashing. */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = {"-Xms256m", "-Xmx256m", "--enable-native-access=ALL-UNNAMED"})
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class AdmissionBenchmark {
    /** Creates a benchmark state for JMH. */
    public AdmissionBenchmark() {}

    private final OperationReport queued = new OperationReport(true, MemorySize.ofKiB(8), MemorySize.ZERO,
            Duration.ofNanos(30), Duration.ofNanos(20), Duration.ZERO, Duration.ZERO);
    private final Argon2 engine = Argon2.id();
    private final ArgonLanePasswordMigrator router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(engine))
            .acceptBareArgon2().build();
    private static final String PHC_PREFIX = "$argon2id$";
    private final String bare = PHC_PREFIX + "x".repeat(
            engine.verificationPolicy().maxEncodedLength() + 1 - PHC_PREFIX.length());
    private final String prefixed = "{argonlane}" + bare;
    private final Set<CostReduction> reductions = Set.of(CostReduction.MEMORY);
    @SuppressWarnings("OptionalUsedAsFieldOrParameterType")
    private final Optional<RehashAssessment> rotation = Optional.of(new RehashAssessment(
            Set.of(RehashReason.KEY_ROTATION), true, reductions));
    private final AssessedVerification verified = new AssessedVerification(VerificationStatus.MATCH, rotation);
    @SuppressWarnings("OptionalUsedAsFieldOrParameterType")
    private final Optional<PasswordHash> replacement = Optional.of(PasswordHash.of(
            engine.parameters().toBuilder().keyId(KeyId.of(new byte[] {1})).build(), new byte[16], new byte[32]));
    @SuppressWarnings("OptionalUsedAsFieldOrParameterType")
    private final Optional<String> encoded = replacement.map(PasswordHash::encode);

    /** Verifies the fixture and warms up Kotlin accessors before measurement. */
    @Setup
    public void checkFixture() {
        if (bare.length() != engine.verificationPolicy().maxEncodedLength() + 1
                || rejectBare().authenticated() || rejectPrefixed().authenticated()
                || !waited() || overhead().toNanos() != 10 || rotationUpgrade().downgraded()
                || rotationMigration().downgraded()) throw new AssertionError("Unexpected fixture result");
    }

    /**
     * Reads the queue indicator through the Kotlin adapter.
     * @return the Kotlin queue flag for a completed operation
     */
    @Benchmark
    public boolean waited() { return RuntimeKt.getWaitedInQueue(queued); }

    /**
     * Calculates admission overhead through the Kotlin adapter.
     * @return admission time outside the queue through the Kotlin extension
     */
    @Benchmark
    public Duration overhead() { return RuntimeKt.getAdmissionOverhead(queued); }

    /**
     * Validates an upgrade outcome for key rotation.
     * @return a validated upgrade that kept the original profile
     */
    @Benchmark
    public UpgradeResult rotationUpgrade() {
        return new UpgradeResult(verified, replacement, true);
    }

    /**
     * Validates a migration outcome for key rotation.
     * @return a validated migration that kept the original profile
     */
    @Benchmark
    public MigrationResult rotationMigration() {
        return new MigrationResult(MigrationStatus.MIGRATED, encoded, Optional.empty(), Optional.empty(),
                Optional.empty(), reductions, true, rotation);
    }

    /**
     * Rejects a bare record at the source length limit.
     * @return rejection of a bare hash one character over the source limit
     */
    @Benchmark
    public MigrationResult rejectBare() { return router.verifyAndMigrate("test", bare); }

    /**
     * Applies the same limit to a routed record.
     * @return rejection of the same oversized hash behind the writer prefix
     */
    @Benchmark
    public MigrationResult rejectPrefixed() { return router.verifyAndMigrate("test", prefixed); }
}
