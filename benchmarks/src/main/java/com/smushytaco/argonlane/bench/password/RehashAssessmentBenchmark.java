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
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationDecision;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.migration.RehashAssessment;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PepperKeyring;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import java.util.Optional;
import java.util.concurrent.TimeUnit;

/**
 * Compares metadata-only recommendations with a supplied or inferred source revision.
 * Synthetic records exercise profile reuse, historical costs and mandatory rotation.
 * No password derivation or key material is involved.
 */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = {"-Xms256m", "-Xmx256m"})
@Warmup(iterations = 4, time = 1)
@Measurement(iterations = 5, time = 1)
public class RehashAssessmentBenchmark {
    /** A matching profile, an older cost, an omitted revision, or a key rotation with higher or mixed costs. */
    @Param({"current", "historical", "versionless", "rotation", "rotationVeto", "mixedRotation"})
    @SuppressWarnings("java:S1192")
    public String profile = "current";

    private Argon2 engine = Argon2.id();
    private PasswordMigration migration = PasswordMigration.within(engine);
    private PasswordHash stored = PasswordHash.of(engine.parameters(), new byte[16], new byte[32]);
    private String encoded = stored.encode();

    /** Creates the per-thread fixture. */
    public RehashAssessmentBenchmark() {}

    /** Selects an existing public key identifier without opening a secret. */
    @SuppressWarnings("java:S6665")
    private static final class Rotation implements PepperKeyring {
        private final KeyId current = KeyId.of(new byte[] {2});

        @Override
        public KeyId currentKeyId() { return current; }

        @Override
        public Optional<Secret> open(KeyId id) {
            throw new AssertionError("Metadata assessment must not open keys");
        }
    }

    /** Builds synthetic metadata and checks the recommendation before measurement. */
    @Setup
    @SuppressWarnings("java:S1192")
    public void setup() {
        var builder = Argon2.builder();
        var source = Argon2.id().parameters().toBuilder();
        switch (profile) {
            case "current" -> { /* Keep the writer's profile. */ }
            case "historical" -> source.iterations(2);
            case "versionless" -> builder.verificationPolicy(
                    VerificationPolicy.builder().versionlessAs(Version.V13).build());
            case "rotation", "rotationVeto", "mixedRotation" -> {
                source.iterations(4).keyId(KeyId.of(new byte[] {1}));
                if (profile.equals("mixedRotation")) source.memory(MemorySize.ofMiB(32)).outputLength(24);
                builder.keyring(new Rotation());
                if (profile.equals("rotationVeto"))
                    builder.verificationPolicy(VerificationPolicy.builder().rehashPolicy(_ -> false).build());
            }
            default -> throw new IllegalArgumentException("Unknown metadata profile");
        }
        engine = builder.build();
        migration = PasswordMigration.within(engine);
        boolean mixed = profile.equals("mixedRotation");
        encoded = PasswordHash.of(source.build(), new byte[mixed ? 24 : 16], new byte[mixed ? 24 : 32]).encode();
        if (profile.equals("versionless")) encoded = encoded.replace("$v=19", "");
        stored = PasswordHash.parse(encoded);
        var assessment = inferred();
        boolean rotation = profile.equals("rotation") || profile.equals("rotationVeto") || profile.equals("mixedRotation");
        var decision = plan();
        if (decision.plan().orElseThrow().retainsProfile() != rotation)
            throw new AssertionError("Unexpected profile retention for " + profile);
        if (!assessment.equals(decision.assessment().orElseThrow())
                || !assessment.equals(explicit()) || !assessment.equals(encodedExplicit())
                || assessment.recommended() != needsExplicit() || assessment.recommended() == profile.equals("current")
                || assessment.requiresKeyRotation() != rotation || assessment.wouldDowngrade() != rotation)
            throw new AssertionError("Unexpected assessment for " + profile);
    }

    /**
     * Plans a same-engine migration including output length normalization and destination checks.
     * @return the complete decision for the parsed record
     */
    @Benchmark
    public MigrationDecision plan() {
        return migration.planRehash(stored);
    }

    /**
     * Measures the parsed control with a stored or configured revision.
     * @return the complete assessment
     */
    @Benchmark
    public RehashAssessment inferred() {
        return engine.assessRehash(stored);
    }

    /**
     * Measures parsed assessment with a separately established revision.
     * @return the complete assessment
     */
    @Benchmark
    public RehashAssessment explicit() {
        return engine.assessRehash(stored, Version.V13);
    }

    /**
     * Includes PHC parsing in the explicit-revision path.
     * @return the complete assessment
     */
    @Benchmark
    public RehashAssessment encodedExplicit() {
        return engine.assessRehash(encoded, Version.V13);
    }

    /**
     * Measures the boolean-only caller with an explicit revision.
     * @return whether the policy recommends replacement
     */
    @Benchmark
    public boolean needsExplicit() {
        return engine.needsRehash(stored, Version.V13);
    }
}
