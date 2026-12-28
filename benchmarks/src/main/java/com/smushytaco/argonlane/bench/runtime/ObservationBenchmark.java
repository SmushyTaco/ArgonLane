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
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.migration.RehashAssessment;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/** Compares policy observation costs and repeated configuration of a legacy charset. */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = {"-Xms256m", "-Xmx256m"})
@Warmup(iterations = 4, time = 1)
@Measurement(iterations = 5, time = 1)
public class ObservationBenchmark {
    /** Creates a thread-local set of synthetic profiles. */
    public ObservationBenchmark() {}

    private final Argon2 defaults = Argon2.id();
    private final Argon2 custom = defaults.toBuilder().verificationPolicy(VerificationPolicy.builder()
            .rehashPolicy(context -> !context.reasons().isEmpty()
                    && context.reductions().size() == 1 && context.wouldDowngrade()).build()).build();
    private final PasswordHash current = PasswordHash.of(defaults.parameters(), new byte[16], new byte[32]);
    private final PasswordHash mixed = PasswordHash.of(defaults.parameters().toBuilder()
            .iterations(2).memory(MemorySize.ofMiB(128)).build(), new byte[16], new byte[32]);
    private final PasswordMigration original = PasswordMigration.within(defaults,
            StandardCharsets.ISO_8859_1, StandardCharsets.UTF_16LE);

    /** Checks matching profiles, mixed costs and explicit policy approval before measuring. */
    @Setup
    public void check() {
        if (currentDefault().recommended() || currentCustom().recommended()
                || mixedDefault().recommended() || !mixedCustom().recommended()
                || copyMigration().sourceCharset() != StandardCharsets.ISO_8859_1 || encoder().charset() != StandardCharsets.ISO_8859_1)
            throw new AssertionError("Unexpected policy or charset");
    }

    /**
     * Measures a matching profile with the default policy.
     *
     * @return matching profile under the default policy
     */
    @Benchmark
    public RehashAssessment currentDefault() { return defaults.assessRehash(current); }

    /**
     * Measures a matching profile with a custom callback.
     *
     * @return matching profile under the custom policy
     */
    @Benchmark
    public RehashAssessment currentCustom() { return custom.assessRehash(current); }

    /**
     * Measures the default policy when one cost rises and another falls.
     *
     * @return mixed costs under the default policy
     */
    @Benchmark
    public RehashAssessment mixedDefault() { return defaults.assessRehash(mixed); }

    /**
     * Measures a custom callback that inspects and approves mixed cost changes.
     *
     * @return mixed costs inspected by a custom policy
     */
    @Benchmark
    public RehashAssessment mixedCustom() { return custom.assessRehash(mixed); }

    /**
     * Measures copying a migration that converts between two text encodings.
     *
     * @return rebuilt migration with both non-default encodings
     */
    @Benchmark
    public PasswordMigration copyMigration() { return original.toBuilder().build(); }

    /**
     * Measures creating a Spring encoder with a legacy charset.
     *
     * @return Spring adapter configured with a legacy charset
     */
    @Benchmark
    public ArgonLanePasswordEncoder encoder() {
        return ArgonLanePasswordEncoder.of(defaults, StandardCharsets.ISO_8859_1);
    }
}
