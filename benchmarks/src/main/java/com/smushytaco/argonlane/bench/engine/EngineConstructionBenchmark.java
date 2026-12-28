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

package com.smushytaco.argonlane.bench.engine;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.PasswordMigration;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.concurrent.TimeUnit;

/**
 * Isolates engine configuration from random source creation, worker startup and hashing.
 * A fixed output length also avoids normalizing a variable profile during construction.
 */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = {"-Xms256m", "-Xmx256m", "--enable-native-access=ALL-UNNAMED"})
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class EngineConstructionBenchmark {
    private final SecureRandom random = new SecureRandom();
    private final VerificationPolicy policy = VerificationPolicy.defaults();
    private final Argon2Runtime runtime = Argon2Runtime.shared();
    private final Argon2Parameters parameters = Argon2Parameters.builder().outputLength(32).build();
    private final Argon2 source = supplied();
    private final Argon2 destination = supplied();
    private final MemorySize limit = MemorySize.ofMiB(1);

    /** Creates the shared inputs for one benchmark thread. */
    public EngineConstructionBenchmark() {}

    /** @return a fresh builder borrowing the trial's resources */
    private Argon2.Builder builder() {
        return Argon2.builder().runtime(runtime).secureRandom(random).verificationPolicy(policy);
    }

    /** Checks the baseline, edited and copied profiles outside the timed section. */
    @Setup
    public void check() {
        if (!parameters.equals(individual().parameters()) || !parameters.equals(copy().parameters())
                || overrideCost().parameters().iterations() != 4 || !source.parameters().equals(parameters))
            throw new AssertionError("Unexpected engine configuration");
    }

    /**
     * Builds an engine from individual settings.
     * @return an engine built by setting a field directly
     */
    @Benchmark
    public Argon2 individual() {
        return builder().outputLength(32).build();
    }

    /**
     * Builds an engine from a complete parameter set.
     * @return an engine with an existing immutable parameter set
     */
    @Benchmark
    public Argon2 supplied() {
        return builder().parameters(parameters).build();
    }

    /**
     * Copies a configured engine.
     * @return an engine copied without changing algorithm parameters
     */
    @Benchmark
    public Argon2 copy() {
        return source.toBuilder().build();
    }

    /**
     * Overrides one cost in an imported parameter set.
     * @return an engine with a single override after importing parameters
     */
    @Benchmark
    public Argon2 overrideCost() {
        return builder().parameters(parameters).iterations(4).build();
    }

    /**
     * Configures the runtime memory budgets.
     * @return a configured builder exercising all seven memory limit setters without starting workers
     */
    @Benchmark
    public Argon2Runtime.Builder budgets() {
        return Argon2Runtime.builder().workspaceMemoryBudget(limit).maxCachedMemory(limit)
                .sensitiveMemoryBudget(limit).temporaryMemoryBudget(limit).pepperMemoryBudget(limit)
                .derivedKeyMemoryBudget(limit).memoryLockAllowance(limit);
    }

    /**
     * Measures migration setup between two existing engines using the default encoding.
     * @return a new UTF-8 migration
     */
    @Benchmark
    public PasswordMigration between() {
        return PasswordMigration.between(source, destination);
    }

    /**
     * Measures migration setup with different source and destination encodings.
     * @return a new Latin-1 to UTF-8 migration
     */
    @Benchmark
    public PasswordMigration betweenCharsets() {
        return PasswordMigration.between(source, StandardCharsets.ISO_8859_1, destination, StandardCharsets.UTF_8);
    }
}
