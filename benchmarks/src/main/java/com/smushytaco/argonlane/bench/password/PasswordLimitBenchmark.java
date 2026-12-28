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
import com.smushytaco.argonlane.bench.support.BenchmarkChecks;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.Verification;
import com.smushytaco.argonlane.password.VerificationStatus;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.util.Arrays;
import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/** Measures rejection of synthetic text above the default 4,096-byte password limit. */
@NullMarked
@State(Scope.Benchmark)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class PasswordLimitBenchmark {
    /** Three-byte characters, including one case rejected on UTF-16 length alone. */
    @Param({"1366", "4096", "4097"})
    public int units;

    private @Nullable Argon2 engine;
    private @Nullable PasswordHash stored;
    private char[] input = new char[0];

    /** Creates an uninitialized trial. */
    public PasswordLimitBenchmark() {}

    /** Prepares a parsed record and verifies that refusal occurs before native work. */
    @Setup
    public void setup() {
        var runtime = Argon2Runtime.builder().workerThreads(1).build();
        engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).build();
        stored = engine.hashParsed(new byte[]{1});
        input = new char[units];
        Arrays.fill(input, '中');
        var before = runtime.statistics().completedOperations();
        reject();
        if (before != runtime.statistics().completedOperations())
            throw new AssertionError("Expected rejection before derivation");
    }

    /**
     * Checks the character password against a prepared hash.
     * @return the policy rejection for the benchmark harness to consume
     */
    @Benchmark
    public Verification reject() {
        return BenchmarkChecks.expect(requireNonNull(engine).verifyDetailed(input, requireNonNull(stored)),
                VerificationStatus.DISALLOWED);
    }

    /** Releases the runtime after measurement. */
    @TearDown
    public void close() {
        if (engine != null) engine.runtime().close();
    }
}
