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
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/**
 * Exercises repeated checkout of the last idle workspace and sustained contention.
 * All JMH callers share one runtime and read the same synthetic inputs.
 */
@NullMarked
@State(Scope.Benchmark)
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.SECONDS)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 2, time = 1)
@Measurement(iterations = 4, time = 2)
public class WorkspaceExpiryBenchmark {
    /** Zero disables expiration. One millisecond stresses sweeps, and 60 seconds is the default. */
    @Param({"0", "1", "60000"})
    public long idleMillis;

    /** Maximum simultaneous derivations and cached workspaces. */
    @Param({"1", "2"})
    public int slots;

    /** Small diagnostic workspace or full 64 MiB workspace, both with one pass and lane. */
    @Param({"64", "65536"})
    public int memoryKiB;

    private final byte[] password = new byte[20];
    private final byte[] salt = new byte[16];
    private @Nullable Argon2 engine;

    /** Creates the shared trial state. */
    public WorkspaceExpiryBenchmark() {}

    /** Populates the cache before timing so the first insertion is outside the steady-state results. */
    @Setup
    @SuppressWarnings("java:S1181")
    public void setup() {
        var runtime = Argon2Runtime.builder().workspacePooling(true).workerThreads(slots)
                .maxConcurrentOperations(slots).maxCachedWorkspaces(slots)
                .workspaceIdleTimeout(Duration.ofMillis(idleMillis)).build();
        try {
            engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(memoryKiB))
                    .iterations(1).parallelism(1).build();
            checkout();
        } catch (RuntimeException | Error failure) {
            runtime.close();
            throw failure;
        }
    }

    /**
     * Derives with automatic reuse and a fresh output per caller.
     * @return synthetic 32-byte result consumed by JMH
     */
    @Benchmark
    public byte[] checkout() {
        var result = new byte[32];
        requireNonNull(engine).deriveKeyInto(password, salt, result);
        return result;
    }

    /** Cancels any live timer and releases idle workspaces after all callers finish. */
    @TearDown
    public void close() {
        requireNonNull(engine).runtime().close();
    }
}
