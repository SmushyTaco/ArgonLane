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

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordHash;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

/** Alternates two synthetic profiles per client to exercise different eviction paths. */
@NullMarked
@State(Scope.Benchmark)
@OutputTimeUnit(TimeUnit.MILLISECONDS)
@BenchmarkMode(Mode.SampleTime)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class MixedWorkspaceBenchmark {
    /** Reclaim on admission or allow one, two or four idle workspaces. */
    @Param({"return", "admission", "two", "retain"}) public String pressure = "retain";

    /** Alternation state owned by one benchmark client. */
    @State(Scope.Thread)
    @SuppressWarnings("java:S6665")
    public static class Client {
        private int index;

        /** Starts at the smaller profile. */
        public Client() {}
    }

    private final byte[] input = {1, 2, 3};
    private PasswordHash @Nullable [] records;
    private @Nullable Argon2 engine;

    /** Creates a benchmark before its runtime is attached. */
    public MixedWorkspaceBenchmark() {}

    /** Creates valid 32 and 64 MiB records outside the timed region. */
    @Setup
    @SuppressWarnings("java:S1181")
    public void setup() {
        var runtime = MixedWorkspaceComparison.Profile.valueOf(pressure.toUpperCase(Locale.ROOT))
                .settings().build();
        try {
            var large = Argon2.builder().runtime(runtime).memory(MemorySize.ofMiB(64)).iterations(3).parallelism(4).build();
            var small = large.toBuilder().memory(MemorySize.ofMiB(32)).build();
            records = new PasswordHash[]{small.hashParsed(input, new byte[16]), large.hashParsed(input, new byte[16])};
            engine = large;
        } catch (RuntimeException | Error error) {
            runtime.close();
            throw error;
        }
    }

    /**
     * Verifies one record using the common runtime.
     * @param client thread-local sequence
     * @return true on success
     */
    @Benchmark
    public boolean alternate(Client client) {
        if (!Objects.requireNonNull(engine).verify(input, Objects.requireNonNull(records)[client.index++ & 1]))
            throw new AssertionError("Synthetic verification failed");
        return true;
    }

    /** Drains retained storage after the trial. */
    @TearDown
    public void close() { Objects.requireNonNull(engine).runtime().close(); }
}
