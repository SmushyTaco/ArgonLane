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

import java.util.Objects;
import java.util.concurrent.TimeUnit;

/** Separates runtime construction, first use and shutdown from steady-state verification. */
@NullMarked
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class RuntimeLifecycleBenchmark {
    /** Whether the warmed runtime has an idle workspace to dispose of. */
    @Param({"false", "true"}) public boolean pooling;

    /** Creates a lifecycle fixture without starting any workers. */
    public RuntimeLifecycleBenchmark() {}

    /** Builds the same owned one-worker runtime for each case. */
    private Argon2Runtime open() {
        return Argon2Runtime.builder().workerThreads(1).maxConcurrentOperations(1)
                .workspacePooling(pooling).build();
    }

    /** Exercises one small synthetic operation before shutdown. */
    private static void warm(Argon2Runtime runtime) {
        Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).iterations(1).parallelism(1)
                .build().hashParsed(new byte[]{1}, new byte[16]);
    }

    /** Measures the complete unused runtime lifetime. */
    @Benchmark
    public void createAndClose() {
        open().close();
    }

    /** Measures a complete lifetime including first use and any idle workspace disposal. */
    @Benchmark
    public void firstUseAndClose() {
        try (var runtime = open()) {
            warm(runtime);
        }
    }

    /** Prepares an independent warmed runtime outside the timed shutdown operation. */
    @State(Scope.Thread)
    @SuppressWarnings("java:S6665")
    public static class Warmed {
        private @Nullable Argon2Runtime runtime;

        /** Creates an empty per-thread holder. */
        public Warmed() {}

        /**
         * Allocates and exercises the runtime once per invocation.
         *
         * @param fixture current pooling configuration
         */
        @Setup(Level.Invocation)
        @SuppressWarnings("java:S1181")
        public void prepare(RuntimeLifecycleBenchmark fixture) {
            var owned = fixture.open();
            try {
                warm(owned);
                runtime = owned;
            } catch (RuntimeException | Error failure) {
                owned.close();
                throw failure;
            }
        }

        /** Checks the timed close and releases any remaining runtime after an interrupted trial. */
        @TearDown(Level.Invocation)
        public void checkClosed() {
            var owned = Objects.requireNonNull(runtime);
            runtime = null;
            if (!owned.isClosed()) {
                owned.close();
                throw new AssertionError("Runtime was not closed");
            }
        }
    }

    /**
     * Times shutdown of a previously exercised runtime. Profiler totals also include invocation setup.
     *
     * @param state independently prepared runtime
     */
    @Benchmark
    public void closeWarmed(Warmed state) {
        Objects.requireNonNull(state.runtime).close();
    }
}
