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
import com.smushytaco.argonlane.bench.comparison.LibraryBenchmark;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.lang.foreign.MemorySegment;
import java.time.Duration;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

import static com.smushytaco.argonlane.memory.Automatic.AUTOMATIC;
import static java.util.Objects.requireNonNull;

/** Measures the cost of raw Argon2id derivation with fixed input and caller-owned output. */
@NullMarked
@State(Scope.Benchmark)
@OutputTimeUnit(TimeUnit.MILLISECONDS)
@BenchmarkMode({Mode.AverageTime, Mode.SampleTime, Mode.Throughput})
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class HashBenchmark {
    /** Memory per request in MiB. */
    @Param({"19", "64"})
    public int memory;

    /** Logical Argon2 lanes. */
    @Param({"1", "4"})
    public int lanes;

    /** Number of passes for ArgonLane and the reference implementation. */
    @Param({"3"})
    public int passes = 3;

    /** Enable automatic workspace reuse for runtime-managed derivations. */
    @Param({"false"})
    public boolean pooled;

    /** Limit admission independently of the number of concurrent JMH clients. */
    @Param({"4"})
    public int slots = 4;

    /** Worker threads shared across all requests. */
    @Param({"4"})
    public int workers;

    /**
     * Toggle isolated scheduling and automatic slot selection while holding pool size and reuse fixed.
     * Use {@link LibraryBenchmark} for unmodified presets.
     */
    @Param({"false"})
    public boolean sustained;

    private @Nullable Argon2 engine;

    /** Constructs the shared state for JMH. */
    public HashBenchmark() {}

    /** Starts the shared pool once per trial. */
    @Setup
    public void setup() {
        var builder = Argon2Runtime.builder().workerThreads(workers)
                .workspaceMemoryBudget(Argon2Runtime.sustainedLoadWorkspaceMemoryBudget(MemoryLock.OFF))
                .admissionTimeout(Duration.ofSeconds(30));
        builder.sustainedLoad(sustained).workspacePooling(pooled);
        if (sustained) builder.maxConcurrentOperations(AUTOMATIC);
        else builder.maxConcurrentOperations(slots);
        var rt = builder.build();
        engine =
                Argon2.builder()
                        .memory(MemorySize.ofMiB(memory))
                        .parallelism(lanes)
                        .iterations(passes)
                        .runtime(rt)
                        .build();
    }

    /** Releases the trial runtime. */
    @TearDown
    public void close() {
        requireNonNull(engine).runtime().close();
    }

    /** Worker-local mutable buffers. */
    @State(Scope.Thread)
    @SuppressWarnings("java:S6665")
    public static class Input {
        final byte[] password = new byte[20];
        final byte[] salt = new byte[16];
        final byte[] out = new byte[32];

        /** Creates input storage. */
        public Input() {}
    }

    /** Reuses caller-owned heap views, keeping their construction outside the timed path. */
    @State(Scope.Thread)
    @SuppressWarnings("java:S6665")
    public static class Views extends Reused {
        final MemorySegment passwordView = MemorySegment.ofArray(password);
        final MemorySegment saltView = MemorySegment.ofArray(salt);
        final MemorySegment outputView = MemorySegment.ofArray(out);

        /** Creates one set of views for this caller. */
        public Views() {}
    }

    /** Reusable native scratch storage. */
    @State(Scope.Thread)
    @SuppressWarnings("java:S6665")
    public static class Reused extends Input {
        private @Nullable Argon2Workspace space;

        /** Creates a JMH state. */
        public Reused() {}

        /**
         * Allocates once per client.
         *
         * @param task shared benchmark settings
         */
        @Setup
        public void setup(HashBenchmark task) {
            space = Argon2Workspace.allocate(requireNonNull(task.engine).parameters());
        }

        /** @return this caller's workspace after setup */
        final Argon2Workspace workspace() {
            return requireNonNull(space);
        }

        /** Releases caller-owned memory. */
        @TearDown
        public void close() {
            workspace().close();
        }
    }

    /** Bouncy Castle state isolated per caller. */
    @State(Scope.Thread)
    @SuppressWarnings("java:S6665")
    public static class Reference extends Input {
        final Argon2BytesGenerator bc = new Argon2BytesGenerator();

        /** Creates a JMH state. */
        public Reference() {}

        /**
         * Checks output equality outside timed measurements.
         *
         * @param task shared benchmark settings
         */
        @Setup
        public void setup(HashBenchmark task) {
            bc.init(
                    new Argon2Parameters.Builder(2)
                            .withParallelism(task.lanes)
                            .withMemoryAsKB(task.memory * 1024)
                            .withIterations(task.passes)
                            .withSalt(salt)
                            .build());
            bc.generateBytes(password, out);
            if (!Arrays.equals(
                    out, requireNonNull(task.engine).deriveKey(password, salt, out.length)))
                throw new AssertionError("Reference output mismatch");
        }
    }

    /**
     * Measures allocation, derivation and erasure.
     *
     * @param input private buffers
     * @return result consumed by JMH
     */
    @Benchmark
    public byte[] fresh(Input input) {
        requireNonNull(engine).deriveKeyInto(input.password, input.salt, input.out);
        return input.out;
    }

    /**
     * Measures the general segment route including construction of three heap views.
     * @param input private caller buffers
     * @return result consumed by JMH
     */
    @Benchmark
    public byte[] wrappedViews(Input input) {
        requireNonNull(engine).deriveKeyInto(MemorySegment.ofArray(input.password),
                MemorySegment.ofArray(input.salt), MemorySegment.ofArray(input.out));
        return input.out;
    }

    /**
     * Measures caller-owned workspace derivation including erasure.
     *
     * @param input private buffers
     * @return result consumed by JMH
     */
    @Benchmark
    public byte[] reuse(Reused input) {
        requireNonNull(engine)
                .deriveKeyInto(input.password, input.salt, input.out, input.workspace());
        return input.out;
    }

    /**
     * Measures the same derivation as {@link #reuse} with preconstructed heap views.
     *
     * @param input caller-owned workspace and stable segment views
     * @return result consumed by JMH
     */
    @Benchmark
    public byte[] preparedViews(Views input) {
        requireNonNull(engine).deriveKeyInto(input.passwordView, input.saltView, input.outputView,
                input.workspace());
        return input.out;
    }

    /**
     * Measures Bouncy Castle with an initialized generator.
     *
     * @param input private buffers
     * @return result consumed by JMH
     */
    @Benchmark
    public byte[] bouncyCastle(Reference input) {
        input.bc.generateBytes(input.password, input.out);
        return input.out;
    }
}
