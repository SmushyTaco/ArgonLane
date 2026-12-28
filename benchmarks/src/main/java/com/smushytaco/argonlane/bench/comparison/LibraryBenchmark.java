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
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemorySize;
import de.mkammerer.argon2.Argon2Advanced;
import de.mkammerer.argon2.Argon2Factory;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.lang.foreign.MemorySegment;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/** Matched raw Argon2id v1.3 operations with a fresh 32-byte result per call. */
@NullMarked
@State(Scope.Benchmark)
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.SECONDS)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
public class LibraryBenchmark implements AutoCloseable {
    /** Operations differ only in library, runtime configuration or buffer lifetime. */
    @SuppressWarnings("java:S6665")
    public enum Route {
        /** Ordinary unmodified preset. */ DEFAULT,
        /** Automatic workspace reuse on the ordinary preset. */ POOLED,
        /** Unmodified sustained-load preset. */ SUSTAINED,
        /** One caller-owned workspace per client. */ WORKSPACE,
        /** Wrap three heap arrays per call. */ SEGMENTS,
        /** Reuse input views. */ PREPARED,
        /** Clone and clear a reusable output buffer. */ COPIED,
        /** Native C implementation through JNA. */ ARGON_JVM,
        /** Reuse one initialized BC generator per client. */ BC_READY,
        /** Construct and initialize a BC generator on every call. */ BC_FRESH
    }

    /** Memory in MiB, passes and lanes. */
    @Param({"64-3-4", "64-3-1", "19-2-1"})
    public String profile = "64-3-4";

    /** The selected operation. */
    @Param
    public Route route = Route.DEFAULT;

    private int kib;
    private int passes;
    private int lanes;
    private @Nullable Argon2 engine;

    /** Creates a trial configuration. */
    public LibraryBenchmark() {}

    /** Resolve automatic settings on the actual host without overriding the presets. */
    @Setup
    public void start() {
        var fields = profile.split("-");
        configure(Math.multiplyExact(Integer.parseInt(fields[0]), 1024), fields);
    }

    /** Prepares a small, untimed derivation to exercise the selected JVM call path. */
    void warmupProfile() {
        configure(64, new String[]{"", "1", "1"});
    }

    @SuppressWarnings("java:S1181")
    private void configure(int memoryKiB, String[] fields) {
        kib = memoryKiB;
        passes = Integer.parseInt(fields[1]);
        lanes = Integer.parseInt(fields[2]);
        var runtime = Argon2Runtime.builder();
        if (route == Route.SUSTAINED) runtime.sustainedLoad();
        if (route == Route.POOLED) runtime.workspacePooling(true);
        var builder = Argon2.builder().memory(MemorySize.ofKiB(kib)).iterations(passes).parallelism(lanes);
        var resources = runtime.build();
        try {
            engine = builder.runtime(resources).build();
        } catch (RuntimeException | Error failure) {
            resources.close();
            throw failure;
        }
    }

    /** @return the live trial runtime for preset checks */
    Argon2Runtime runtime() {
        return requireNonNull(engine).runtime();
    }

    /** Releases the shared runtime after all clients finish. */
    @Override
    @TearDown
    public void close() {
        if (engine != null) engine.runtime().close();
    }

    /** Private caller buffers, disposable workspace and reference implementations. */
    @State(Scope.Thread)
    @SuppressWarnings("java:S6665")
    public static class Input implements AutoCloseable {
        private final byte[] password = new byte[20];
        private final byte[] salt = new byte[16];
        private final byte[] scratch = new byte[32];
        private final MemorySegment pwd = MemorySegment.ofArray(password);
        private final MemorySegment nonce = MemorySegment.ofArray(salt);
        private final MemorySegment result = MemorySegment.ofArray(scratch);
        private @Nullable Argon2Workspace workspace;
        private @Nullable Argon2Advanced jna;
        private @Nullable Argon2BytesGenerator generator;

        /** Fills deterministic, synthetic inputs shared by all routes. */
        public Input() {
            for (int i = 0; i < password.length; i++) password[i] = (byte) (71 + i * 13);
            for (int i = 0; i < salt.length; i++) salt[i] = (byte) (9 + i * 3);
        }

        private Argon2BytesGenerator create(LibraryBenchmark trial) {
            var bc = new Argon2BytesGenerator();
            bc.init(new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                    .withVersion(Argon2Parameters.ARGON2_VERSION_13).withMemoryAsKB(trial.kib)
                    .withParallelism(trial.lanes).withIterations(trial.passes).withSalt(salt).build());
            return bc;
        }

        /**
         * Verifies the selected implementation against an independent BC derivation before timing.
         * @param trial shared profile and runtime
         */
        @Setup
        public void start(LibraryBenchmark trial) {
            byte[] expected = new byte[32];
            var reference = create(trial);
            reference.generateBytes(password, expected);
            switch (trial.route) {
                case WORKSPACE -> workspace = Argon2Workspace.allocate(requireNonNull(trial.engine).parameters());
                case ARGON_JVM -> jna = Argon2Factory.createAdvanced(Argon2Factory.Argon2Types.ARGON2id, 16, 32);
                case BC_READY -> generator = reference;
                default -> { /* Other routes need only the caller buffers. */ }
            }
            if (!Arrays.equals(expected, trial.derive(this))) {
                close();
                throw new AssertionError("Output mismatch for " + trial.route + " " + trial.profile);
            }
        }

        /** Releases the caller-owned workspace if selected. */
        @Override
        @TearDown
        public void close() {
            if (workspace != null) workspace.close();
        }
    }

    /**
     * Derives a raw tag without PHC formatting or salt generation.
     * @param in caller-local state
     * @return a newly allocated tag
     */
    @Benchmark
    public byte[] derive(Input in) {
        if (route == Route.ARGON_JVM)
            return requireNonNull(in.jna).rawHash(passes, kib, lanes, in.password, in.salt);
        var lane = requireNonNull(engine);
        if (route == Route.COPIED) {
            try {
                lane.deriveKeyInto(in.pwd, in.nonce, in.result);
                return in.scratch.clone();
            } finally {
                Arrays.fill(in.scratch, (byte) 0);
            }
        }
        var out = new byte[32];
        switch (route) {
            case DEFAULT, POOLED, SUSTAINED -> lane.deriveKeyInto(in.password, in.salt, out);
            case WORKSPACE -> lane.deriveKeyInto(in.password, in.salt, out, requireNonNull(in.workspace));
            case SEGMENTS -> lane.deriveKeyInto(MemorySegment.ofArray(in.password),
                    MemorySegment.ofArray(in.salt), MemorySegment.ofArray(out));
            case PREPARED -> lane.deriveKeyInto(in.pwd, in.nonce, MemorySegment.ofArray(out));
            case BC_READY -> requireNonNull(in.generator).generateBytes(in.password, out);
            case BC_FRESH -> in.create(this).generateBytes(in.password, out);
            default -> throw new AssertionError(route);
        }
        return out;
    }
}
