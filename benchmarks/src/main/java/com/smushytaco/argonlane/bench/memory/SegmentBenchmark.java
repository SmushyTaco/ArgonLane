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

package com.smushytaco.argonlane.bench.memory;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/** Measures heap, mixed and native derivation with per-thread destinations and a shared runtime. */
@NullMarked
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.SECONDS)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@State(Scope.Thread)
public class SegmentBenchmark {
    /** One engine and one synthetic pepper for all callers in the trial. */
    @State(Scope.Benchmark)
    @SuppressWarnings("java:S6665")
    public static class Shared {
        /** Strict protection prevents silent measurement of an unlocked fallback. */
        @Param({"OFF", "REQUIRED"})
        public @Nullable MemoryLock policy;

        /** Select a small overhead profile or the default 64 MiB profile. */
        @Param({"64", "65536"})
        public int memoryKiB;

        /** Enable workspace pooling independently of temporary protection. */
        @Param({"false", "true"})
        public boolean pooled;

        private @Nullable Argon2Runtime runtime;
        private @Nullable Secret pepper;
        private @Nullable Argon2 plain;
        private @Nullable Argon2 peppered;

        /** Creates shared trial state. */
        public Shared() {}

        /** Configure the shared runtime before starting the measurement. */
        @Setup
        public void setup() {
            var rt = Argon2Runtime.builder().workspacePooling(pooled)
                    .temporaryMemoryLock(requireNonNull(policy)).build();
            runtime = rt;
            var builder = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(memoryKiB));
            if (memoryKiB == 64) builder.iterations(1).parallelism(1);
            var engine = builder.build();
            plain = engine;
            var key = Secret.copyOf(new byte[16]);
            pepper = key;
            peppered = engine.withSecret(key);
        }

        /** Close shared resources after checking that all page reservations were returned. */
        @TearDown
        public void close() {
            try (var rt = requireNonNull(runtime); var _ = requireNonNull(pepper)) {
                var stats = rt.temporaryMemoryStats();
                if (!stats.reservedMemory().isZero() || stats.failedLocks() != 0
                        || (policy == MemoryLock.REQUIRED && stats.successfulLocks() == 0))
                    throw new IllegalStateException("Unexpected temporary page accounting");
            }
        }
    }

    /** Synthetic verification fixtures, created outside the timed operation. */
    @State(Scope.Thread)
    @SuppressWarnings("java:S6665")
    public static class VerificationInput {
        /** With a 16-byte salt and two 32-byte tags, 47 exactly fills the original staging area. */
        @Param({"20", "47", "48", "257"})
        public int passwordBytes = 20;

        private byte[] password = new byte[0];
        private final byte[] expected = new byte[32];
        private final byte[] keyed = new byte[32];
        private final byte[] wrong = new byte[32];

        /** Creates uninitialized synthetic inputs. */
        public VerificationInput() {}

        /**
         * Prepare both outcomes before measurement.
         * @param shared shared engine state
         */
        @Setup
        public void setup(Shared shared) {
            password = new byte[passwordBytes];
            requireNonNull(shared.plain).deriveKeyInto(password, new byte[16], expected);
            requireNonNull(shared.peppered).deriveKeyInto(password, new byte[16], keyed);
            System.arraycopy(expected, 0, wrong, 0, expected.length);
            wrong[wrong.length - 1] ^= 1;
        }

        /** Erase the synthetic tags after the trial. */
        @TearDown
        public void clear() {
            Arrays.fill(expected, (byte) 0);
            Arrays.fill(keyed, (byte) 0);
            Arrays.fill(wrong, (byte) 0);
        }
    }

    private final byte[] password = new byte[20];
    private final byte[] salt = new byte[16];
    private final byte[] output = new byte[32];
    private final MemorySegment heapInput = MemorySegment.ofArray(new byte[24]).asSlice(4).asReadOnly();
    private final MemorySegment heapSalt = MemorySegment.ofArray(salt);
    private final MemorySegment heapOut = MemorySegment.ofArray(output);
    private final Arena arena = Arena.ofConfined();
    private final MemorySegment nativeInput = arena.allocate(password.length);
    private final MemorySegment nativeSalt = arena.allocate(salt.length);
    private final MemorySegment nativeOut = arena.allocate(output.length);

    /** Creates a caller with prepared synthetic views and independent writable storage. */
    public SegmentBenchmark() {}

    /** Measure direct array calls with a reusable destination.
     * @param shared shared engine state
     * @return first byte derived from ordinary arrays
     */
    @Benchmark
    public byte arrays(Shared shared) {
        requireNonNull(shared.plain).deriveKeyInto(password, salt, output);
        return output[0];
    }

    /** Include creation of all three heap wrappers.
     * @param shared shared engine state
     * @return first byte derived through three newly wrapped arrays
     */
    @Benchmark
    public byte wrapped(Shared shared) {
        requireNonNull(shared.plain).deriveKeyInto(MemorySegment.ofArray(password),
                MemorySegment.ofArray(salt), MemorySegment.ofArray(output));
        return output[0];
    }

    /**
     * Include a fresh 32-byte output array and three newly created views.
     * @param shared shared engine state
     * @return newly owned result
     */
    @Benchmark
    public byte[] freshViews(Shared shared) {
        byte[] result = new byte[output.length];
        requireNonNull(shared.plain).deriveKeyInto(MemorySegment.ofArray(password),
                MemorySegment.ofArray(salt), MemorySegment.ofArray(result));
        return result;
    }

    /**
     * Isolate output ownership by retaining the two input views.
     * @param shared shared engine state
     * @return newly owned result
     */
    @Benchmark
    public byte[] preparedInputs(Shared shared) {
        byte[] result = new byte[output.length];
        requireNonNull(shared.plain).deriveKeyInto(heapInput, heapSalt, MemorySegment.ofArray(result));
        return result;
    }

    /**
     * Copy the result from a thread-exclusive output view and clear the original.
     * @param shared shared engine state
     * @return newly owned result
     */
    @Benchmark
    public byte[] copiedOutput(Shared shared) {
        try {
            requireNonNull(shared.plain).deriveKeyInto(heapInput, heapSalt, heapOut);
            return output.clone();
        } finally {
            heapOut.fill((byte) 0);
        }
    }

    /** Reuse sliced heap views across calls.
     * @param shared shared engine state
     * @return first byte derived from a prepared read-only slice
     */
    @Benchmark
    public byte heap(Shared shared) {
        requireNonNull(shared.plain).deriveKeyInto(heapInput, heapSalt, heapOut);
        return output[0];
    }

    /** Borrow native inputs and output for each call.
     * @param shared shared engine state
     * @return first byte derived using only native buffers
     */
    @Benchmark
    public byte direct(Shared shared) {
        requireNonNull(shared.plain).deriveKeyInto(nativeInput, nativeSalt, nativeOut);
        return nativeOut.get(ValueLayout.JAVA_BYTE, 0);
    }

    /** Exercise the mixed native and heap path.
     * @param shared shared engine state
     * @return first byte derived from a native password and heap salt
     */
    @Benchmark
    public byte mixed(Shared shared) {
        requireNonNull(shared.plain).deriveKeyInto(nativeInput, heapSalt, heapOut);
        return output[0];
    }

    /** Borrow a pepper for each derivation.
     * @param shared shared engine state
     * @return first byte derived with a borrowed pepper
     */
    @Benchmark
    public byte peppered(Shared shared) {
        requireNonNull(shared.peppered).deriveKeyInto(password, salt, output);
        return output[0];
    }

    /**
     * Measure a matching raw verification at the two-tag staging boundary.
     * @param shared shared engine state
     * @param fixture precomputed verification inputs
     * @return whether the whole tag matched
     */
    @Benchmark
    public boolean rawMatch(Shared shared, VerificationInput fixture) {
        return requireNonNull(shared.plain).verifyRaw(fixture.password, salt, fixture.expected);
    }

    /**
     * Measure the corresponding mismatch with the last byte changed.
     * @param shared shared engine state
     * @param fixture precomputed verification inputs
     * @return false for a completed mismatch
     */
    @Benchmark
    public boolean rawMismatch(Shared shared, VerificationInput fixture) {
        return requireNonNull(shared.plain).verifyRaw(fixture.password, salt, fixture.wrong);
    }

    /**
     * Measure native comparison while a pepper lease is held.
     * @param shared engine with a fixed synthetic pepper
     * @param fixture password and expected tag
     * @return whether the whole tag matched
     */
    @Benchmark
    public boolean rawPeppered(Shared shared, VerificationInput fixture) {
        return requireNonNull(shared.peppered).verifyRaw(fixture.password, salt, fixture.keyed);
    }

    /** Wipe synthetic outputs before closing the caller's native buffers. */
    @TearDown
    public void close() {
        try (arena) {
            heapOut.fill((byte) 0);
            nativeOut.fill((byte) 0);
        }
    }
}
