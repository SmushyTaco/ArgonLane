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
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.bench.support.BenchmarkChecks;
import com.smushytaco.argonlane.config.AssociatedData;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.util.Arrays;
import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/**
 * Measures input staging with absent and full-length associated data. Each client owns its
 * blocks, pooled runtime and optional fixed key. The 64 KiB fixture isolates binding overhead.
 */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class AssociatedDataBenchmark {
    /** Number of public context bytes in each derivation. */
    @Param({"0", "32"}) public int contextBytes;

    /** Whether to retain a fixed synthetic secret for the whole trial. */
    @Param({"false", "true"}) public boolean keyed;

    private final byte[] password = {1, 2, 3};
    private final byte[] salt = new byte[16];
    private final byte[] output = new byte[32];
    private @Nullable Argon2Runtime runtime;
    private @Nullable Secret secret;
    private @Nullable Argon2 engine;
    private @Nullable Argon2Blocks blocks;
    private @Nullable String encoded;

    /** Creates an uninitialized thread-local fixture. */
    public AssociatedDataBenchmark() {}

    /** Prepares the synthetic record and validates its tag and associated data before measurement. */
    @Setup
    @SuppressWarnings("java:S1181")
    public void setup() {
        var data = new byte[contextBytes];
        if (contextBytes > 0) data[contextBytes - 1] = (byte) 0xff;
        var context = AssociatedData.of(data);
        runtime = Argon2Runtime.builder().workerThreads(1).maxConcurrentOperations(1).workspacePooling(true).build();
        try {
            var builder = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).iterations(1).parallelism(1)
                    .associatedData(context);
            if (keyed) {
                secret = Secret.copyOf(new byte[]{7, 8, 9});
                builder.secret(secret);
            }
            var configured = builder.build();
            engine = configured;
            blocks = Argon2Blocks.allocate(configured.parameters());
            var hash = configured.hashParsed(password, salt);
            encoded = hash.encode();
            verifyEncoded();
            if (!Arrays.equals(hash.tag(), deriveInto()))
                throw new AssertionError("Associated data fixture failed verification");
        } catch (RuntimeException | Error failure) {
            close();
            throw failure;
        }
    }

    /**
     * Derives into reusable storage with pooled scratch memory.
     * @return the thread-local destination consumed by JMH
     */
    @Benchmark
    public byte[] deriveInto() {
        requireNonNull(engine).lowLevel().hashPasswordInto(password, salt, output);
        return output;
    }

    /**
     * Includes PHC parsing and verification of the same input.
     * @return whether the stored record matched
     */
    @Benchmark
    public boolean verifyEncoded() {
        return BenchmarkChecks.verified(requireNonNull(engine).verify(password, requireNonNull(encoded)));
    }

    /**
     * Exercises the explicit memory fill operation with a zero-length tag.
     * @return the first word of the newly filled blocks
     */
    @Benchmark
    public long fillMemory() {
        var destination = requireNonNull(blocks);
        requireNonNull(engine).lowLevel().fillMemory(password, salt, destination);
        return destination.getWord(0, 0);
    }

    /** Clears the output, closes the blocks and key, and drains the runtime. */
    @TearDown
    @SuppressWarnings("EmptyTryBlock")
    public void close() {
        Arrays.fill(output, (byte) 0);
        try (var _ = runtime; var _ = secret; var _ = blocks) {
            // Reverse close order releases all resources, including after a partial setup.
        }
    }
}
