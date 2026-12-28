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
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/** Compares sensitive page ownership and end-to-end default derivation with identical workspace settings. */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class SensitiveMemoryBenchmark {
    /** Strict mode fails instead of accidentally timing an unlocked fallback. */
    @Param({"OFF", "REQUIRED"})
    public @Nullable MemoryLock policy;

    private final Argon2Parameters small = Argon2Parameters.builder()
            .parallelism(1).memory(MemorySize.ofKiB(8)).iterations(1).build();
    private @Nullable Argon2 engine;
    private final byte[] bytes = new byte[32];
    private final byte[] salt = new byte[16];
    private final byte[] output = new byte[32];
    private final char[] chars = new char[32];

    /** Creates per-thread synthetic inputs. */
    public SensitiveMemoryBenchmark() {}

    /** Starts workers outside the timed section. */
    @Setup
    public void setup() {
        var lock = requireNonNull(policy);
        var runtime = Argon2Runtime.builder().temporaryMemoryLock(lock)
                .pepperMemoryLock(lock).derivedKeyMemoryLock(lock).build();
        engine = Argon2.builder().runtime(runtime).build();
    }

    /** Measures one independent 32-byte copy, wipe and release.
     * @return whether locking succeeded
     */
    @Benchmark
    @SuppressWarnings("resource")
    public boolean copySecret() {
        try (var secret = requireNonNull(engine).runtime().copySecret(bytes)) {
            return secret.isLocked();
        }
    }

    /**
     * Measures allocation and explicit release of an 8 KiB workspace, including any page operations.
     * @return whether the workspace was locked
     */
    @Benchmark
    public boolean closeWorkspace() {
        try (var workspace = Argon2Workspace.allocate(small, requireNonNull(policy))) {
            return workspace.isLocked();
        }
    }

    /** Measures the combined input and output staging path.
     * @return first synthetic output byte
     */
    @Benchmark
    public byte deriveBytes() {
        requireNonNull(engine).deriveKeyInto(bytes, salt, output);
        return output[0];
    }

    /** Measures direct text encoding and a caller-owned key.
     * @return whether locking succeeded
     */
    @Benchmark
    public boolean deriveSecret() {
        try (var key = requireNonNull(engine).deriveSecret(chars, salt, 32)) {
            return key.isLocked();
        }
    }

    /** Asserts balanced reservations before worker shutdown. */
    @TearDown
    public void close() {
        try (var runtime = requireNonNull(engine).runtime()) {
            if (runtime.sensitiveMemoryStats().reservedMemory().toBytes() != 0)
                throw new IllegalStateException("Leaked sensitive pages");
        }
    }
}
