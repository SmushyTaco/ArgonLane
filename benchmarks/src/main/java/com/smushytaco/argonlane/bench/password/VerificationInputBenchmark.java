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
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordBuffers;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.UpgradeResult;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/** Compares text encoding and byte snapshots without parsing or writing a replacement. */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = {"-Xms256m", "-Xmx256m", "--enable-native-access=ALL-UNNAMED"})
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class VerificationInputBenchmark {
    /** Selects the temporary memory locking policy. */
    @Param({"OFF", "BEST_EFFORT"}) public @Nullable MemoryLock lock;

    /** Whether to reuse the Argon2 workspace between operations. */
    @Param({"true", "false"}) public boolean pooled;

    private static final String TEXT = "café \ud83c\udf31";

    /** Encoding and size of the synthetic password shared by all operations. */
    @SuppressWarnings("java:S6665")
    public enum Input {
        /** A short UTF-8 password including a supplementary character. */
        SHORT,
        /** ASCII at the default 4 KiB password limit. */
        ASCII_4K,
        /** Multibyte UTF-8 at the default password limit. */
        UTF8_4K,
        /** A short single-byte legacy password. */
        LATIN1,
        /** A short UTF-16 input with a byte order mark. */
        UTF16,
        /** A longer UTF-16 password, smaller than its encoder capacity bound. */
        UTF16_LONG
    }

    /** Chooses the password fixture. */
    @Param public Input input = Input.SHORT;

    private Charset charset = StandardCharsets.UTF_8;
    private char[] chars = new char[0];
    private byte[] bytes = new byte[0];
    private @Nullable Argon2 engine;
    private @Nullable PasswordHash passwordHash;

    /** Creates a per-thread fixture. */
    public VerificationInputBenchmark() {}

    /** Checks the input and both upgrade paths using a small synthetic profile. */
    @Setup
    public void setup() {
        charset = switch (input) {
            case LATIN1 -> StandardCharsets.ISO_8859_1;
            case UTF16, UTF16_LONG -> StandardCharsets.UTF_16;
            default -> StandardCharsets.UTF_8;
        };
        String value = switch (input) {
            case SHORT, UTF16 -> TEXT;
            case LATIN1 -> "café";
            case ASCII_4K -> "a".repeat(4096);
            case UTF8_4K -> TEXT.repeat(409) + "abcdef";
            case UTF16_LONG -> TEXT.repeat(192);
        };
        chars = value.toCharArray();
        bytes = value.getBytes(charset);
        var runtime = Argon2Runtime.builder().workerThreads(1).workspacePooling(pooled)
                .temporaryMemoryLock(requireNonNull(lock)).build();
        var reader = Argon2.builder().runtime(runtime).parallelism(1).memory(MemorySize.ofKiB(8))
                .iterations(1).outputLength(32).build();
        engine = reader;
        passwordHash = reader.hashParsed(bytes, new byte[16]);
        var text = upgradeText();
        var binary = upgradeBytes();
        if (!verifyText() || !text.verification().matches() || !binary.verification().matches()
                || text.replacement().isPresent() || binary.replacement().isPresent())
            throw new AssertionError("Expected a current record");
    }

    /**
     * Verifies a character password.
     * @return verification using the selected charset
     */
    @Benchmark
    public boolean verifyText() { return requireNonNull(engine).verify(chars, charset, requireNonNull(passwordHash)); }

    /**
     * Verifies and conditionally upgrades a character password.
     * @return the upgrade decision using an encoded temporary buffer
     */
    @Benchmark
    public UpgradeResult upgradeText() {
        return requireNonNull(engine).verifyAndRehash(chars, charset, requireNonNull(passwordHash));
    }

    /**
     * Verifies and conditionally upgrades a binary password.
     * @return the upgrade decision using a byte snapshot
     */
    @Benchmark
    public UpgradeResult upgradeBytes() {
        return requireNonNull(engine).verifyAndRehash(bytes, requireNonNull(passwordHash));
    }

    /** Verifies temporary reservations have been released and closes the runtime. */
    @TearDown
    public void close() {
        PasswordBuffers.wipe(chars);
        PasswordBuffers.wipe(bytes);
        try (var runtime = requireNonNull(engine).runtime()) {
            if (!runtime.temporaryMemoryStats().reservedMemory().isZero())
                throw new AssertionError("Outstanding temporary reservation");
        }
    }
}
