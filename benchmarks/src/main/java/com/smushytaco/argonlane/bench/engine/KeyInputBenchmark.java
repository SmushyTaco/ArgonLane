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
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.jca.Argon2KeySpec;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordBuffers;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/**
 * Measures JCA specification construction separately from raw encoding and derivation.
 * The small synthetic profile makes JVM overhead visible.
 */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = {"-Xms256m", "-Xmx256m", "--enable-native-access=ALL-UNNAMED"})
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class KeyInputBenchmark {
    private final Argon2 engine = Argon2.builder().memory(MemorySize.ofKiB(8)).parallelism(1).iterations(1).build();
    private final char[] password = "café".toCharArray();
    private final byte[] salt = new byte[16];
    private final byte[] expected = engine.deriveKey(password, StandardCharsets.ISO_8859_1, salt, 32);
    private final Secret pepper = Secret.copyOf(new byte[16]);
    private final Argon2KeySpec.Builder plain = builder();
    private final Argon2KeySpec.Builder peppered = builder().secret(pepper);

    /** Creates one reusable set of inputs per benchmark thread. */
    public KeyInputBenchmark() {}

    /** @return a builder configured outside the measured construction path */
    private Argon2KeySpec.Builder builder() {
        return Argon2KeySpec.builder().parameters(engine.parameters()).salt(salt);
    }

    /** Validates the non-UTF-8 fixture before measuring. */
    @Setup
    public void check() {
        if (!verifyRaw() || encode() != 4) throw new AssertionError("Invalid encoding fixture");
    }

    /**
     * Builds and clears a key specification without a pepper.
     * @param sink consumes the unpeppered specification before its copies are erased
     */
    @Benchmark
    public void plainSpec(Blackhole sink) {
        try (var spec = plain.build(password)) {
            sink.consume(spec);
        }
    }

    /**
     * Builds and clears a key specification with a borrowed pepper.
     * @param sink consumes the specification with a borrowed pepper before closing
     */
    @Benchmark
    public void pepperedSpec(Blackhole sink) {
        try (var spec = peppered.build(password)) {
            sink.consume(spec);
        }
    }

    /**
     * Encodes the password into temporary storage.
     * @return the temporary encoded password length
     */
    @Benchmark
    public int encode() {
        return PasswordBuffers.withEncoded(password, StandardCharsets.ISO_8859_1, bytes -> bytes.length);
    }

    /**
     * Verifies a raw tag.
     * @return the raw comparison result
     */
    @Benchmark
    public boolean verifyRaw() {
        return engine.verifyRaw(password, StandardCharsets.ISO_8859_1, salt, expected);
    }

    /**
     * Derives and erases raw key material.
     * @param sink consumes the raw key before erasure
     */
    @Benchmark
    public void deriveRaw(Blackhole sink) {
        var key = engine.deriveKey(password, StandardCharsets.ISO_8859_1, salt, expected.length);
        try {
            sink.consume(key);
        } finally {
            PasswordBuffers.wipe(key);
        }
    }

    /** Erases the fixture and closes the borrowed secret after the trial. */
    @TearDown
    public void close() {
        PasswordBuffers.wipe(expected);
        PasswordBuffers.wipe(password);
        pepper.close();
    }
}
