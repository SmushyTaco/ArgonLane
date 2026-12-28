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
import com.smushytaco.argonlane.bench.support.BenchmarkKeyring;
import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PasswordWriteResult;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

/**
 * Measures fresh writes, authenticated writes and refusals with synthetic inputs.
 * A minimal cost profile keeps overhead visible and is intended only for benchmarking.
 */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = {"-Xms256m", "-Xmx256m", "--enable-native-access=ALL-UNNAMED"})
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class PasswordWriteBenchmark {
    private final Argon2 engine = Argon2.builder().memory(MemorySize.ofKiB(8)).parallelism(1).iterations(1).build();
    private final Argon2 keyed = engine.withKeyring(new BenchmarkKeyring());
    private final Argon2 wide = engine.toBuilder().outputLength(64).build();
    private final byte[] salt = new byte[16];
    private final byte[] largeSalt = new byte[32];
    private final byte[] tag = new byte[32];
    private final byte[] binary = new byte[16];
    private final char[] text = "café".toCharArray();
    private final byte[] oversized = new byte[Math.toIntExact(engine.verificationPolicy().maxPasswordSize().toBytes()) + 1];

    /** Creates reusable synthetic inputs for a single thread. */
    public PasswordWriteBenchmark() {}

    /** Checks successful and rejected paths before measurement. */
    @Setup
    public void check() {
        if (!engine.verify(binary, fresh()) || !engine.verify(binary, explicitSalt())
                || !keyed.verify(binary, keyedWrite()) || !wide.verify(binary, wideRecord())
                || !publicFactory().equals(PasswordHash.parse(publicFactory().encode()))
                || !authenticated().written() || rejectLength().written()
                || !rejectEncoding()) throw new AssertionError("Invalid password write fixture");
    }

    /**
     * Hashes a byte array with a fresh salt.
     * @return a new binary-input PHC record with a generated salt
     */
    @Benchmark
    public PasswordHash fresh() {
        return engine.hashParsed(binary);
    }

    /**
     * Measures a caller-supplied salt, including the required snapshot.
     * @return a new record with a 16-byte salt and 32-byte tag
     */
    @Benchmark
    public PasswordHash explicitSalt() {
        return engine.hashParsed(binary, salt);
    }

    /**
     * Includes the lifetime of one synthetic pepper handle per write.
     * @return a new record carrying the selected key identifier
     */
    @Benchmark
    public PasswordHash keyedWrite() {
        return keyed.hashParsed(binary, salt);
    }

    /**
     * Measures how allocation scales with a larger record.
     * @return a new record with a 32-byte salt and 64-byte tag
     */
    @Benchmark
    public PasswordHash wideRecord() {
        return wide.hashParsed(binary, largeSalt);
    }

    /**
     * Isolates validation and defensive copying with no derivation.
     * @return a record made from two caller-owned arrays
     */
    @Benchmark
    public PasswordHash publicFactory() {
        return PasswordHash.of(engine.parameters(), salt, tag);
    }

    /**
     * Writes an authenticated password with text encoding.
     * @return the authenticated write result for encodable text
     */
    @Benchmark
    public PasswordWriteResult authenticated() {
        return engine.writeAfterAuthentication(text, StandardCharsets.ISO_8859_1);
    }

    /**
     * Exercises the input length limit before copying.
     * @return the refusal produced before snapshotting an oversized input
     */
    @Benchmark
    public PasswordWriteResult rejectLength() {
        return engine.writeAfterAuthentication(oversized);
    }

    /**
     * Exercises strict text conversion with an unrepresentable character.
     * @return whether strict encoding rejected the unmappable character
     */
    @Benchmark
    public boolean rejectEncoding() {
        try {
            engine.hashParsed(text, StandardCharsets.US_ASCII);
            return false;
        } catch (MalformedPasswordException _) {
            return true;
        }
    }
}
