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
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.memory.MutableMemorySize;
import com.smushytaco.argonlane.migration.MigrationResult;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.password.AssessedVerification;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.UpgradeResult;
import com.smushytaco.argonlane.password.VerificationStatus;
import com.smushytaco.argonlane.report.OperationReport;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.TimeUnit;

/**
 * Measures allocation in the adapters with a small synthetic profile to keep native work short.
 * The profile is for benchmarking only. Run with the JMH GC profiler to see bytes per operation.
 */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = {"-Xms256m", "-Xmx256m", "--enable-native-access=ALL-UNNAMED"})
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class SharedRulesBenchmark {
    /** Creates a benchmark state for JMH. */
    public SharedRulesBenchmark() {}

    private final MemorySize size = MemorySize.ofKiB(8);
    private final MutableMemorySize total = size.toMutable();
    private final Argon2 engine = Argon2.builder().parallelism(1).memory(size).iterations(1).build();
    private final PasswordMigration migration = PasswordMigration.within(engine);
    private final char[] text = "café".toCharArray();
    private final byte[] salt = new byte[16];
    private final PasswordHash stored = engine.hashParsed(text, salt);

    private final String encoded = stored.encode();
    @SuppressWarnings({"FieldMayBeFinal", "FieldCanBeLocal", "java:S2933"})
    private String invalidHash = "invalid";
    private final byte[] binary = new String(text).getBytes(StandardCharsets.UTF_8);
    private final String excessive = "x".repeat(engine.verificationPolicy().maxEncodedLength() + 1);

    /** Checks the fixture outside the measured path. */
    @Setup
    public void checkFixture() {
        if (migrate().status() != MigrationStatus.CURRENT || arithmetic() != size.toBytes())
            throw new AssertionError("Unexpected profile or byte count");
        if (!verifyBytes() || !verifyText() || !assess().matches() || upgrade().replacement().isPresent()
                || invalid() != VerificationStatus.MALFORMED || oversized())
            throw new AssertionError("Unexpected verification result");
    }

    /**
     * Exercises all four in-place operations.
     * @return the restored byte count
     */
    @Benchmark
    public long arithmetic() {
        return total.add(size).multiply(2).divide(2).subtract(size).toBytes();
    }

    /**
     * Measures successful validation of a completed operation.
     * @return the immutable report
     */
    @Benchmark
    public OperationReport report() {
        return new OperationReport(true, size, size, Duration.ZERO, Duration.ZERO, Duration.ZERO, Duration.ZERO);
    }

    /**
     * Measures verification and planning with matching source and destination.
     * @return a current outcome
     */
    @Benchmark
    public MigrationResult migrate() {
        return migration.verifyAndMigrate(text, stored);
    }

    /**
     * Verifies an encoded hash with binary input.
     * @return whether the encoded record matches the byte input
     */
    @Benchmark
    public boolean verifyBytes() {
        return engine.verify(binary, encoded);
    }

    /**
     * Verifies an encoded hash with character input.
     * @return whether the encoded record matches the text input
     */
    @Benchmark
    public boolean verifyText() {
        return engine.verify(text, encoded);
    }

    /**
     * Checks whether a verified hash needs replacement.
     * @return the assessment for a matching encoded record
     */
    @Benchmark
    public AssessedVerification assess() {
        return engine.verifyAndAssess(text, encoded);
    }

    /**
     * Exercises the upgrade path with a current hash.
     * @return an authenticated result without a replacement
     */
    @Benchmark
    public UpgradeResult upgrade() {
        return engine.verifyAndRehash(binary, encoded);
    }

    /**
     * Classifies malformed input before derivation.
     * @return the malformed classification without a native operation
     */
    @Benchmark
    public VerificationStatus invalid() {
        return engine.verifyDetailed(text, invalidHash).status();
    }

    /**
     * Applies the encoded record length limit.
     * @return false after the encoded-length check
     */
    @Benchmark
    public boolean oversized() {
        return engine.verify(binary, excessive);
    }

    /**
     * Measures default text derivation.
     * @return the synthetic output
     */
    @Benchmark
    public byte[] utf8() {
        return engine.deriveKey(text, salt, 32);
    }

    /**
     * Measures legacy text encoding and temporary key cleanup.
     * @return the synthetic key
     */
    @Benchmark
    public SecretKey latinKey() {
        return engine.deriveSecretKey(text, StandardCharsets.ISO_8859_1, salt, "AES", 32);
    }

    /**
     * Measures managed secret creation and release.
     * @return the length of the managed secret
     */
    @Benchmark
    public long secret() {
        try (var key = engine.deriveSecret(text, salt, 32)) {
            return key.length();
        }
    }
}
