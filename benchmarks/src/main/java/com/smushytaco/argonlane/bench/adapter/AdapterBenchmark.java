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

package com.smushytaco.argonlane.bench.adapter;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.*;
import com.smushytaco.argonlane.password.*;
import com.smushytaco.argonlane.platform.MemoryLockDiagnostics;
import com.smushytaco.argonlane.spring.ArgonLaneEncoders;
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder;
import com.smushytaco.argonlane.spring.ArgonLanePasswordMigrator;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * Measures adapter overhead with a deliberately small synthetic profile. Use the GC profiler
 * for heap allocation. Workspace setup and verification of the fixture are outside measurements.
 */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = {"-Xms256m", "-Xmx256m", "--enable-native-access=ALL-UNNAMED"})
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class AdapterBenchmark {
    /** Creates a benchmark state for JMH. */
    public AdapterBenchmark() {}

    private final Argon2 engine = Argon2.builder().parallelism(1).memory(MemorySize.ofKiB(8)).iterations(1).build();
    private final PasswordMigration migration = PasswordMigration.within(engine);
    @SuppressWarnings({"FieldMayBeFinal", "java:S2933"})
    private String input = "café";
    private final char[] chars = input.toCharArray();
    private final byte[] binary = input.getBytes(StandardCharsets.UTF_8);
    private final byte[] salt = new byte[16];
    private final byte[] output = new byte[32];
    private final String encoded = engine.hash(binary, salt);
    private final PasswordHash parsed = PasswordHash.parse(encoded);
    private final byte[] oversized = new byte[Math.toIntExact(engine.verificationPolicy().maxPasswordSize().toBytes()) + 1];
    private final ArgonLanePasswordEncoder spring = ArgonLanePasswordEncoder.of(engine);
    private final PasswordProfile profile = PasswordProfile.from(engine);
    private final ArgonLanePasswordMigrator router = ArgonLaneEncoders.delegating(spring)
            .springArgon2Aliases().acceptBareArgon2().upgradeLegacyIds(true).build();
    private final String alias = "{argon2}" + encoded;
    private final String routed = "{argonlane}" + encoded;
    private final Argon2Workspace workspace = Argon2Workspace.allocate(engine.parameters());
    private final RehashAssessment approved =
            new RehashAssessment(Set.of(RehashReason.CUSTOM_POLICY), true, Set.of(CostReduction.MEMORY));

    /** Checks the direct and routed operations against the same known password. */
    @Setup
    public void checkFixture() {
        if (rejectUpgrade().violation().orElseThrow() != PasswordPolicyViolation.PASSWORD_LENGTH
                || rejectWrite().violation().orElseThrow() != PasswordPolicyViolation.PASSWORD_LENGTH
                || rejectMigration().authenticated() || scopedText() != scopedBinary())
            throw new AssertionError("Inconsistent password bounds or scoped keys");
        if (!aliasUpgrade() || !bareUpgrade() || profileTagLength() != parsed.tagLength())
            throw new AssertionError("Unexpected migration route or normalized tag length");
        if (!verify() || !springMatch() || !routerMatch().authenticated() || !migrateBytes().authenticated()
                || !migrateText().authenticated() || automatic() || routerUpgrade() || !router.matches(input, routerEncode())
                || reserveWorkspace() != engine.parameters().workspaceSize().toBytes()
                || !assessedDeferral().wouldDowngrade() || assessedDeferral().downgraded()
                || earlyDeferral().deferralReason().orElseThrow() != MigrationDeferralReason.PEPPER_REMOVAL
                || !engine.verify(chars, springEncode())
                || !Arrays.equals(parse().tag(), derive()) || !Arrays.equals(parse().tag(), deriveSupplied())
                || derivedSecret() != output.length || copySecret() != binary.length)
            throw new AssertionError("Inconsistent adapter fixture");
    }

    /** Erases the reusable output and releases the workspace. */
    @TearDown
    public void close() {
        Arrays.fill(output, (byte) 0);
        workspace.close();
    }

    /**
     * Copies a secret into native storage and closes it.
     * @return size of a copied secret after measuring allocation and release
     */
    @Benchmark
    public long copySecret() {
        try (var secret = Secret.copyOf(binary)) { return secret.length(); }
    }

    /**
     * Derives a secret and releases its storage.
     * @return size of the derived secret
     */
    @Benchmark
    public long derivedSecret() {
        try (var secret = engine.deriveSecret(chars, salt, output.length)) { return secret.length(); }
    }

    /**
     * Derives a key into an existing array.
     * @return reused destination after ordinary character derivation
     */
    @Benchmark
    public byte[] derive() {
        engine.deriveKeyInto(chars, salt, output);
        return output;
    }

    /**
     * Derives a key using the supplied workspace.
     * @return reused destination after derivation with caller-owned scratch
     */
    @Benchmark
    public byte[] deriveSupplied() {
        engine.deriveKeyInto(chars, salt, output, workspace);
        return output;
    }

    /**
     * Parses a PHC record and decodes its fields.
     * @return parsed record including decoded salt and tag
     */
    @Benchmark
    public PasswordHash parse() { return PasswordHash.parse(encoded); }

    /**
     * Verifies the fixture against its encoded hash.
     * @return whether the encoded record matches
     */
    @Benchmark
    public boolean verify() { return engine.verify(binary, encoded); }

    /**
     * Checks eligibility for automatic upgrade.
     * @return whether automatic replacement is appropriate
     */
    @Benchmark
    public boolean automatic() { return migration.canUpgradeAutomatically(encoded); }

    /**
     * Runs migration with a character password.
     * @return outcome for an encoded record and character password
     */
    @Benchmark
    public MigrationResult migrateText() { return migration.verifyAndMigrate(chars, encoded); }

    /**
     * Runs the same migration with pre-encoded bytes.
     * @return outcome for an encoded record and binary password
     */
    @Benchmark
    public MigrationResult migrateBytes() { return migration.verifyAndMigrate(binary, encoded); }

    /**
     * Encodes a password through Spring Security.
     * @return a fresh Spring password record
     */
    @Benchmark
    public String springEncode() { return Objects.requireNonNull(spring.encode(input)); }

    /**
     * Checks a plain PHC hash through Spring Security.
     * @return whether Spring authenticated the plain PHC record
     */
    @Benchmark
    public boolean springMatch() { return spring.matches(input, encoded); }

    /**
     * Asks the router whether the current record needs upgrading.
     * @return whether the current Spring record would trigger an automatic rewrite
     */
    @Benchmark
    public boolean routerUpgrade() { return router.upgradeEncoding(routed); }

    /**
     * Checks upgrade eligibility for a registered alias.
     * @return the upgrade decision for a Spring alias routed to the same engine
     */
    @Benchmark
    public boolean aliasUpgrade() { return router.upgradeEncoding(alias); }

    /**
     * Checks upgrade eligibility without a routing prefix.
     * @return the upgrade decision for a bare PHC record
     */
    @Benchmark
    public boolean bareUpgrade() { return router.upgradeEncoding(encoded); }

    /**
     * Reads the normalized password profile.
     * @return the fixed PHC tag length of the normalized profile
     */
    @Benchmark
    public int profileTagLength() { return profile.tagLength(); }

    /**
     * Encodes through the configured Spring route.
     * @return a new record bearing the configured Spring write prefix
     */
    @Benchmark
    public String routerEncode() { return Objects.requireNonNull(router.encode(input)); }

    /**
     * Builds a deferral before comparing profiles.
     * @return an authenticated deferral before profile comparison
     */
    @Benchmark
    public MigrationResult earlyDeferral() {
        return MigrationResult.deferred(MigrationDeferralReason.PEPPER_REMOVAL);
    }

    /**
     * Builds a deferral after comparing profiles.
     * @return a deferred write whose comparison and proposed reduction both require validation
     */
    @Benchmark
    public MigrationResult assessedDeferral() {
        return new MigrationResult(MigrationStatus.DEFERRED, Optional.empty(),
                Optional.of(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE), Optional.empty(), Optional.empty(),
                approved.reductions(), false, Optional.of(approved));
    }

    /**
     * Reserves and releases a workspace.
     * @return usable bytes in one runtime reservation, including explicit release in the measurement
     */
    @Benchmark
    @SuppressWarnings("resource")
    public long reserveWorkspace() {
        try (var space = engine.runtime().allocateWorkspace(engine.parameters())) {
            return space.size().toBytes();
        }
    }

    /**
     * Exercises the binary input limit during upgrade.
     * @return the result of rejecting a binary password before copying or upgrading it
     */
    @Benchmark
    public UpgradeResult rejectUpgrade() { return engine.verifyAndRehash(oversized, parsed); }

    /**
     * Exercises the input limit during an authenticated write.
     * @return a typed refusal to write an oversized password
     */
    @Benchmark
    public PasswordWriteResult rejectWrite() { return engine.writeAfterAuthentication(oversized); }

    /**
     * Exercises the input limit during migration.
     * @return the outcome of rejecting a password before decoding its source record
     */
    @Benchmark
    public MigrationResult rejectMigration() { return migration.verifyAndMigrate(oversized, encoded); }

    /**
     * Queries the operating system's memory locking limits.
     * @return a read-only snapshot from the native memory limit query
     */
    @Benchmark
    @SuppressWarnings("resource")
    public MemoryLockDiagnostics lockDiagnostics() { return engine.runtime().memoryLockDiagnostics(); }

    /**
     * Runs scoped Kotlin key derivation with character input.
     * @return the first byte consumed by a Kotlin UTF-8 scoped derivation
     */
    @Benchmark
    public byte scopedText() { return ScopedKeys.text(engine, chars, salt); }

    /**
     * Runs scoped Kotlin key derivation with binary input.
     * @return the first byte consumed by a Kotlin binary scoped derivation
     */
    @Benchmark
    public byte scopedBinary() { return ScopedKeys.binary(engine, binary, salt); }

    /**
     * Authenticates through the current Spring route.
     * @return migration result for the current Spring route
     */
    @Benchmark
    public MigrationResult routerMatch() { return router.verifyAndMigrate(input, routed); }
}
