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

package com.smushytaco.argonlane.password;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationResult;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.migration.RehashAssessment;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.Set;

import static com.smushytaco.argonlane.password.PasswordPolicyViolation.*;
import static org.junit.jupiter.api.Assertions.*;

/** Exercises source policy diagnostics without running a derivation for rejected inputs. */
@NullMarked
class VerificationViolationTest {
    private static final Argon2Parameters BASE = Argon2Parameters.builder().memory(MemorySize.ofKiB(64))
            .iterations(1).parallelism(1).build();

    private static PasswordHash passwordHash(Argon2Parameters parameters) {
        return PasswordHash.of(parameters, new byte[16], new byte[32]);
    }

    private static void refused(Argon2 engine, PasswordHash hash, PasswordPolicyViolation reason) {
        var encoded = hash.encode();
        var bytes = new byte[]{1};
        var chars = new char[]{'x'};
        var charset = StandardCharsets.UTF_8;
        var violation = Optional.of(reason);
        var expected = new Verification(VerificationStatus.DISALLOWED, violation);
        var assessed = new AssessedVerification(expected.status(), Optional.empty(), violation);
        assertFalse(engine.verify(bytes, hash));
        assertFalse(engine.verify(chars, charset, encoded));
        assertEquals(expected, engine.verifyDetailed(bytes, hash));
        assertEquals(expected, engine.verifyDetailed(bytes, encoded));
        assertEquals(expected, engine.verifyDetailed(chars, hash));
        assertEquals(expected, engine.verifyDetailed(chars, charset, encoded));
        assertEquals(assessed, engine.verifyAndAssess(bytes, encoded));
        assertEquals(assessed, engine.verifyAndAssess(chars, charset, hash));
        var upgrade = engine.verifyAndRehash(bytes, hash);
        assertEquals(assessed, upgrade.verification());
        assertEquals(violation, upgrade.violation());
        assertTrue(upgrade.replacement().isEmpty());
        assertEquals(upgrade, engine.verifyAndRehash(bytes, encoded));
        assertEquals(upgrade, engine.verifyAndRehash(chars, charset, encoded));
        assertEquals(upgrade, engine.verifyAndRehash(chars, hash));
        assertEquals(violation, PasswordMigration.within(engine).planRehash(hash).sourceViolation());
    }

    @Test
    void metadataRejectionsPreserveTheFirstConstraintWithoutAdmission() {
        var policy = VerificationPolicy.builder().maxMemory(MemorySize.ofMiB(1)).maxIterations(1).maxParallelism(1)
                .maxSaltLength(16).maxTagLength(32)
                .rehashPolicy(_ -> { throw new AssertionError("Unexpected assessment"); }).build();
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            var engine = Argon2.builder().runtime(runtime).parameters(BASE).verificationPolicy(policy).build();
            var before = runtime.statistics();
            refused(engine, passwordHash(BASE.toBuilder().memory(MemorySize.ofKiB(1025)).build()), MEMORY_COST);
            refused(engine, passwordHash(BASE.toBuilder().iterations(2).build()), ITERATIONS);
            refused(engine, passwordHash(BASE.toBuilder().parallelism(2).build()), PARALLELISM);
            refused(engine, passwordHash(BASE.toBuilder().algorithm(Algorithm.ARGON2I).build()), ALGORITHM);
            refused(engine, passwordHash(BASE.toBuilder().version(Version.V10).build()), VERSION);
            refused(engine, PasswordHash.of(BASE, new byte[17], new byte[32]), SALT_LENGTH);
            refused(engine, PasswordHash.of(BASE, new byte[16], new byte[33]), OUTPUT_LENGTH);
            var context = AssociatedData.of(new byte[]{1});
            refused(engine, passwordHash(BASE.toBuilder().associatedData(context).build()), ASSOCIATED_DATA);
            var stored = passwordHash(BASE);
            refused(engine, PasswordHash.parse(stored.encode().replace("$v=19", "")), MISSING_VERSION);
            var shortPolicy = policy.toBuilder().maxEncodedLength(stored.encodedLength() - 1).build();
            refused(engine.toBuilder().verificationPolicy(shortPolicy).build(), stored, ENCODED_LENGTH);
            assertEquals(before, runtime.statistics());
        }
    }

    @Test
    @SuppressWarnings("java:S5961")
    void encodedLengthPrecedesPasswordAndVersionChecksForEveryRepresentation() {
        var stored = passwordHash(BASE);
        var versionless = PasswordHash.parse(stored.encode().replace("$v=19", ""));
        var policy = VerificationPolicy.builder().maxEncodedLength(versionless.encodedLength() - 1)
                .maxPasswordSize(MemorySize.ofBytes(1)).build();
        var engine = Argon2.builder().parameters(BASE).verificationPolicy(policy).build();
        refused(engine, versionless, ENCODED_LENGTH);

        var bytes = new byte[2];
        var text = stored.encode();
        var expected = new Verification(VerificationStatus.DISALLOWED, Optional.of(ENCODED_LENGTH));
        assertEquals(expected, engine.verifyDetailed(bytes, text));
        assertEquals(expected, engine.verifyDetailed(bytes, stored));
        assertEquals(expected.violation(), engine.verifyAndAssess(bytes, stored).violation());
        assertEquals(expected.violation(), engine.verifyAndRehash(bytes, stored).violation());
        assertEquals(engine.verifyAndAssess(bytes, text), engine.verifyAndAssess(bytes, stored));
        assertEquals(engine.verifyAndRehash(bytes, text), engine.verifyAndRehash(bytes, stored));

        var chars = new char[]{'é'};
        for (var charset : new Charset[]{StandardCharsets.US_ASCII, StandardCharsets.UTF_8}) {
            assertEquals(expected, engine.verifyDetailed(chars, charset, stored));
            assertEquals(expected, engine.verifyDetailed(chars, charset, text));
            assertEquals(expected.violation(), engine.verifyAndAssess(chars, charset, stored).violation());
            assertEquals(expected.violation(), engine.verifyAndRehash(chars, charset, stored).violation());
            assertEquals(engine.verifyAndAssess(chars, charset, text), engine.verifyAndAssess(chars, charset, stored));
            assertEquals(engine.verifyAndRehash(chars, charset, text), engine.verifyAndRehash(chars, charset, stored));
        }
    }

    @Test
    void oversizedRecordsDoNotTriggerPasswordConversionOrMigration() {
        var stored = passwordHash(BASE);
        var text = stored.encode();
        var policy = VerificationPolicy.builder().maxEncodedLength(text.length() - 1).build();
        var engine = Argon2.builder().parameters(BASE).verificationPolicy(policy).build();
        var malformed = new char[]{'\ud800'};
        assertFalse(engine.verify(malformed, text));
        assertFalse(engine.verify(malformed, stored));
        assertFalse(engine.verify(malformed, StandardCharsets.US_ASCII, stored));
        assertEquals(Optional.of(ENCODED_LENGTH), engine.verifyDetailed(malformed, stored).violation());
        assertEquals(Optional.of(ENCODED_LENGTH), engine.verifyAndAssess(malformed, stored).violation());
        assertEquals(Optional.of(ENCODED_LENGTH), engine.verifyAndRehash(malformed, stored).violation());
        var migration = PasswordMigration.within(engine);
        assertEquals(MigrationResult.failed(), migration.verifyAndMigrate(malformed, text));
        assertEquals(MigrationResult.failed(), migration.verifyAndMigrate(malformed, stored));
        assertEquals(MigrationResult.failed(), migration.verifyAndMigrate(malformed, StandardCharsets.US_ASCII, stored));
    }

    /** Length preflight must validate the charset without encoding malformed input. */
    @Test
    void parsedTextRejectionsPreserveCharsetAndLengthPrecedence() {
        var stored = passwordHash(BASE);
        var policy = VerificationPolicy.builder().maxEncodedLength(stored.encodedLength() - 1).build();
        var malformed = new char[]{'\ud800'};
        var decoder = Charset.forName("ISO-2022-CN");
        for (var lock : new MemoryLock[]{MemoryLock.OFF, MemoryLock.BEST_EFFORT}) {
            try (var runtime = Argon2Runtime.builder().temporaryMemoryLock(lock).build()) {
                var reader = Argon2.builder().runtime(runtime).parameters(BASE).verificationPolicy(policy).build();
                assertThrows(IllegalArgumentException.class, () -> reader.verifyDetailed(malformed, decoder, stored));
                assertThrows(IllegalArgumentException.class, () -> reader.verifyAndAssess(malformed, decoder, stored));
                assertThrows(IllegalArgumentException.class, () -> reader.verifyAndRehash(malformed, decoder, stored));
                var charset = StandardCharsets.UTF_16LE;
                assertEquals(Optional.of(ENCODED_LENGTH), reader.verifyDetailed(malformed, charset, stored).violation());
                assertEquals(Optional.of(ENCODED_LENGTH), reader.verifyAndAssess(malformed, charset, stored).violation());
                assertEquals(Optional.of(ENCODED_LENGTH), reader.verifyAndRehash(malformed, charset, stored).violation());
                assertEquals(0, runtime.temporaryMemoryStats().successfulLocks());
                assertEquals(0, runtime.temporaryMemoryStats().failedLocks());
            }
        }
    }

    @Test
    void passwordByteCeilingAndUnrepresentableCharactersHaveDifferentOutcomes() {
        var engine = Argon2.builder().parameters(BASE)
                .verificationPolicy(VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(1)).build()).build();
        var stored = passwordHash(BASE);
        var chars = new char[]{'é'};
        var bytes = new byte[2];
        var violation = Optional.of(PASSWORD_LENGTH);
        assertEquals(violation, engine.verifyDetailed(bytes, stored).violation());
        assertEquals(violation, engine.verifyAndAssess(bytes, stored.encode()).violation());
        assertEquals(violation, engine.verifyAndRehash(bytes, stored).violation());
        assertEquals(violation, engine.verifyDetailed(chars, stored).violation());
        assertEquals(violation, engine.verifyAndAssess(chars, stored).violation());
        assertEquals(violation, engine.verifyAndRehash(chars, stored.encode()).violation());
        var unmappable = engine.verifyAndRehash(chars, StandardCharsets.US_ASCII, stored);
        assertEquals(VerificationStatus.UNMAPPABLE, unmappable.verification().status());
        assertTrue(unmappable.violation().isEmpty());
        var malformed = engine.verifyDetailed(bytes, "invalid");
        assertEquals(VerificationStatus.MALFORMED, malformed.status());
        assertTrue(malformed.violation().isEmpty());
    }

    @Test
    void missingAndUnknownKeysRemainDistinctFromPolicyRefusals() {
        var keyed = Argon2.of(BASE).withKeyring(new PepperKeyring() {
            @Override public KeyId currentKeyId() { throw new AssertionError("Unexpected write key lookup"); }
            @Override public Optional<Secret> open(KeyId id) { return Optional.empty(); }
        });
        var missing = passwordHash(BASE);
        var unknown = passwordHash(BASE.toBuilder().keyId(KeyId.of(new byte[]{1})).build());
        for (var stored : new PasswordHash[]{missing, unknown}) {
            var result = keyed.verifyAndRehash(new byte[]{1}, stored);
            assertEquals(VerificationStatus.UNKNOWN_KEY_ID, result.verification().status());
            assertTrue(result.violation().isEmpty());
        }
        assertEquals(Optional.of(MISSING_KEY_ID), PasswordMigration.within(keyed).planRehash(missing).sourceViolation());
    }

    @Test
    void diagnosticAndAssessmentMustAgreeWithStatus() {
        var refused = VerificationStatus.DISALLOWED;
        var violation = Optional.of(ITERATIONS);
        var missing = Optional.of(MISSING_KEY_ID);
        var none = Optional.<RehashAssessment>empty();
        var decision = Optional.of(new RehashAssessment(Set.of(), false, Set.of()));
        assertThrows(IllegalArgumentException.class, () -> new Verification(refused));
        assertThrows(IllegalArgumentException.class, () -> new Verification(refused, missing));
        assertThrows(IllegalArgumentException.class, () -> new AssessedVerification(refused, none));
        assertThrows(IllegalArgumentException.class, () -> new AssessedVerification(refused, decision, violation));
        for (var status : VerificationStatus.values()) {
            if (status == refused) continue;
            var assessment = status == VerificationStatus.MATCH ? decision : none;
            assertThrows(IllegalArgumentException.class, () -> new Verification(status, violation));
            assertThrows(IllegalArgumentException.class, () -> new AssessedVerification(status, assessment, violation));
        }
    }

    @Test
    void memoryCeilingHasOneExactValueWithCheckedUnitConversion() {
        var builder = VerificationPolicy.builder().maxMemory(MemorySize.ofKiB(1025));
        assertEquals(1025, builder.build().maxMemory().toKiBExact());
        assertEquals(2048, builder.maxMemory(MemorySize.ofMiB(2)).build().maxMemory().toKiBExact());
        var fractional = MemorySize.ofBytes(1025);
        assertThrows(ArithmeticException.class, () -> builder.maxMemory(fractional));
        assertEquals(2048, builder.build().maxMemory().toKiBExact());
        assertEquals(1025, builder.maxMemory(MemorySize.ofKiB(1025)).build().toBuilder().build().maxMemory().toKiBExact());
        builder.maxMemory(MemorySize.ZERO);
        assertThrows(IllegalArgumentException.class, builder::build);
    }
}
