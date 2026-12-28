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
import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.internal.Phc;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationResult;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.migration.PasswordMigration;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

/** Exercises shared PHC and derivation rules through independent public entry points. */
@NullMarked
class PasswordRulesTest {
    /** The encoded record ceiling precedes parsing and encoding, including for upgrade and assessment. */
    @Test
    @SuppressWarnings("java:S5961")
    void verificationOverloadsAgreeOnInvalidRecords() {
        var policy = VerificationPolicy.builder().maxEncodedLength(10).build();
        var engine = Argon2.builder().verificationPolicy(policy).build();
        byte[] bytes = {1};
        char[] chars = {(char) 0xd800};
        for (var encoded : new String[]{"1234567890", "12345678901"}) {
            var expected = encoded.length() == 10 ? VerificationStatus.MALFORMED : VerificationStatus.DISALLOWED;
            var result = engine.verifyDetailed(bytes, encoded);
            assertEquals(expected, result.status());
            assertEquals(expected == VerificationStatus.DISALLOWED ? PasswordPolicyViolation.ENCODED_LENGTH : null,
                    result.violation().orElse(null));
            assertEquals(result, engine.verifyDetailed(chars, encoded));
            assertEquals(result, engine.verifyDetailed(chars, StandardCharsets.US_ASCII, encoded));
            var migration = PasswordMigration.within(engine);
            assertFalse(migration.canUpgradeAutomatically(encoded));
            assertEquals(MigrationResult.failed(), migration.verifyAndMigrate(bytes, encoded));
            assertEquals(MigrationResult.failed(), migration.verifyAndMigrate(chars, encoded));
            assertFalse(engine.verify(bytes, encoded));
            assertFalse(engine.verify(chars, encoded));
            assertFalse(engine.verify(chars, StandardCharsets.US_ASCII, encoded));
            var assessed = engine.verifyAndAssess(bytes, encoded);
            assertEquals(result.status(), assessed.status());
            assertEquals(result.violation(), assessed.violation());
            assertEquals(assessed, engine.verifyAndAssess(chars, encoded));
            assertEquals(assessed, engine.verifyAndAssess(chars, StandardCharsets.US_ASCII, encoded));
            assertEquals(assessed, engine.verifyAndRehash(bytes, encoded).verification());
            assertEquals(assessed, engine.verifyAndRehash(chars, encoded).verification());
            assertEquals(assessed, engine.verifyAndRehash(chars, StandardCharsets.US_ASCII, encoded).verification());
        }
    }

    /** Callback exceptions after successful parsing must never be mistaken for malformed PHC text. */
    @Test
    void encodedVerificationPreservesCallbackFailures() {
        var failure = new IllegalArgumentException("policy callback");
        var policy = VerificationPolicy.builder().rehashPolicy(_ -> { throw failure; }).build();
        var engine = Argon2.builder().memory(MemorySize.ofKiB(32)).iterations(1).verificationPolicy(policy).build();
        var chars = new char[]{'a'};
        var bytes = new byte[]{'a'};
        var encoded = engine.hash(bytes);
        var migration = PasswordMigration.within(engine);
        assertSame(failure, assertThrows(IllegalArgumentException.class, () -> migration.canUpgradeAutomatically(encoded)));
        assertSame(failure, assertThrows(IllegalArgumentException.class, () -> migration.verifyAndMigrate(bytes, encoded)));
        assertSame(failure, assertThrows(IllegalArgumentException.class, () -> migration.verifyAndMigrate(chars, encoded)));
        assertTrue(engine.verify(chars, encoded));
        assertTrue(engine.verify(bytes, encoded));
        assertSame(failure, assertThrows(IllegalArgumentException.class, () -> engine.verifyAndAssess(bytes, encoded)));
        assertSame(failure, assertThrows(IllegalArgumentException.class, () -> engine.verifyAndAssess(chars, encoded)));
        assertSame(failure, assertThrows(IllegalArgumentException.class, () -> engine.verifyAndRehash(bytes, encoded)));
        assertSame(failure, assertThrows(IllegalArgumentException.class, () -> engine.verifyAndRehash(chars, encoded)));
    }

    /** Source ceilings apply before a migration to a more permissive writer. */
    @Test
    void recordLimitIncludesTheExactBoundary() {
        var writer = Argon2.builder().memory(MemorySize.ofKiB(32)).iterations(1).build();
        var bytes = new byte[]{'x'};
        var chars = new char[]{'x'};
        var text = writer.hash(bytes);
        var hash = PasswordHash.parse(text);
        for (int bound : new int[]{text.length() - 1, text.length()}) {
            var policy = VerificationPolicy.builder().maxEncodedLength(bound).build();
            var reader = writer.toBuilder().verificationPolicy(policy).build();
            var migration = PasswordMigration.between(reader, writer);
            boolean fits = bound == text.length();
            assertEquals(fits, reader.verify(bytes, text));
            assertEquals(fits, migration.canUpgradeAutomatically(text));
            assertEquals(fits, migration.canUpgradeAutomatically(hash));
            assertEquals(fits, migration.verifyAndMigrate(bytes, text).authenticated());
            assertEquals(fits, migration.verifyAndMigrate(chars, text).authenticated());
        }
    }

    /** Each unpadded Base64 remainder accepts its exact decoded size and rejects one byte more. */
    @Test
    void base64LimitsCoverEveryRemainder() {
        for (int limit = 0; limit <= Argon2Limits.MAX_PHC_OUTPUT_LENGTH; limit++) {
            int maximum = limit;
            var input = new byte[maximum];
            var codec = Base64.getEncoder().withoutPadding();
            var excessive = codec.encodeToString(new byte[maximum + 1]);
            assertArrayEquals(input, Phc.decode(codec.encodeToString(input), maximum));
            assertThrows(IllegalArgumentException.class, () -> Phc.decode(excessive, maximum));
        }
    }

    /** A supplied workspace changes ownership only. Both paths check overlap before encoding. */
    @Test
    void characterDerivationUsesTheSameChecksAndDestinationRange() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(32)).iterations(1).build();
        var chars = new char[]{'a', (char) 233};
        var salt = new byte[16];
        var charset = StandardCharsets.ISO_8859_1;
        var expected = engine.deriveKey(new byte[]{'a', (byte) 233}, salt, 32);
        var target = new byte[34];
        var out = MemorySegment.ofArray(target).asSlice(1, 32);
        var overlap = MemorySegment.ofArray(salt);
        try (var workspace = Argon2Workspace.allocate(engine.parameters())) {
            for (boolean supplied : new boolean[]{false, true}) {
                Arrays.fill(target, (byte) 7);
                if (supplied) engine.deriveKeyInto(chars, charset, salt, out, workspace);
                else engine.deriveKeyInto(chars, charset, salt, out);
                assertArrayEquals(expected, Arrays.copyOfRange(target, 1, 33));
                assertEquals(7, target[0]);
                assertEquals(7, target[33]);
            }
            var invalid = new char[]{(char) 0xd800};
            assertThrows(IllegalArgumentException.class, () -> engine.deriveKeyInto(invalid, charset, salt, overlap));
            assertThrows(IllegalArgumentException.class, () -> engine.deriveKeyInto(invalid, charset, salt, overlap, workspace));
            assertThrows(MalformedPasswordException.class, () -> engine.deriveKeyInto(invalid, charset, salt, out, workspace));
            assertFalse(workspace.isClosed());
            assertArrayEquals(expected, Arrays.copyOfRange(target, 1, 33));
        }
    }

    /** Format bounds agree while a stricter application limit still has its own failure. */
    @Test
    void formatBoundsAndPolicyRemainDistinct() {
        var params = Argon2Parameters.builder().build();
        for (int salt : new int[]{7, 8, 48, 49}) {
            for (int tag : new int[]{9, 10, 64, 65}) {
                var fixed = params.toBuilder().outputLength(tag).build();
                var saltBytes = new byte[salt];
                var tagBytes = new byte[tag];
                if (salt >= 8 && salt <= 48 && tag >= 10 && tag <= 64) {
                    var parsed = PasswordHash.of(fixed, saltBytes, tagBytes);
                    assertEquals(new PasswordProfile(fixed, salt), PasswordProfile.from(PasswordHash.parse(parsed.encode())));
                } else {
                    assertThrows(IllegalArgumentException.class, () -> PasswordHash.of(fixed, saltBytes, tagBytes));
                    var error = assertThrows(PasswordPolicyException.class, () -> new PasswordProfile(fixed, salt));
                    assertEquals(salt < 8 || salt > 48 ? PasswordPolicyViolation.SALT_LENGTH
                            : PasswordPolicyViolation.OUTPUT_LENGTH, error.violation());
                }
            }
        }
        var huge = params.toBuilder().outputLength(Argon2Limits.MAX_OUTPUT_LENGTH).build();
        assertThrows(PasswordPolicyException.class, () -> new PasswordProfile(huge, 16));
        var policy = VerificationPolicy.builder().maxTagLength(16).build();
        var engine = Argon2.builder().verificationPolicy(policy).build();
        assertEquals(32L, PasswordProfile.from(engine).parameters().outputLength().orElseThrow());
        assertTrue(engine.parameters().outputLength().isEmpty());
        var refusal = assertThrows(PasswordPolicyException.class, engine::validatePasswordHashing);
        assertEquals(PasswordPolicyViolation.OUTPUT_LENGTH, refusal.violation());
    }

    /** Metadata uses the same unpadded alphabet and preserves defensive copying. */
    @Test
    void metadataEncodingIsCanonical() {
        byte[] input = {(byte) 0xfb, (byte) 0xff};
        var id = KeyId.of(input);
        var context = AssociatedData.of(input);
        input[0] = 0;
        assertEquals("+/8", id.base64());
        assertEquals("+/8", context.base64());
        assertEquals(id, KeyId.fromBase64(id.base64()));
        assertEquals(context, AssociatedData.fromBase64(context.base64()));
    }

    /** Only an authenticated record may use the configured fallback to plan its replacement. */
    @Test
    void versionlessMigrationUsesTheSourceRevision() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(32)).iterations(1).build();
        var input = new byte[]{1};
        var versionless = engine.hash(input).replace("$v=19", "");
        var stored = PasswordHash.parse(versionless);
        assertFalse(stored.hasExplicitVersion());
        assertFalse(PasswordMigration.within(engine).verifyAndMigrate(input, stored).authenticated());
        var reader = engine.toBuilder().verificationPolicy(VerificationPolicy.builder().versionlessAs(Version.V13).build()).build();
        var migrated = PasswordMigration.between(reader, engine).verifyAndMigrate(input, stored);
        assertEquals(MigrationStatus.MIGRATED, migrated.status());
        assertTrue(engine.verify(input, migrated.replacement().orElseThrow()));
        assertFalse(PasswordMigration.within(reader).verifyAndMigrate(new byte[]{2}, stored).authenticated());
    }

    /** Both forms of rejection expose the same typed deferral. */
    @Test
    void rejectionReasonsAgree() {
        var policy = VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(1)).maxTagLength(16).build();
        var engine = Argon2.builder().verificationPolicy(policy).build();
        for (int length : new int[]{1, 2}) {
            var result = engine.writeAfterAuthentication(new byte[length]);
            var expected = length == 1 ? PasswordPolicyViolation.OUTPUT_LENGTH : PasswordPolicyViolation.PASSWORD_LENGTH;
            assertEquals(expected, result.violation().orElseThrow());
            assertEquals(MigrationResult.rejected(expected).deferralReason(), result.deferralReason());
        }
    }

    /** Exercise heap and native storage including an encoder with final shift bytes. */
    @Test
    @SuppressWarnings("EmptyTryBlock")
    void encodedDerivationAndCleanupAgree() {
        char[] text = "abcあ".toCharArray();
        byte[] salt = new byte[16];
        for (var lock : new MemoryLock[]{MemoryLock.OFF, MemoryLock.BEST_EFFORT}) {
            try (var runtime = Argon2Runtime.builder().workerThreads(1)
                    .temporaryMemoryLock(lock).derivedKeyMemoryLock(lock).build()) {
                var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(32)).iterations(1).build();
                assertArrayEquals(engine.deriveKey(text, StandardCharsets.UTF_8, salt, 16), engine.deriveKey(text, salt, 16));
                for (var charset : new Charset[]{StandardCharsets.UTF_8, Charset.forName("ISO-2022-JP")}) {
                    var bytes = new String(text).getBytes(charset);
                    var expected = engine.deriveKey(bytes, salt, 16);
                    assertArrayEquals(expected, engine.deriveSecretKey(bytes, salt, "AES", 16).getEncoded());
                    assertArrayEquals(expected, engine.deriveSecretKey(text, charset, salt, "AES", 16).getEncoded());
                    try (var fromText = engine.deriveSecret(text, charset, salt, 16);
                         var fromBytes = engine.deriveSecret(bytes, salt, 16)) {
                        var copy = new byte[16];
                        fromText.copyTo(MemorySegment.ofArray(copy));
                        assertArrayEquals(expected, copy);
                        fromBytes.copyTo(MemorySegment.ofArray(copy));
                        assertArrayEquals(expected, copy);
                    }
                }
                assertThrows(MalformedPasswordException.class, () -> {
                    try (var _ = engine.deriveSecret(text, StandardCharsets.US_ASCII, salt, 16)) {
                        // Close any unexpectedly returned secret.
                    }
                });
                assertTrue(runtime.temporaryMemoryStats().reservedMemory().isZero());
                assertTrue(runtime.derivedKeyMemoryStats().reservedMemory().isZero());
            }
        }
    }
}
