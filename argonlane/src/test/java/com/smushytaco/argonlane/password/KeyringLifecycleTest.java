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
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.exception.PepperProviderException;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationDeferralReason;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.platform.FailureReason;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.security.SecureRandom;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Keeps caller lifecycle errors separate from read and write provider failures. */
@NullMarked
class KeyringLifecycleTest {
    private static final byte[] INPUT = {1};
    private static final byte[] SALT = new byte[16];
    private static final KeyId ID = KeyId.of(new byte[] {2});
    private static final Argon2 SOURCE = Argon2.builder().memory(MemorySize.ofKiB(64)).iterations(1).build();

    /** Counts provider calls and simulates a faulty provider that closes each copy too early. */
    @SuppressWarnings("java:S6665")
    private static final class ClosedKeys implements PepperKeyring {
        private int selections;
        private int opens;

        @Override public KeyId currentKeyId() {
            selections++;
            return ID;
        }

        @Override public Optional<Secret> open(KeyId id) {
            opens++;
            var key = Secret.copyOf(INPUT);
            key.close();
            return Optional.of(key);
        }
    }

    /** Length refusal must happen before callbacks, even when the two write APIs report it differently. */
    @Test
    void oversizedWritesSkipKeySelectionAndRandomness() {
        var keys = new ClosedKeys();
        var policy = VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(1)).build();
        var writer = SOURCE.toBuilder().verificationPolicy(policy).keyring(keys).secureRandom(new SecureRandom() {
            @Override public void nextBytes(byte[] bytes) { fail("Unexpected salt generation"); }
        }).build();
        var binary = new byte[]{1, 2};
        var text = new char[]{0xe9};
        var reason = PasswordPolicyViolation.PASSWORD_LENGTH;
        assertEquals(reason, assertThrows(PasswordPolicyException.class, () -> writer.hashParsed(binary)).violation());
        assertEquals(reason, assertThrows(PasswordPolicyException.class, () -> writer.hashParsed(text)).violation());
        assertEquals(reason, writer.writeAfterAuthentication(binary).violation().orElseThrow());
        assertEquals(reason, writer.writeAfterAuthentication(text).violation().orElseThrow());
        assertEquals(0, keys.selections);
        assertEquals(0, keys.opens);
    }

    /** Migration must independently enforce a destination with a tighter byte limit. */
    @Test
    void bothPlannedAndAuthenticatedReplacementsCheckDestinationLength() {
        var policy = VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(1)).build();
        var writer = SOURCE.toBuilder().verificationPolicy(policy).secureRandom(new SecureRandom() {
            @Override public void nextBytes(byte[] bytes) { fail("Unexpected salt generation"); }
        }).build();
        var input = new byte[]{1, 2};
        var stored = SOURCE.hashParsed(input);
        var migration = PasswordMigration.between(SOURCE, writer);
        var plan = migration.planRehash(stored, PasswordEncoding.binary()).plan().orElseThrow();
        var refusal = assertThrows(PasswordPolicyException.class, () -> plan.hashAfterApproval(input));
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, refusal.violation());
        var result = migration.verifyAndMigrate(input, stored);
        assertTrue(result.authenticated());
        assertEquals(MigrationDeferralReason.PASSWORD_TOO_LONG, result.deferralReason().orElseThrow());
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, result.violation().orElseThrow());
        assertTrue(result.replacement().isEmpty());
    }

    @Test
    void closedRuntimePrecedesEveryWriteKeySelection() {
        var selections = new AtomicInteger();
        var offline = new PepperKeyring() {
            @Override public KeyId currentKeyId() {
                selections.incrementAndGet();
                throw new IllegalStateException("Provider unavailable");
            }

            @Override public Optional<Secret> open(KeyId id) {
                return fail("Closed runtime opened a key");
            }
        };
        Argon2 writer;
        try (var runtime = Argon2Runtime.builder().build()) {
            writer = SOURCE.toBuilder().runtime(runtime).keyring(offline).build();
        }
        var stored = SOURCE.hashParsed(INPUT);
        var migration = PasswordMigration.builder().source(SOURCE).destination(writer).build();
        var calls = List.<Executable>of(
                () -> writer.hash(INPUT),
                () -> writer.hash(INPUT, SALT),
                () -> writer.hashCustom(INPUT, SALT, SOURCE.parameters()),
                writer::validatePasswordHashing,
                () -> writer.writeAfterAuthentication(INPUT),
                () -> writer.assessRehash(stored),
                () -> writer.assessRehash(stored, Version.V13),
                () -> migration.planRehash(stored),
                () -> migration.verifyAndMigrate(INPUT, stored));
        for (var call : calls) assertThrows(IllegalStateException.class, call);
        assertEquals(0, selections.get());
        assertFalse(migration.verifyAndMigrate(new byte[] {9}, stored).authenticated());
    }

    @Test
    void runtimeClosedDuringSaltGenerationPreventsOpeningTheSelectedKey() {
        var keys = new ClosedKeys();
        try (var runtime = Argon2Runtime.builder().build()) {
            var writer = SOURCE.toBuilder().runtime(runtime).keyring(keys).secureRandom(new SecureRandom() {
                @Override public void nextBytes(byte[] bytes) { runtime.close(); }
            }).build();
            assertThrows(IllegalStateException.class, () -> writer.hash(INPUT));
            assertEquals(1, keys.selections);
            assertEquals(0, keys.opens);
        }
    }

    @Test
    void closedReadKeyIsAProviderFailureWithoutRetryOrWriteSelection() {
        var keys = new ClosedKeys();
        var reader = SOURCE.withKeyring(keys);
        var migration = PasswordMigration.builder().source(reader).destination(SOURCE).build();
        var stored = SOURCE.toBuilder().keyId(ID).build().hashParsed(INPUT);
        var calls = List.<Executable>of(
                () -> reader.verify(INPUT, stored),
                () -> reader.verifyDetailed(INPUT, stored),
                () -> reader.verifyAndRehash(INPUT, stored),
                () -> migration.verifyAndMigrate(INPUT, stored));
        for (var call : calls) {
            var failure = assertThrows(PepperProviderException.class, call);
            assertEquals(FailureReason.KEY_PROVIDER, failure.reason());
            assertNull(failure.getCause());
        }
        assertEquals(0, keys.selections);
        assertEquals(calls.size(), keys.opens);
    }

    @Test
    void closedWriteKeyDefersOnlyAuthenticatedReplacements() {
        var keys = new ClosedKeys();
        var writer = SOURCE.withKeyring(keys);
        var stored = SOURCE.hashParsed(INPUT);
        var migration = PasswordMigration.builder().source(SOURCE).destination(writer).build();
        assertThrows(PepperProviderException.class, () -> writer.hash(INPUT, SALT));
        var write = writer.writeAfterAuthentication(INPUT);
        assertEquals(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE, write.deferralReason().orElseThrow());
        assertTrue(write.replacement().isEmpty());
        var result = migration.verifyAndMigrate(INPUT, stored);
        assertTrue(result.authenticated());
        assertEquals(MigrationStatus.DEFERRED, result.status());
        assertEquals(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE, result.deferralReason().orElseThrow());
        assertTrue(result.replacement().isEmpty());
        assertFalse(migration.verifyAndMigrate(new byte[] {9}, stored).authenticated());
        assertEquals(3, keys.selections);
        assertEquals(3, keys.opens);
    }
}
