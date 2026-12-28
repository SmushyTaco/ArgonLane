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

package com.smushytaco.argonlane.migration;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.exception.*;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.PasswordWriteResult;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.password.VerificationStatus;
import com.smushytaco.argonlane.platform.FailureReason;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Exercises authenticated upgrades, callbacks and external writes. */
@NullMarked
class MigrationExecutionTest {
    private final Argon2 sourceEngine = MigrationFixture.newEngine();

    @Test
    void equalCostSecretChangeStillWritesAndReadOnlyLimitsAreRespected() {
        try (var oldKey = Secret.copyOf(new byte[] {1}); var newKey = Secret.copyOf(new byte[] {2})) {
            var reader = sourceEngine.withSecret(oldKey);
            var writer = sourceEngine.withSecret(newKey);
            var password = new byte[] {1, 2, 3};
            var hash = reader.hashParsed(password);
            var builder = PasswordMigration.builder().source(reader);
            assertEquals(MigrationStatus.CURRENT,
                    builder.destination(reader).build().verifyAndMigrate(password, hash).status());
            var migration = builder.destination(writer).build();
            var plan = migration.planRehash(hash).plan().orElseThrow();
            assertEquals(Set.of(RehashReason.ENGINE_CHANGE), plan.assessment().reasons());
            var replacement = migration.verifyAndMigrate(password, hash).replacement().orElseThrow();
            assertTrue(writer.verify(password, replacement));
            assertFalse(reader.verify(password, replacement));
            var shortWriter = writer.toBuilder().verificationPolicy(VerificationPolicy.builder()
                    .maxPasswordSize(MemorySize.ofBytes(2)).build()).build();
            var limited = builder.destination(shortWriter).build();
            assertFalse(limited.canUpgradeAutomatically(hash.encode()));
            assertFalse(limited.canUpgradeAutomatically(hash));
            var deferred = limited.verifyAndMigrate(password, hash);
            assertEquals(MigrationDeferralReason.PASSWORD_TOO_LONG, deferred.deferralReason().orElseThrow());
            assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, deferred.violation().orElseThrow());
        }
    }

    @Test
    void bothBinaryUpgradeOverloadsUseOnlyTheAuthenticatedSnapshot() {
        var original = new byte[] {1, 2, 3};
        var hash = sourceEngine.hashParsed(original);
        for (boolean parsed : new boolean[] {false, true}) {
            var supplied = original.clone();
            var callbacks = new AtomicInteger();
            var policy = VerificationPolicy.builder().rehashPolicy(_ -> {
                callbacks.incrementAndGet();
                supplied[0] = 9;
                return true;
            }).build();
            var writer = sourceEngine.toBuilder().verificationPolicy(policy).build();
            var result = parsed ? writer.verifyAndRehash(supplied, hash)
                    : writer.verifyAndRehash(supplied, hash.encode());
            var replacement = result.replacement().orElseThrow();
            assertEquals(1, callbacks.get());
            assertArrayEquals(new byte[] {9, 2, 3}, supplied);
            assertTrue(sourceEngine.verify(original, replacement));
            assertFalse(sourceEngine.verify(supplied, replacement));
        }
    }

    @Test
    void failedOrOversizedUpgradeLeavesCallerBytesIntact() {
        var bytes = new byte[] {1, 2, 3};
        var stored = sourceEngine.hashParsed(bytes);
        var failure = new IllegalArgumentException("callback");
        var policy = VerificationPolicy.builder().rehashPolicy(_ -> { throw failure; }).build();
        var writer = sourceEngine.toBuilder().verificationPolicy(policy).build();
        assertSame(failure, assertThrows(IllegalArgumentException.class, () -> writer.verifyAndRehash(bytes, stored)));
        var limited = writer.toBuilder().verificationPolicy(policy.toBuilder().maxPasswordSize(MemorySize.ofBytes(2)).build()).build();
        assertEquals(VerificationStatus.DISALLOWED, limited.verifyAndRehash(bytes, stored).verification().status());
        assertArrayEquals(new byte[] {1, 2, 3}, bytes);
    }

    @Test
    void unchangedCredentialsCanKeepStrongerSettingsAndResultDetailsAreImmutable() {
        var password = new byte[] {7};
        var stored = sourceEngine.toBuilder().memory(MemorySize.ofKiB(128)).build().hashParsed(password);
        var result = PasswordMigration.within(sourceEngine).verifyAndMigrate(password, stored);
        assertEquals(MigrationStatus.CURRENT, result.status());
        assertTrue(result.replacement().isEmpty());
        var reductions = EnumSet.of(CostReduction.MEMORY);
        assertEquals(reductions, result.reductions());
        assertFalse(result.downgraded());
        assertTrue(result.appliedReductions().isEmpty());
        var copy = MigrationResult.current(reductions);
        var rejected = MigrationResult.rejected(PasswordPolicyViolation.OUTPUT_LENGTH, reductions);
        var refused = MigrationResult.admissionRejected(FailureReason.BUDGET_EXCEEDED, reductions);
        assertThrows(IllegalArgumentException.class, () -> MigrationResult.deferred(MigrationDeferralReason.COST_REDUCTION));
        var replacement = Optional.<String>empty();
        var reason = Optional.<MigrationDeferralReason>empty();
        var violation = Optional.<PasswordPolicyViolation>empty();
        var admission = Optional.<FailureReason>empty();
        assertThrows(IllegalArgumentException.class, () -> new MigrationResult(
                MigrationStatus.AUTHENTICATION_FAILED, replacement, reason, violation, admission, reductions, false));
        assertThrows(IllegalArgumentException.class, () -> new MigrationResult(
                MigrationStatus.CURRENT, replacement, reason, violation, admission, reductions, true));
        assertThrows(IllegalArgumentException.class,
                () -> MigrationResult.rejected(PasswordPolicyViolation.MISSING_KEY_ID));
        reductions.clear();
        assertEquals(result.status(), copy.status());
        assertEquals(result.reductions(), copy.reductions());
        assertTrue(copy.assessment().isEmpty());
        assertFalse(result.assessment().orElseThrow().recommended());
        assertEquals(result.reductions(), result.assessment().orElseThrow().reductions());
        assertEquals(result.reductions(), rejected.reductions());
        assertEquals(result.reductions(), refused.reductions());
        assertEquals(PasswordPolicyViolation.OUTPUT_LENGTH, rejected.violation().orElseThrow());
        assertEquals(FailureReason.BUDGET_EXCEEDED, refused.admissionFailure().orElseThrow());
        var snapshot = copy.reductions();
        assertThrows(UnsupportedOperationException.class, snapshot::clear);
    }

    /** Public assessments reject declined route changes and unapproved same-engine cost reductions. */
    @Test
    void approvedMigrationReasonsRequireConsistentRecommendations() {
        var none = Set.<CostReduction>of();
        for (var reason : Set.of(RehashReason.ENGINE_CHANGE, RehashReason.ROUTE_CHANGE)) {
            var reasons = Set.of(reason);
            assertThrows(IllegalArgumentException.class, () -> new RehashAssessment(reasons, false, none));
        }
        var local = Set.of(RehashReason.ROUTE_CHANGE, RehashReason.CHARSET_CHANGE);
        var reductions = Set.of(CostReduction.MEMORY);
        assertThrows(IllegalArgumentException.class, () -> new RehashAssessment(local, true, reductions));
        var authorized = Set.of(RehashReason.ROUTE_CHANGE, RehashReason.CUSTOM_POLICY);
        var approval = new RehashAssessment(authorized, true, reductions);
        assertTrue(approval.routeChanged());
        assertEquals(MigrationIntent.ROUTE_CHANGE, approval.migrationIntent());
        assertThrows(IllegalArgumentException.class,
                () -> new RehashAssessment(authorized, true, reductions, MigrationIntent.ENGINE_CHANGE));
        var approvedWithoutRoute = Set.of(RehashReason.CUSTOM_POLICY);
        assertThrows(IllegalArgumentException.class,
                () -> new RehashAssessment(approvedWithoutRoute, true, none, MigrationIntent.ROUTE_CHANGE));
        var unapproved = Set.of(RehashReason.ROUTE_CHANGE);
        assertThrows(IllegalArgumentException.class,
                () -> new RehashAssessment(unapproved, false, none, MigrationIntent.ROUTE_CHANGE));
        var rotation = new RehashAssessment(Set.of(RehashReason.KEY_ROTATION), true, reductions);
        assertFalse(rotation.migrationRequested());
    }

    @Test
    void callbackFailuresAreNeverClassifiedAsWriteFailures() {
        var password = "test".toCharArray();
        var bytes = "test".getBytes(StandardCharsets.UTF_8);
        var stored = sourceEngine.hashParsed(password);
        var encoded = stored.encode();
        for (var failure : List.of(new ResourceLimitException(FailureReason.QUEUE_FULL),
                new AdmissionTimeoutException(), new PepperProviderException())) {
            var calls = new AtomicInteger();
            var policy = VerificationPolicy.builder().rehashPolicy(_ -> {
                calls.incrementAndGet();
                throw failure;
            }).build();
            var writer = sourceEngine.toBuilder().verificationPolicy(policy).build();
            var migration = PasswordMigration.builder().source(sourceEngine).destination(writer).build();
            assertFalse(migration.verifyAndMigrate(new byte[] {1}, stored).authenticated());
            assertEquals(0, calls.get());
            assertSame(failure, assertThrows(Argon2Exception.class, () -> migration.planRehash(stored)));
            assertSame(failure, assertThrows(Argon2Exception.class, () -> migration.canUpgradeAutomatically(encoded)));
            assertEquals(2, calls.get());
            assertSame(failure, assertThrows(Argon2Exception.class, () -> migration.canUpgradeAutomatically(stored)));
            assertEquals(3, calls.get());
            assertSame(failure, assertThrows(Argon2Exception.class, () -> migration.verifyAndMigrate(password, stored)));
            assertSame(failure, assertThrows(Argon2Exception.class, () -> migration.verifyAndMigrate(bytes, encoded)));
            assertEquals(5, calls.get());
        }
    }

    @Test
    void randomSourceFailuresCannotBecomeWriteDeferrals() {
        var password = new byte[] {1};
        var stored = sourceEngine.hashParsed(password);
        for (var failure : List.of(new ResourceLimitException(FailureReason.QUEUE_FULL),
                new AdmissionTimeoutException(), new PepperProviderException(),
                new PasswordPolicyException(PasswordPolicyViolation.SALT_LENGTH))) {
            var writer = sourceEngine.toBuilder().secureRandom(new SecureRandom() {
                @Override public void nextBytes(byte[] bytes) { throw failure; }
            }).build();
            var migration = PasswordMigration.builder().source(sourceEngine).destination(writer).build();
            assertEquals(MigrationDecision.Status.RECOMMENDED, migration.planRehash(stored).status());
            assertSame(failure, assertThrows(RuntimeException.class, () -> migration.verifyAndMigrate(password, stored)));
            assertSame(failure, assertThrows(RuntimeException.class, () -> writer.hashParsed(password)));
        }
    }

    @Test
    void callbackRefusalsInsideProtectedWritesStillPropagate() {
        var failure = new ResourceLimitException(FailureReason.BUDGET_EXCEEDED);
        var text = "test".toCharArray();
        var stored = sourceEngine.hashParsed(text);
        var binary = new byte[]{1};
        try (var runtime = Argon2Runtime.builder().temporaryMemoryLock(MemoryLock.BEST_EFFORT).build()) {
            var writer = sourceEngine.toBuilder().runtime(runtime).secureRandom(new SecureRandom() {
                @Override public void nextBytes(byte[] bytes) { throw failure; }
            }).build();
            var migration = PasswordMigration.between(sourceEngine, StandardCharsets.UTF_8, writer, StandardCharsets.UTF_16LE);
            assertSame(failure, assertThrows(ResourceLimitException.class, () -> migration.verifyAndMigrate(text, stored)));
            assertSame(failure, assertThrows(ResourceLimitException.class, () -> writer.writeAfterAuthentication(text)));
            assertSame(failure, assertThrows(ResourceLimitException.class, () -> writer.writeAfterAuthentication(binary)));
            assertEquals(0, runtime.temporaryMemoryStats().reservedMemory().toBytes());
        }
    }

    @Test
    void freshSaltFollowsInputAndWriterValidation() {
        var draws = new AtomicInteger();
        var writer = sourceEngine.toBuilder().secureRandom(new SecureRandom() {
            @Override public void nextBytes(byte[] bytes) {
                draws.incrementAndGet();
                super.nextBytes(bytes);
            }
        }).verificationPolicy(VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(1)).build()).build();
        var bytes = new byte[] {1};
        assertThrows(PasswordPolicyException.class, () -> writer.hash(new byte[2]));
        assertThrows(PasswordPolicyException.class, () -> writer.hashParsed(new char[] {'é'}));
        assertThrows(IllegalArgumentException.class, () -> writer.hash(new char[] {'\uD800'}));
        var rawOnly = writer.toBuilder().outputLength(4).build();
        assertThrows(PasswordPolicyException.class, () -> rawOnly.hash(bytes));
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var over = writer.toBuilder().runtime(runtime).memory(MemorySize.ofMiB(2)).build();
            assertThrows(ResourceLimitException.class, () -> over.hashParsed(bytes));
            assertEquals(1, runtime.statistics().rejectedOperations());
        }
        writer.hash(bytes, new byte[16]);
        assertEquals(0, draws.get());
        writer.hash(bytes);
        writer.hashParsed(new char[] {'x'});
        assertEquals(2, draws.get());
    }

    @Test
    void externalWritesUseOnePasswordSnapshotAndEnforceByteLimits() {
        var input = new byte[] {1};
        var writer = sourceEngine.toBuilder().verificationPolicy(VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(1)).build())
                .secureRandom(new SecureRandom() {
                    @Override public void nextBytes(byte[] salt) {
                        input[0] = 2;
                        super.nextBytes(salt);
                    }
                }).build();
        assertEquals(MigrationDeferralReason.PASSWORD_TOO_LONG,
                writer.writeAfterAuthentication(new char[] {'é'}).deferralReason().orElseThrow());
        assertEquals(1, input[0]);
        var replacement = writer.writeAfterAuthentication(input).replacement().orElseThrow();
        assertEquals(2, input[0]);
        assertTrue(writer.verify(new byte[] {1}, replacement));
    }

    @Test
    @SuppressWarnings("JavaReflectionMemberAccess")
    void externalWritesCannotReportAuthenticationOrExposeCredentialsInLogs() {
        var password = new byte[] {7};
        PasswordWriteResult result = sourceEngine.writeAfterAuthentication(password);
        assertTrue(result.written());
        var encoded = result.replacement().orElseThrow();
        assertTrue(sourceEngine.verify(password, encoded));
        assertTrue(result.deferralReason().isEmpty());
        assertTrue(result.violation().isEmpty());
        assertTrue(result.admissionFailure().isEmpty());
        assertFalse(result.toString().contains(encoded));
        assertThrows(NoSuchMethodException.class, () -> PasswordWriteResult.class.getMethod("authenticated"));
        assertEquals(0, PasswordWriteResult.class.getConstructors().length);

        var small = sourceEngine.toBuilder().verificationPolicy(VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(1)).build()).build();
        for (var rejected : List.of(small.writeAfterAuthentication(new byte[2]),
                small.writeAfterAuthentication(new char[] {'é'}))) {
            assertFalse(rejected.written());
            assertTrue(rejected.replacement().isEmpty());
            assertEquals(MigrationDeferralReason.PASSWORD_TOO_LONG, rejected.deferralReason().orElseThrow());
            assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, rejected.violation().orElseThrow());
            assertTrue(rejected.admissionFailure().isEmpty());
        }
        var invalid = sourceEngine.toBuilder().outputLength(8).build().writeAfterAuthentication(password);
        assertEquals(MigrationDeferralReason.DESTINATION_POLICY_REJECTED, invalid.deferralReason().orElseThrow());
        assertEquals(PasswordPolicyViolation.OUTPUT_LENGTH, invalid.violation().orElseThrow());
        var missing = sourceEngine.withKeyring(new PepperKeyring() {
            @Override public KeyId currentKeyId() { return KeyId.of(new byte[] {1}); }
            @Override public Optional<Secret> open(KeyId id) { return Optional.empty(); }
        }).writeAfterAuthentication(password);
        assertEquals(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE, missing.deferralReason().orElseThrow());
        assertTrue(missing.violation().isEmpty());
        assertTrue(missing.admissionFailure().isEmpty());
        assertTrue(missing.replacement().isEmpty());
    }
}
