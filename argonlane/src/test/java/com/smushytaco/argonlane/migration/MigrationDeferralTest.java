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
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.platform.FailureReason;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Checks deferred writes, interruptions and diagnostic consistency. */
@NullMarked
class MigrationDeferralTest {
    private final Argon2 sourceEngine = MigrationFixture.newEngine();

    @Test
    void vetoPreservesEveryRequestedCombinationWithoutApprovingIt() {
        var input = "test".toCharArray();
        var hash = sourceEngine.hashParsed(input);
        var seen = new ArrayList<MigrationIntent>();
        var writer = sourceEngine.toBuilder().verificationPolicy(VerificationPolicy.builder().rehashPolicy(context -> {
            seen.add(context.migrationIntent());
            return false;
        }).build()).build();
        for (var intent : MigrationIntent.values()) {
            for (boolean convert : new boolean[] {false, true}) {
                var migration = PasswordMigration.builder().source(intent.engineChangeRequested() ? sourceEngine : writer)
                        .destination(writer).routeChanged(intent.routeChangeRequested())
                        .sourceCharset(convert ? StandardCharsets.ISO_8859_1 : StandardCharsets.UTF_8).build();
                seen.clear();
                var decision = migration.planRehash(hash);
                var result = migration.verifyAndMigrate(input, hash);
                assertEquals(List.of(intent, intent), seen);
                var comparison = decision.assessment().orElseThrow();
                assertEquals(comparison, result.assessment().orElseThrow());
                assertEquals(intent, comparison.migrationIntent());
                assertEquals(convert, comparison.charsetChanged());
                assertFalse(comparison.engineChanged());
                assertFalse(comparison.routeChanged());
                assertFalse(comparison.recommended());
                boolean requested = intent != MigrationIntent.NONE || convert;
                assertEquals(requested, comparison.migrationRequested());
                assertEquals(requested ? MigrationStatus.DEFERRED : MigrationStatus.CURRENT, result.status());
                assertEquals(requested ? Optional.of(MigrationDeferralReason.POLICY_DECLINED) : Optional.empty(),
                        result.deferralReason());
                assertEquals(result.deferralReason(), decision.deferralReason());
                assertTrue(result.replacement().isEmpty());
            }
        }
    }

    /** Every post-comparison reason can describe at least one approved or declined comparison. */
    @Test
    void onlyEarlyDeferralsRejectBothKindsOfComparison() {
        var reduced = Set.of(CostReduction.MEMORY);
        var approved = new RehashAssessment(Set.of(RehashReason.CUSTOM_POLICY, RehashReason.CHARSET_CHANGE),
                true, reduced);
        var declined = new RehashAssessment(Set.of(RehashReason.CHARSET_CHANGE), false, reduced);
        var early = EnumSet.noneOf(MigrationDeferralReason.class);
        for (var reason : MigrationDeferralReason.values()) {
            if (!reason.acceptsAssessment(approved) && !reason.acceptsAssessment(declined)) early.add(reason);
        }
        assertEquals(EnumSet.of(MigrationDeferralReason.INVALID_TEXT, MigrationDeferralReason.PEPPER_REMOVAL,
                MigrationDeferralReason.ASSOCIATED_DATA_CHANGE), early);
    }

    @Test
    void earlyDeferralSummariesCannotReportReductions() {
        var reduced = Set.of(CostReduction.MEMORY);
        for (var reason : Set.of(MigrationDeferralReason.INVALID_TEXT, MigrationDeferralReason.PEPPER_REMOVAL,
                MigrationDeferralReason.ASSOCIATED_DATA_CHANGE)) {
            assertThrows(IllegalArgumentException.class, () -> MigrationResult.deferred(reason, reduced), reason.name());
            assertFalse(MigrationResult.deferred(reason).wouldDowngrade());
        }
        var late = MigrationResult.deferred(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE, reduced);
        assertTrue(late.wouldDowngrade());
        assertTrue(late.appliedReductions().isEmpty());
    }

    @Test
    void deferralsDistinguishVetoesFromFailedWrites() {
        var none = Set.<CostReduction>of();
        var reduced = Set.of(CostReduction.MEMORY);
        var approved = new RehashAssessment(Set.of(RehashReason.CUSTOM_POLICY), true, reduced);
        var declined = new RehashAssessment(Set.of(), false, reduced, MigrationIntent.ENGINE_CHANGE);
        var encoding = new RehashAssessment(Set.of(RehashReason.CHARSET_CHANGE), true, none);
        var absent = Optional.<String>empty();
        var noViolation = Optional.<PasswordPolicyViolation>empty();
        var noAdmission = Optional.<FailureReason>empty();
        var comparison = Optional.of(approved);
        for (var reason : Set.of(MigrationDeferralReason.POLICY_DECLINED, MigrationDeferralReason.COST_REDUCTION)) {
            var refusal = Optional.of(reason);
            assertTrue(reason.acceptsAssessment(declined));
            assertThrows(IllegalArgumentException.class, () -> new MigrationResult(MigrationStatus.DEFERRED,
                    absent, refusal, noViolation, noAdmission, reduced, false, comparison));
        }
        for (var reason : Set.of(MigrationDeferralReason.PEPPER_REMOVAL, MigrationDeferralReason.INVALID_TEXT,
                MigrationDeferralReason.ASSOCIATED_DATA_CHANGE)) {
            assertFalse(reason.acceptsAssessment(declined));
            assertFalse(reason.acceptsAssessment(approved));
        }
        for (var reason : Set.of(MigrationDeferralReason.PASSWORD_TOO_LONG, MigrationDeferralReason.ADMISSION_REJECTED,
                MigrationDeferralReason.WRITE_KEY_UNAVAILABLE, MigrationDeferralReason.DESTINATION_POLICY_REJECTED)) {
            assertTrue(reason.acceptsAssessment(approved));
            assertFalse(reason.acceptsAssessment(declined));
        }
        assertTrue(MigrationDeferralReason.DESTINATION_ENCODING_UNSUPPORTED.acceptsAssessment(encoding));
        assertFalse(MigrationDeferralReason.DESTINATION_ENCODING_UNSUPPORTED.acceptsAssessment(approved));
        var missingKey = Optional.of(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE);
        var veto = Optional.of(declined);
        assertThrows(IllegalArgumentException.class, () -> new MigrationResult(MigrationStatus.DEFERRED,
                absent, missingKey, noViolation, noAdmission, reduced, false, veto));
        var noReason = Optional.<MigrationDeferralReason>empty();
        assertThrows(IllegalArgumentException.class, () -> new MigrationResult(MigrationStatus.CURRENT,
                absent, noReason, noViolation, noAdmission, reduced, false, veto));
        var late = new MigrationResult(MigrationStatus.DEFERRED, absent, missingKey,
                noViolation, noAdmission, reduced, false, comparison);
        assertSame(approved, late.assessment().orElseThrow());
    }

    @Test
    @SuppressWarnings("ResultOfMethodCallIgnored")
    void interruptedAfterVerificationPreservesTheLoginAndInterruptFlag() {
        var password = new byte[] {1};
        var stored = sourceEngine.hashParsed(password);
        var rule = VerificationPolicy.builder().rehashPolicy(_ -> {
            Thread.currentThread().interrupt();
            return true;
        }).build();
        var writer = sourceEngine.toBuilder().verificationPolicy(rule).build();
        var migration = PasswordMigration.builder().source(sourceEngine).destination(writer).build();
        try {
            var result = migration.verifyAndMigrate(password, stored);
            assertTrue(result.authenticated());
            assertEquals(FailureReason.INTERRUPTED, result.admissionFailure().orElseThrow());
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void admissionDetailsCannotBeMissingMisclassifiedOrUnrelated() {
        assertThrows(IllegalArgumentException.class,
                () -> MigrationResult.deferred(MigrationDeferralReason.ADMISSION_REJECTED));
        assertThrows(IllegalArgumentException.class,
                () -> MigrationResult.admissionRejected(FailureReason.WORKER_FAILURE));
        var noReplacement = Optional.<String>empty();
        var policy = Optional.of(MigrationDeferralReason.POLICY_DECLINED);
        var noViolation = Optional.<PasswordPolicyViolation>empty();
        var cause = Optional.of(FailureReason.TIMEOUT);
        Set<CostReduction> none = Set.of();
        assertThrows(IllegalArgumentException.class, () -> new MigrationResult(
                MigrationStatus.DEFERRED, noReplacement, policy, noViolation, cause, none, false));
    }

    @Test
    void unavailableWriteKeyDefersAtSelectionOrOpening() {
        var password = new byte[] {1};
        var stored = sourceEngine.hashParsed(password);
        var selections = new AtomicInteger();
        var opens = new AtomicInteger();
        var keys = new PepperKeyring() {
            boolean offline = true;

            @Override public KeyId currentKeyId() {
                selections.incrementAndGet();
                if (offline) throw new IllegalStateException("No current ID");
                return KeyId.of(new byte[] {7});
            }

            @Override public Optional<Secret> open(KeyId id) {
                opens.incrementAndGet();
                return Optional.empty();
            }
        };
        var writer = sourceEngine.toBuilder().keyring(keys).build();
        var migration = PasswordMigration.builder().source(sourceEngine).destination(writer).build();
        var unavailable = migration.planRehash(stored);
        assertEquals(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE, unavailable.deferralReason().orElseThrow());
        assertTrue(unavailable.assessment().isEmpty());
        assertFalse(migration.canUpgradeAutomatically(stored.encode()));
        assertEquals(2, selections.get());
        assertFalse(migration.canUpgradeAutomatically(stored));
        assertEquals(3, selections.get());
        assertEquals(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE,
                migration.verifyAndMigrate(password, stored).deferralReason().orElseThrow());
        assertEquals(4, selections.get());
        assertEquals(0, opens.get());

        keys.offline = false;
        assertEquals(MigrationDecision.Status.RECOMMENDED, migration.planRehash(stored).status());
        assertEquals(0, opens.get());
        var result = migration.verifyAndMigrate(password, stored);
        assertTrue(result.authenticated());
        assertEquals(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE, result.deferralReason().orElseThrow());
        assertEquals(6, selections.get());
        assertEquals(1, opens.get());
    }
}
