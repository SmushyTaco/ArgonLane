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
import com.smushytaco.argonlane.config.Algorithm;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.platform.FailureReason;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.EnumSet;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Checks proposed and applied cost reductions for profile changes. */
@NullMarked
class MigrationCostTest {
    private final Argon2 sourceEngine = MigrationFixture.newEngine();

    @Test
    @SuppressWarnings("java:S5961")
    void reductionsFollowTheEffectiveRevisionThroughDeferralAndApproval() {
        var reader = sourceEngine.toBuilder().memory(MemorySize.ofKiB(128)).iterations(3).saltLength(24).outputLength(48)
                .verificationPolicy(VerificationPolicy.builder().versionlessAs(Version.V13).build()).build();
        var password = new byte[] {7};
        var hash = PasswordHash.parse(reader.hash(password).replace("$v=19", ""));
        var writer = sourceEngine.toBuilder().version(Version.V10).build();
        var expected = EnumSet.allOf(CostReduction.class);
        var migration = PasswordMigration.between(reader, writer);
        var refusal = migration.planRehash(hash);
        var deferred = migration.verifyAndMigrate(password, hash);
        assertEquals(MigrationDeferralReason.COST_REDUCTION, deferred.deferralReason().orElseThrow());
        assertEquals(expected, deferred.reductions());
        assertTrue(deferred.wouldDowngrade());
        assertFalse(deferred.downgraded());
        assertFalse(deferred.retainedProfile());
        assertTrue(deferred.appliedReductions().isEmpty());
        var failed = migration.verifyAndMigrate(new byte[] {8}, hash);
        assertEquals(MigrationStatus.AUTHENTICATION_FAILED, failed.status());
        assertTrue(failed.reductions().isEmpty());
        assertFalse(failed.wouldDowngrade());
        assertEquals(MigrationDeferralReason.COST_REDUCTION, refusal.deferralReason().orElseThrow());
        assertTrue(refusal.plan().isEmpty());
        assertTrue(failed.assessment().isEmpty());
        assertEquals(refusal.assessment(), deferred.assessment());
        var comparison = deferred.assessment().orElseThrow();
        assertFalse(comparison.engineChanged());
        assertEquals(expected, comparison.reductions());
        assertTrue(refusal.wouldDowngrade());
        assertEquals(expected, refusal.reductions());
        var reductions = refusal.reductions();
        assertThrows(UnsupportedOperationException.class, reductions::clear);

        var permitted = PasswordMigration.builder().source(reader).destination(writer)
                .policy(MigrationPolicy.builder().allowCrossEngineCostReduction(true).build()).build();
        var approved = permitted.planRehash(hash);
        assertEquals(MigrationDecision.Status.RECOMMENDED, approved.status());
        assertEquals(expected, approved.reductions());
        assertEquals(expected, approved.plan().orElseThrow().assessment().reductions());
        var migrated = permitted.verifyAndMigrate(password, hash);
        assertEquals(MigrationStatus.MIGRATED, migrated.status());
        assertTrue(migrated.wouldDowngrade());
        assertEquals(expected, migrated.reductions());
        assertEquals(expected, migrated.appliedReductions());
        assertTrue(migrated.downgraded());
        assertFalse(migrated.retainedProfile());

        var veto = VerificationPolicy.builder().rehashPolicy(context -> {
            assertEquals(expected, context.reductions());
            assertTrue(context.wouldDowngrade());
            return false;
        }).build();
        var custom = writer.toBuilder().verificationPolicy(veto).build();
        var declined = PasswordMigration.between(reader, custom).planRehash(hash);
        assertEquals(MigrationDeferralReason.POLICY_DECLINED, declined.deferralReason().orElseThrow());
        assertEquals(expected, declined.reductions());
        var unreadable = PasswordMigration.between(sourceEngine, custom).planRehash(hash);
        assertEquals(MigrationDecision.Status.SOURCE_DISALLOWED, unreadable.status());
        assertTrue(unreadable.reductions().isEmpty());
    }

    @Test
    void contextDerivesMixedChangesAndRequiresAValidKeyForRotation() {
        var stored = sourceEngine.toBuilder().keyId(KeyId.of(new byte[] {1})).build().hashParsed(new byte[] {1});
        var source = stored.parameters();
        var target = source.toBuilder().keyId(KeyId.of(new byte[] {2})).iterations(3).memory(MemorySize.ofKiB(32))
                .outputLength(16).algorithm(Algorithm.ARGON2I).version(Version.V10).build();
        var context = new RehashContext(stored, source, target, 24, false, MigrationIntent.ROUTE_CHANGE);
        var reasons = context.reasons();
        assertEquals(Set.of(RehashReason.ALGORITHM, RehashReason.VERSION, RehashReason.ITERATIONS,
                RehashReason.SALT_LENGTH), reasons);
        assertThrows(UnsupportedOperationException.class, reasons::clear);
        assertEquals(Set.of(CostReduction.MEMORY, CostReduction.VERSION, CostReduction.OUTPUT_LENGTH),
                context.reductions());
        var rotation = new RehashContext(stored, source, target, 24, true, MigrationIntent.ROUTE_CHANGE);
        assertTrue(rotation.reasons().contains(RehashReason.KEY_ROTATION));
        assertEquals(context.reductions(), rotation.reductions());
        var emptyKey = sourceEngine.parameters();
        assertThrows(IllegalArgumentException.class,
                () -> new RehashContext(stored, source, emptyKey, 24, true, MigrationIntent.NONE));
        assertThrows(IllegalArgumentException.class,
                () -> new RehashContext(stored, source, source, 24, true, MigrationIntent.NONE));
    }

    @Test
    void reductionsAreDefensivelyCopiedAndIgnoreLaneCount() {
        var mutable = EnumSet.of(CostReduction.MEMORY);
        var assessment = new RehashAssessment(Set.of(), false, mutable);
        var increase = Set.of(RehashReason.MEMORY);
        assertThrows(IllegalArgumentException.class, () -> new RehashAssessment(increase, false, mutable));
        mutable.clear();
        assertTrue(assessment.wouldDowngrade());
        assertEquals(Set.of(CostReduction.MEMORY), assessment.reductions());
        var stored = sourceEngine.hashParsed(new byte[] {1});
        var other = sourceEngine.toBuilder().parallelism(1).build();
        var plan = PasswordMigration.between(sourceEngine, other).planRehash(stored);
        assertTrue(plan.reductions().isEmpty());
        assertFalse(plan.wouldDowngrade());
    }

    /** A rotation recommendation alone cannot authorize applying a lower target. */
    @Test
    void completedRotationsMustAccountForEveryProposedReduction() {
        var replacement = Optional.of("replacement");
        var noReason = Optional.<MigrationDeferralReason>empty();
        var noViolation = Optional.<PasswordPolicyViolation>empty();
        var noAdmission = Optional.<FailureReason>empty();
        for (var reduction : CostReduction.values()) {
            var reduced = Set.of(reduction);
            var reasons = EnumSet.of(RehashReason.KEY_ROTATION);
            if (reduction == CostReduction.VERSION) reasons.add(RehashReason.VERSION);
            var rotation = Optional.of(new RehashAssessment(reasons, true, reduced));
            assertThrows(IllegalArgumentException.class, () -> new MigrationResult(MigrationStatus.MIGRATED,
                    replacement, noReason, noViolation, noAdmission, reduced, false, rotation));
            var retained = new MigrationResult(MigrationStatus.MIGRATED, replacement, noReason,
                    noViolation, noAdmission, reduced, true, rotation);
            assertTrue(retained.wouldDowngrade());
            assertTrue(retained.appliedReductions().isEmpty());

            var deferred = new MigrationResult(MigrationStatus.DEFERRED, Optional.empty(),
                    Optional.of(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE), noViolation, noAdmission,
                    reduced, false, rotation);
            assertTrue(deferred.appliedReductions().isEmpty());

            reasons.add(RehashReason.CUSTOM_POLICY);
            var approved = Optional.of(new RehashAssessment(reasons, true, reduced));
            assertEquals(reduced, new MigrationResult(MigrationStatus.MIGRATED, replacement, noReason,
                    noViolation, noAdmission, reduced, false, approved).appliedReductions());
            assertThrows(IllegalArgumentException.class, () -> new MigrationResult(MigrationStatus.MIGRATED,
                    replacement, noReason, noViolation, noAdmission, reduced, true, approved));
        }
    }

    @Test
    void assessmentsMustAgreeWithTheReportedOutcome() {
        var absent = Optional.<String>empty();
        var replacement = Optional.of("replacement");
        var noReason = Optional.<MigrationDeferralReason>empty();
        var noViolation = Optional.<PasswordPolicyViolation>empty();
        var noAdmission = Optional.<FailureReason>empty();
        var none = Set.<CostReduction>of();
        var reduced = Set.of(CostReduction.MEMORY);
        var current = Optional.of(new RehashAssessment(Set.of(), false, none));
        var rewrite = Optional.of(new RehashAssessment(Set.of(RehashReason.ROUTE_CHANGE), true, none));
        assertThrows(IllegalArgumentException.class, () -> new MigrationResult(
                MigrationStatus.AUTHENTICATION_FAILED, absent, noReason, noViolation, noAdmission, none, false, current));
        assertThrows(IllegalArgumentException.class, () -> new MigrationResult(
                MigrationStatus.CURRENT, absent, noReason, noViolation, noAdmission, none, false, rewrite));
        assertThrows(IllegalArgumentException.class, () -> new MigrationResult(
                MigrationStatus.CURRENT, absent, noReason, noViolation, noAdmission, reduced, false, current));
        assertThrows(IllegalArgumentException.class, () -> new MigrationResult(
                MigrationStatus.MIGRATED, replacement, noReason, noViolation, noAdmission, none, false, current));
        assertThrows(IllegalArgumentException.class, () -> new MigrationResult(
                MigrationStatus.MIGRATED, replacement, noReason, noViolation, noAdmission, none, true, rewrite));
        assertTrue(MigrationResult.migrated("external").assessment().isEmpty());
    }

    /** A different route alone cannot authorize lower costs on the same engine. */
    @Test
    void costPermissionUsesEngineIdentityEvenForIdenticalConfigurations() {
        var password = "sample".toCharArray();
        var stored = sourceEngine.toBuilder().memory(MemorySize.ofKiB(128)).build().hashParsed(password);
        var policy = MigrationPolicy.builder().allowCrossEngineCostReduction(true).build();
        var builder = PasswordMigration.builder().source(sourceEngine).destination(sourceEngine).routeChanged(true).policy(policy);
        var same = builder.build();
        var separate = builder.source(sourceEngine.toBuilder().build()).build();
        assertEquals(MigrationDecision.Status.DEFERRED, same.planRehash(stored).status());
        var deferred = same.verifyAndMigrate(password, stored);
        assertEquals(MigrationDeferralReason.COST_REDUCTION, deferred.deferralReason().orElseThrow());
        assertTrue(deferred.replacement().isEmpty());
        assertEquals(MigrationDecision.Status.RECOMMENDED, separate.planRehash(stored).status());
        var migrated = separate.verifyAndMigrate(password, stored);
        assertEquals(Set.of(CostReduction.MEMORY), migrated.appliedReductions());
        assertTrue(sourceEngine.verify(password, migrated.replacement().orElseThrow()));
    }
}
