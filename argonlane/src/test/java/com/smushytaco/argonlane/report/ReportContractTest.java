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

package com.smushytaco.argonlane.report;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.exception.*;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.*;
import com.smushytaco.argonlane.password.*;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Checks consistency of failure classifications and reported upgrade outcomes. */
@NullMarked
class ReportContractTest {
    /** Every outcome can be read through the same view without counting a queue wait twice. */
    @Test
    void admissionMeasurementsHaveTheSameMeaningAcrossOutcomes() {
        var size = MemorySize.ofKiB(8);
        var charge = MemorySize.ofBytes(8255);
        var elapsed = Duration.ofMillis(13);
        for (var queue : new Duration[]{Duration.ZERO, Duration.ofMillis(5), elapsed}) {
            AdmissionReport[] reports = {
                    new OperationReport(true, size, charge, elapsed, queue, Duration.ofSeconds(2), Duration.ZERO),
                    new RejectionReport(FailureReason.TIMEOUT, size, charge, elapsed, queue),
                    new AdmissionFailureReport(FailureStage.ALLOCATE, FailureReason.OUT_OF_MEMORY,
                            false, size, charge, elapsed, queue)
            };
            for (var report : reports) {
                assertEquals(size, report.workspaceSize());
                assertEquals(charge, report.chargedMemory());
                assertEquals(elapsed, report.admissionTime());
                assertEquals(queue, report.queueTime());
                assertEquals(!queue.isZero(), report.waitedInQueue());
                assertEquals(elapsed.minus(queue), report.admissionOverhead());
            }
        }
    }

    /** All three reports share time bounds but have different reservation and queue semantics. */
    @Test
    void measurementRulesAgreeWithoutRelaxingReservations() {
        var zero = Duration.ZERO;
        var tick = Duration.ofNanos(1);
        var size = MemorySize.ofBytes(8);
        var partial = MemorySize.ofBytes(7);
        var stage = FailureStage.ALLOCATE;
        var cause = FailureReason.OUT_OF_MEMORY;
        for (var queue : new Duration[]{Duration.ofNanos(-1), Duration.ofNanos(2)}) {
            assertThrows(IllegalArgumentException.class,
                    () -> new OperationReport(true, size, size, tick, queue, zero, zero));
            assertThrows(IllegalArgumentException.class,
                    () -> new RejectionReport(FailureReason.TIMEOUT, size, size, tick, queue));
            assertThrows(IllegalArgumentException.class,
                    () -> new AdmissionFailureReport(stage, cause, false, size, size, tick, queue));
        }
        assertThrows(IllegalArgumentException.class,
                () -> new OperationReport(false, size, partial, tick, tick, zero, zero));
        assertThrows(IllegalArgumentException.class,
                () -> new RejectionReport(FailureReason.TIMEOUT, size, partial, tick, tick));
        assertThrows(IllegalArgumentException.class,
                () -> new AdmissionFailureReport(stage, cause, false, size, partial, tick, tick));
        assertDoesNotThrow(() -> new OperationReport(true, size, MemorySize.ZERO, tick, tick, zero, zero));
        assertDoesNotThrow(() -> new RejectionReport(FailureReason.TIMEOUT, size, MemorySize.ZERO, tick, tick));
        assertDoesNotThrow(() -> new AdmissionFailureReport(stage, cause, false, size, size, tick, tick));
        assertThrows(IllegalArgumentException.class,
                () -> new AdmissionFailureReport(stage, cause, false, size, MemorySize.ZERO, tick, tick));
        assertThrows(IllegalArgumentException.class,
                () -> new AdmissionFailureReport(stage, cause, true, size, size, tick, tick));
    }

    private static final Argon2 ENGINE = Argon2.builder().memory(MemorySize.ofKiB(64)).parallelism(1).build();
    private final byte[] password = {1, 2, 3};

    @Test
    void operationalErrorsExcludeRefusalsAndInvalidMeasurements() {
        var cleanup = FailureStage.CLEANUP;
        var lock = FailureReason.MEMORY_LOCK;
        var time = Duration.ofMillis(1);
        var zero = Duration.ZERO;
        var oneByte = MemorySize.ofBytes(1);
        var twoBytes = MemorySize.ofBytes(2);
        assertThrows(IllegalArgumentException.class, () -> new AdmissionFailureReport(
                FailureStage.ADMIT, FailureReason.TIMEOUT, false, oneByte, oneByte, time, time));
        assertThrows(IllegalArgumentException.class, () -> new AdmissionFailureReport(
                cleanup, FailureReason.QUEUE_FULL, false, oneByte, oneByte, time, zero));
        assertThrows(IllegalArgumentException.class, () -> new AdmissionFailureReport(
                cleanup, lock, true, oneByte, oneByte, time, time));
        assertThrows(IllegalArgumentException.class, () -> new AdmissionFailureReport(
                cleanup, lock, false, oneByte, oneByte, zero, time));
        assertThrows(IllegalArgumentException.class, () -> new AdmissionFailureReport(
                cleanup, lock, false, twoBytes, oneByte, time, zero));
    }

    @Test
    void versionReductionRequiresAVersionReasonEvenWithPolicyApproval() {
        var reduction = Set.of(CostReduction.VERSION);
        var missing = Set.<RehashReason>of();
        var approvalOnly = Set.of(RehashReason.CUSTOM_POLICY);
        assertThrows(IllegalArgumentException.class, () -> new RehashAssessment(missing, false, reduction));
        assertThrows(IllegalArgumentException.class, () -> new RehashAssessment(approvalOnly, true, reduction));
    }

    @Test
    void versionChangesCanBeUpgradesOrDowngrades() {
        var version = Set.of(RehashReason.VERSION);
        var reduction = Set.of(CostReduction.VERSION);
        assertFalse(new RehashAssessment(version, true, Set.of()).wouldDowngrade());
        assertTrue(new RehashAssessment(version, false, reduction).wouldDowngrade());
        var approved = Set.of(RehashReason.VERSION, RehashReason.CUSTOM_POLICY);
        assertTrue(new RehashAssessment(approved, true, reduction).wouldDowngrade());
    }

    @Test
    @SuppressWarnings("ThrowableNotThrown")
    void reportsRejectContradictoryStates() {
        assertEquals(FailureReason.TIMEOUT, new AdmissionTimeoutException().reason());
        assertEquals(FailureReason.KEY_PROVIDER, new PepperProviderException().reason());
        assertThrows(IllegalArgumentException.class,
                () -> new Argon2Exception(FailureStage.LOAD, FailureReason.TIMEOUT));
        assertThrows(IllegalArgumentException.class,
                () -> new RejectionReport(FailureReason.NATIVE_CALL, MemorySize.ZERO, MemorySize.ZERO, Duration.ZERO, Duration.ZERO));
        var small = Duration.ofNanos(1);
        var negative = small.negated();
        assertThrows(IllegalArgumentException.class,
                () -> new RejectionReport(FailureReason.TIMEOUT, MemorySize.ZERO, MemorySize.ZERO, Duration.ZERO, small));
        assertThrows(IllegalArgumentException.class,
                () -> new RejectionReport(FailureReason.TIMEOUT, MemorySize.ZERO, MemorySize.ZERO, small, negative));
        assertThrows(IllegalArgumentException.class,
                () -> new RejectionReport(FailureReason.QUEUE_FULL, MemorySize.ZERO, MemorySize.ZERO, small, small));
        assertThrows(IllegalArgumentException.class, () -> new ResourceLimitException(FailureReason.TIMEOUT));
        assertThrows(IllegalArgumentException.class,
                () -> new NativeExecutionException(FailureReason.KEY_PROVIDER));
        var pending = new AssessedVerification(VerificationStatus.MATCH,
                Optional.of(new RehashAssessment(Set.of(RehashReason.MEMORY), true, Set.of())));
        var complete = new AssessedVerification(VerificationStatus.MATCH,
                Optional.of(new RehashAssessment(Set.of(), false, Set.of())));
        Optional<PasswordHash> missing = Optional.empty();
        var replacement = Optional.of(ENGINE.hashParsed(password));
        assertThrows(IllegalArgumentException.class, () -> new UpgradeResult(pending, missing, false));
        assertThrows(IllegalArgumentException.class, () -> new UpgradeResult(complete, replacement, false));
    }

    /** Supplies a versioned replacement with the public ID selected for rotation. */
    private static Optional<PasswordHash> rotationReplacement() {
        var parameters = ENGINE.parameters().toBuilder().keyId(KeyId.of(new byte[] {2})).build();
        return Optional.of(PasswordHash.of(parameters, new byte[16], new byte[32]));
    }

    @Test
    void freshReplacementsRequireAnExplicitVersionEvenOutsideRotation() {
        var assessment = new RehashAssessment(Set.of(RehashReason.VERSION), true, Set.of());
        var verified = new AssessedVerification(VerificationStatus.MATCH, Optional.of(assessment));
        var fresh = ENGINE.hashParsed(password);
        var legacy = Optional.of(PasswordHash.parse(fresh.encode().replace("$v=19", "")));
        assertFalse(legacy.orElseThrow().hasExplicitVersion());
        assertThrows(IllegalArgumentException.class, () -> new UpgradeResult(verified, legacy, false));
        assertSame(fresh, new UpgradeResult(verified, Optional.of(fresh), false).replacement().orElseThrow());
    }

    @Test
    void rotationRequiresAKeyIdEvenWithExplicitApproval() {
        var unkeyed = Optional.of(ENGINE.hashParsed(password));
        for (var reasons : Set.of(Set.of(RehashReason.KEY_ROTATION),
                Set.of(RehashReason.KEY_ROTATION, RehashReason.CUSTOM_POLICY))) {
            var comparison = new RehashAssessment(reasons, true, Set.of());
            var verified = new AssessedVerification(VerificationStatus.MATCH, Optional.of(comparison));
            assertThrows(IllegalArgumentException.class, () -> new UpgradeResult(verified, unkeyed, false));
        }
        var comparison = new RehashAssessment(Set.of(RehashReason.KEY_ROTATION), true, Set.of(CostReduction.MEMORY));
        var verified = new AssessedVerification(VerificationStatus.MATCH, Optional.of(comparison));
        assertThrows(IllegalArgumentException.class, () -> new UpgradeResult(verified, unkeyed, true));
    }

    @Test
    void profileRetentionRequiresAnActualRotationWithoutTargetApproval() {
        var replacement = rotationReplacement();
        Optional<PasswordHash> missing = Optional.empty();
        var failed = new AssessedVerification(VerificationStatus.MISMATCH, Optional.empty());
        var ordinary = new AssessedVerification(VerificationStatus.MATCH,
                Optional.of(new RehashAssessment(Set.of(RehashReason.MEMORY), true, Set.of())));
        var approved = new AssessedVerification(VerificationStatus.MATCH, Optional.of(
                new RehashAssessment(Set.of(RehashReason.KEY_ROTATION, RehashReason.CUSTOM_POLICY), true, Set.of())));
        assertThrows(IllegalArgumentException.class, () -> new UpgradeResult(failed, missing, true));
        assertThrows(IllegalArgumentException.class, () -> new UpgradeResult(ordinary, replacement, true));
        assertThrows(IllegalArgumentException.class, () -> new UpgradeResult(approved, replacement, true));
    }

    @Test
    void rotationRequiresRetentionForEachUnapprovedReduction() {
        var replacement = rotationReplacement();
        for (var reduction : CostReduction.values()) {
            var reasons = reduction == CostReduction.VERSION
                    ? Set.of(RehashReason.KEY_ROTATION, RehashReason.VERSION)
                    : Set.of(RehashReason.KEY_ROTATION);
            var assessment = new RehashAssessment(reasons, true, Set.of(reduction));
            var verified = new AssessedVerification(VerificationStatus.MATCH, Optional.of(assessment));
            assertThrows(IllegalArgumentException.class, () -> new UpgradeResult(verified, replacement, false),
                    reduction.name());
            var retained = new UpgradeResult(verified, replacement, true);
            assertTrue(retained.wouldDowngrade());
            assertFalse(retained.downgraded());
        }
    }

    /** A cross-engine permission can apply to a migration but never to an ordinary upgrade. */
    @Test
    void engineChangeDoesNotGrantUpgradeApproval() {
        var replacement = rotationReplacement();
        var reductions = Set.of(CostReduction.MEMORY);
        var assessment = Optional.of(new RehashAssessment(
                Set.of(RehashReason.KEY_ROTATION, RehashReason.ENGINE_CHANGE), true, reductions));
        var verified = new AssessedVerification(VerificationStatus.MATCH, assessment);
        assertThrows(IllegalArgumentException.class, () -> new UpgradeResult(verified, replacement, false));
        var migration = new MigrationResult(MigrationStatus.MIGRATED, Optional.of("replacement"),
                Optional.empty(), Optional.empty(), Optional.empty(), reductions, false, assessment);
        assertEquals(reductions, migration.appliedReductions());
        assertTrue(new UpgradeResult(verified, replacement, true).appliedReductions().isEmpty());
    }

    /** A route or encoding change alone never authorizes lower costs during rotation. */
    @Test
    void sameEngineRotationRetainsCostsAcrossUpgradeAndMigration() {
        var replacement = rotationReplacement();
        var encoded = replacement.map(PasswordHash::encode);
        var reductions = Set.of(CostReduction.MEMORY);
        Optional<MigrationDeferralReason> reason = Optional.empty();
        Optional<PasswordPolicyViolation> violation = Optional.empty();
        Optional<FailureReason> admission = Optional.empty();
        for (var change : new RehashReason[]{RehashReason.ROUTE_CHANGE, RehashReason.CHARSET_CHANGE}) {
            var assessment = Optional.of(new RehashAssessment(
                    Set.of(RehashReason.KEY_ROTATION, change), true, reductions));
            var verified = new AssessedVerification(VerificationStatus.MATCH, assessment);
            assertThrows(IllegalArgumentException.class, () -> new UpgradeResult(verified, replacement, false));
            assertThrows(IllegalArgumentException.class, () -> new MigrationResult(MigrationStatus.MIGRATED,
                    encoded, reason, violation, admission, reductions, false, assessment));
            var upgrade = new UpgradeResult(verified, replacement, true);
            var migration = new MigrationResult(MigrationStatus.MIGRATED, encoded, reason, violation, admission,
                    reductions, true, assessment);
            assertTrue(upgrade.appliedReductions().isEmpty());
            assertEquals(upgrade.appliedReductions(), migration.appliedReductions());
        }
    }

    @Test
    void rotationCanApplyAnApprovedReductionOrKeepUnchangedCosts() {
        var replacement = rotationReplacement();
        var reductions = Set.of(CostReduction.MEMORY);
        var approved = new AssessedVerification(VerificationStatus.MATCH, Optional.of(new RehashAssessment(
                Set.of(RehashReason.KEY_ROTATION, RehashReason.CUSTOM_POLICY), true, reductions)));
        assertEquals(reductions, new UpgradeResult(approved, replacement, false).appliedReductions());

        var unchanged = new AssessedVerification(VerificationStatus.MATCH, Optional.of(
                new RehashAssessment(Set.of(RehashReason.KEY_ROTATION), true, Set.of())));
        assertFalse(new UpgradeResult(unchanged, replacement, false).downgraded());
    }
}
