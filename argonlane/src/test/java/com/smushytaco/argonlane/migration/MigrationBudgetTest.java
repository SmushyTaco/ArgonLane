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
import com.smushytaco.argonlane.exception.PepperProviderException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.report.RejectionReport;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Checks source and destination capacity before credential access. */
@NullMarked
class MigrationBudgetTest {
    private final Argon2 sourceEngine = MigrationFixture.newEngine();

    @Test
    void sourceBudgetStopsPlanningBeforeWriterCallbacksWithoutChangingAdmissionStatistics() {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var reader = sourceEngine.toBuilder().runtime(runtime).build();
            var password = new byte[] {7};
            var stored = sourceEngine.toBuilder().memory(MemorySize.ofMiB(2)).build().hashParsed(password);
            var calls = new AtomicInteger();
            var writer = sourceEngine.toBuilder().memory(MemorySize.ofMiB(3)).verificationPolicy(VerificationPolicy.builder()
                    .rehashPolicy(_ -> { calls.incrementAndGet(); return true; }).build()).build();
            var builder = PasswordMigration.builder().source(reader).destination(writer);
            var migration = builder.build();
            var before = runtime.statistics();
            var decision = migration.planRehash(stored);
            assertEquals(MigrationDecision.Status.SOURCE_BUDGET_EXCEEDED, decision.status());
            assertTrue(decision.sourceViolation().isEmpty());
            assertTrue(decision.plan().isEmpty());
            assertTrue(decision.deferralReason().isEmpty());
            assertTrue(decision.violation().isEmpty());
            assertFalse(migration.canUpgradeAutomatically(stored.encode()));
            assertFalse(migration.canUpgradeAutomatically(stored));
            var strict = reader.toBuilder().verificationPolicy(VerificationPolicy.builder()
                    .maxMemory(MemorySize.ofKiB(64)).build()).build();
            assertEquals(MigrationDecision.Status.SOURCE_DISALLOWED, builder.source(strict).build().planRehash(stored).status());
            assertEquals(before, runtime.statistics());
            var rejected = assertThrows(ResourceLimitException.class, () -> migration.verifyAndMigrate(password, stored));
            assertEquals(FailureReason.BUDGET_EXCEEDED, rejected.reason());
            assertEquals(0, calls.get());
        }
    }

    @Test
    void roundedWorkspaceAndPaddingFitDespiteTemporaryPressure() {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).maxQueuedOperations(0).build()) {
            var reader = sourceEngine.toBuilder().runtime(runtime).build();
            var password = new byte[] {7};
            var stored = sourceEngine.toBuilder().memory(MemorySize.ofKiB(1023)).build().hashParsed(password);
            assertEquals(1016L * 1024, stored.parameters().workspaceSize().toBytes());
            var writer = sourceEngine.toBuilder().memory(MemorySize.ofMiB(2)).build();
            var migration = PasswordMigration.builder().source(reader).destination(writer).build();
            try (var reservation = runtime.allocateWorkspace(stored.parameters())) {
                assertEquals(reservation.allocationSize(), runtime.statistics().chargedMemory());
                assertEquals(MigrationDecision.Status.RECOMMENDED, migration.planRehash(stored).status());
                assertTrue(migration.canUpgradeAutomatically(stored.encode()));
                assertTrue(migration.canUpgradeAutomatically(stored));
                var full = assertThrows(ResourceLimitException.class, () -> migration.verifyAndMigrate(password, stored));
                assertEquals(FailureReason.QUEUE_FULL, full.reason());
            }
            assertEquals(MigrationStatus.MIGRATED, migration.verifyAndMigrate(password, stored).status());
        }
    }

    @Test
    void fixedBudgetRefusalPrecedesSaltGenerationAndKeyOpening() {
        var selections = new AtomicInteger();
        var assessments = new AtomicInteger();
        var rejections = new AtomicInteger();
        var listener = new Argon2Listener() {
            @Override public void onRejected(RejectionReport report) {
                assertEquals(FailureReason.BUDGET_EXCEEDED, report.reason());
                rejections.incrementAndGet();
            }
        };
        try (var runtime = Argon2Runtime.builder().listener(listener).workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var keys = new PepperKeyring() {
                @Override public KeyId currentKeyId() {
                    selections.incrementAndGet();
                    return KeyId.of(new byte[] {7});
                }

                @Override public Optional<Secret> open(KeyId id) {
                    return fail("A permanently inadmissible write must not open a key");
                }
            };
            var rule = VerificationPolicy.builder().rehashPolicy(context -> {
                assessments.incrementAndGet();
                assertEquals(KeyId.of(new byte[] {7}), context.targetProfile().parameters().keyId());
                return true;
            }).build();
            var writer = sourceEngine.toBuilder().runtime(runtime).memory(MemorySize.ofMiB(2)).verificationPolicy(rule)
                    .keyring(keys).secureRandom(new SecureRandom() {
                        @Override public void nextBytes(byte[] bytes) {
                            fail("Preflight must precede replacement salt generation");
                        }
                    }).build();
            var migration = PasswordMigration.builder().source(sourceEngine).destination(writer).build();
            var password = new byte[] {1};
            var hash = sourceEngine.hashParsed(password);
            var wrong = migration.verifyAndMigrate(new byte[] {2}, hash);
            assertFalse(wrong.authenticated());
            assertTrue(wrong.admissionFailure().isEmpty());
            assertEquals(0, selections.get());
            var plan = migration.planRehash(hash);
            assertEquals(MigrationDeferralReason.ADMISSION_REJECTED, plan.deferralReason().orElseThrow());
            assertEquals(FailureReason.BUDGET_EXCEEDED, plan.admissionFailure().orElseThrow());
            assertTrue(plan.violation().isEmpty());
            assertEquals(0, runtime.statistics().rejectedOperations());
            assertEquals(0, rejections.get());
            assertEquals(1, selections.get());
            assertEquals(1, assessments.get());
            var result = migration.verifyAndMigrate(password, hash);
            assertTrue(result.authenticated());
            assertTrue(plan.assessment().orElseThrow().recommended());
            assertEquals(plan.assessment(), result.assessment());
            assertEquals(plan.deferralReason(), result.deferralReason());
            assertEquals(plan.admissionFailure(), result.admissionFailure());
            assertEquals(1, runtime.statistics().rejectedOperations());
            assertEquals(1, rejections.get());
            assertEquals(2, selections.get());
            assertEquals(2, assessments.get());
        }
    }

    @Test
    void temporaryRefusalsKeepTheirCauseAndRecoverAfterRelease() {
        var password = "test".toCharArray();
        var stored = sourceEngine.hashParsed(password);
        for (int capacity : new int[] {0, 1}) {
            try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).maxQueuedOperations(capacity)
                    .admissionTimeout(Duration.ZERO).build()) {
                var writer = sourceEngine.toBuilder().runtime(runtime).memory(MemorySize.ofKiB(1008)).build();
                var migration = PasswordMigration.builder().source(sourceEngine).destination(writer).build();
                try (var reservation = runtime.allocateWorkspace(writer.parameters())) {
                    assertEquals(reservation.allocationSize(), runtime.statistics().chargedMemory());
                    var plan = migration.planRehash(stored);
                    assertEquals(MigrationDecision.Status.RECOMMENDED, plan.status());
                    assertTrue(plan.admissionFailure().isEmpty());
                    var result = migration.verifyAndMigrate(password, stored);
                    assertEquals(MigrationDeferralReason.ADMISSION_REJECTED, result.deferralReason().orElseThrow());
                    assertEquals(capacity == 0 ? FailureReason.QUEUE_FULL : FailureReason.TIMEOUT,
                            result.admissionFailure().orElseThrow());
                    assertEquals(1, runtime.statistics().rejectedOperations());
                }
                var result = migration.verifyAndMigrate(password, stored);
                assertEquals(MigrationStatus.MIGRATED, result.status());
                assertTrue(result.admissionFailure().isEmpty());
            }
        }
    }

    @Test
    void destinationSnapshotAndTranscodingBudgetsDeferOnlyAuthenticatedWrites() {
        var text = "test".toCharArray();
        var stored = sourceEngine.hashParsed(text);
        for (boolean category : new boolean[]{false, true}) {
            var config = Argon2Runtime.builder().temporaryMemoryLock(MemoryLock.BEST_EFFORT);
            if (category) config.temporaryMemoryBudget(MemorySize.ofBytes(1));
            else config.sensitiveMemoryBudget(MemorySize.ofBytes(1));
            try (var runtime = config.build()) {
                var destination = sourceEngine.toBuilder().runtime(runtime).iterations(1).build();
                var migration = PasswordMigration.between(sourceEngine, StandardCharsets.UTF_8,
                        destination, StandardCharsets.UTF_16LE).toBuilder()
                        .policy(MigrationPolicy.builder().allowCrossEngineCostReduction(true).build()).build();
                assertFalse(migration.verifyAndMigrate(new char[]{'x'}, stored).authenticated());
                assertEquals(0, runtime.temporaryMemoryStats().budgetRejections());
                var outcome = migration.verifyAndMigrate(text, stored);
                assertTrue(outcome.authenticated());
                assertEquals(MigrationStatus.DEFERRED, outcome.status());
                assertEquals(MigrationDeferralReason.ADMISSION_REJECTED, outcome.deferralReason().orElseThrow());
                assertEquals(FailureReason.BUDGET_EXCEEDED, outcome.admissionFailure().orElseThrow());
                assertEquals(Set.of(CostReduction.ITERATIONS), outcome.reductions());
                assertTrue(outcome.appliedReductions().isEmpty());
                assertTrue(outcome.replacement().isEmpty());
                for (var result : List.of(destination.writeAfterAuthentication(new byte[]{1}),
                        destination.writeAfterAuthentication(text),
                        destination.writeAfterAuthentication(text, StandardCharsets.UTF_16LE))) {
                    assertFalse(result.written());
                    assertEquals(outcome.deferralReason(), result.deferralReason());
                    assertEquals(outcome.admissionFailure(), result.admissionFailure());
                }
                var source = PasswordMigration.within(destination);
                var rejected = assertThrows(ResourceLimitException.class, () -> source.verifyAndMigrate(text, stored));
                assertEquals(FailureReason.BUDGET_EXCEEDED, rejected.reason());
                assertEquals(5, runtime.temporaryMemoryStats().budgetRejections());
                assertEquals(0, runtime.temporaryMemoryStats().reservedMemory().toBytes());
            }
        }
    }

    @Test
    void alignmentCountsDuringBothSourceAndDestinationPlanning() {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).workspaceMemoryLock(MemoryLock.BEST_EFFORT).build()) {
            var password = new byte[] {1};
            var large = sourceEngine.toBuilder().memory(MemorySize.ofKiB(1008)).build();
            var limited = large.toBuilder().runtime(runtime).build();
            var original = large.hashParsed(password);
            var read = PasswordMigration.builder().source(limited).destination(sourceEngine).build();
            assertEquals(MigrationDecision.Status.SOURCE_BUDGET_EXCEEDED, read.planRehash(original).status());
            var write = PasswordMigration.builder().source(sourceEngine).destination(limited).build();
            var small = sourceEngine.hashParsed(password);
            assertEquals(FailureReason.BUDGET_EXCEEDED, write.planRehash(small).admissionFailure().orElseThrow());
            assertThrows(ResourceLimitException.class, limited::validatePasswordHashing);
            assertEquals(0, runtime.statistics().rejectedOperations());
            assertEquals(FailureReason.BUDGET_EXCEEDED, write.verifyAndMigrate(password, small).admissionFailure().orElseThrow());
            assertEquals(1, runtime.statistics().rejectedOperations());
        }
    }

    @Test
    void fixedReadBudgetPrecedesKeyLookupAcrossVerificationAndMigration() {
        var opens = new AtomicInteger();
        var id = KeyId.of(new byte[] {1});
        var ring = new PepperKeyring() {
            @Override public KeyId currentKeyId() { return id; }
            @Override public Optional<Secret> open(KeyId key) {
                opens.incrementAndGet();
                throw new IllegalStateException("Provider offline");
            }
        };
        var input = new byte[] {7};
        try (var secret = Secret.copyOf(new byte[] {2});
                var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var writer = sourceEngine.toBuilder().memory(MemorySize.ofMiB(1)).secret(secret).keyId(id).build();
            var stored = writer.hashParsed(input);
            var encoded = stored.encode();
            var reader = writer.toBuilder().runtime(runtime).clearKeyId().keyring(ring).build();
            var migration = PasswordMigration.builder().source(reader).destination(reader).build();
            assertEquals(MigrationDecision.Status.SOURCE_BUDGET_EXCEEDED, migration.planRehash(stored).status());
            assertFalse(reader.verify(input, "malformed"));
            assertEquals(0, runtime.statistics().rejectedOperations());
            var calls = List.<Executable>of(
                    () -> reader.verify(input, stored),
                    () -> reader.verifyDetailed(input, encoded),
                    () -> reader.verifyAndAssess(input, stored),
                    () -> reader.verifyAndRehash(input, encoded),
                    () -> migration.verifyAndMigrate(input, stored));
            for (var call : calls)
                assertEquals(FailureReason.BUDGET_EXCEEDED, assertThrows(ResourceLimitException.class, call).reason());
            assertEquals(calls.size(), runtime.statistics().rejectedOperations());
            assertEquals(0, opens.get());
            var affordable = writer.toBuilder().memory(MemorySize.ofKiB(64)).build().hashParsed(input);
            assertThrows(PepperProviderException.class, () -> reader.verify(input, affordable));
            assertEquals(1, opens.get());
        }
    }
}
