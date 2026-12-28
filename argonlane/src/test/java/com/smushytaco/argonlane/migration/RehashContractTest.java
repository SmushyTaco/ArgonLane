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

import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.Algorithm;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordProfile;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static com.smushytaco.argonlane.ContractFixture.Keys;
import static com.smushytaco.argonlane.ContractFixture.engine;
import static org.junit.jupiter.api.Assertions.*;

/** Verifies rehash plans, proposed reductions and approval decisions. */
@NullMarked
class RehashContractTest {
    private static final byte[] INPUT = {97};

    /** Checks the same proposed change at every stage, including the policy callback. */
    private static void assertMemoryReduction(CostComparison comparison) {
        assertEquals(Set.of(CostReduction.MEMORY), comparison.reductions());
        assertTrue(comparison.wouldDowngrade());
    }

    /** A veto preserves the comparison across planning, verification and credential-free reporting. */
    @Test
    void proposedReductionsSurvivePolicyVetoAcrossCostViews() {
        var stored = engine().memory(MemorySize.ofKiB(128)).build().hashParsed(INPUT);
        var reader = engine().verificationPolicy(VerificationPolicy.builder().rehashPolicy(context -> {
            assertMemoryReduction(context);
            return false;
        }).build()).build();
        var route = PasswordMigration.within(reader);
        assertMemoryReduction(reader.assessRehash(stored));
        assertMemoryReduction(route.planRehash(stored));

        var result = route.verifyAndMigrate(INPUT, stored);
        for (CostOutcome outcome : List.<CostOutcome>of(reader.verifyAndRehash(INPUT, stored),
                result, MigrationReport.from(result))) {
            assertMemoryReduction(outcome);
            assertFalse(outcome.replacementGenerated());
            assertFalse(outcome.retainedProfile());
            assertTrue(outcome.appliedReductions().isEmpty());
            assertFalse(outcome.downgraded());
        }

        for (CostOutcome rejected : List.<CostOutcome>of(reader.verifyAndRehash(new byte[0], stored),
                route.verifyAndMigrate(new byte[0], stored))) {
            assertFalse(rejected.replacementGenerated());
            assertFalse(rejected.wouldDowngrade());
            assertFalse(rejected.downgraded());
        }
    }

    @Test
    void mixedCostsAreVisibleWithoutAutomaticDowngrade() {
        var higherMemory = engine().memory(MemorySize.ofKiB(128)).iterations(1).build().hashParsed(INPUT);
        var reader = engine().build();
        var a = reader.assessRehash(higherMemory);
        assertEquals(Set.of(RehashReason.ITERATIONS), a.reasons());
        assertEquals(Set.of(CostReduction.MEMORY), a.reductions());
        assertTrue(a.wouldDowngrade());
        assertFalse(a.recommended());
        assertFalse(reader.verifyAndAssess(INPUT, higherMemory).needsRehash());
        var unchanged = reader.verifyAndRehash(INPUT, higherMemory);
        assertTrue(unchanged.replacement().isEmpty());
        assertFalse(unchanged.retainedProfile());
        assertEquals(a.reductions(), unchanged.reductions());
        assertTrue(unchanged.wouldDowngrade());
        assertTrue(unchanged.appliedReductions().isEmpty());
        assertFalse(unchanged.downgraded());
    }

    @Test
    void planBindsTheAssessedIdAndRetainsAuthenticatedParameters() {
        var keys = new Keys();
        var source = engine().memory(MemorySize.ofKiB(128)).saltLength(24).outputLength(48).keyring(keys).build();
        var hash = source.hashParsed(INPUT);
        keys.index++;
        var writer = engine().keyring(keys).build();
        var plan = RehashPlanFixture.plan(writer, hash, Version.V13);
        var selected = keys.currentKeyId();
        keys.index++;
        assertTrue(plan.retainsProfile());
        var replacement = plan.hashIfRecommended(INPUT).orElseThrow();
        assertEquals(hash.parameters().toBuilder().keyId(selected).build(), replacement.parameters());
        assertEquals(24, replacement.salt().length);
        assertTrue(writer.verify(INPUT, replacement));
        assertThrows(IllegalArgumentException.class, () -> RehashPlanFixture.plan(writer, hash, Version.V10));
    }

    @Test
    void declinedPlansSkipBothFormsOfWorkUnlessIndependentlyApproved() {
        var stored = engine().memory(MemorySize.ofKiB(128)).build().hashParsed(INPUT);
        try (var runtime = Argon2Runtime.builder().build()) {
            var writer = engine().runtime(runtime).build();
            var plan = RehashPlanFixture.plan(writer, stored, Version.V13);
            assertTrue(plan.assessment().wouldDowngrade());
            assertFalse(plan.assessment().recommended());
            assertEquals(PasswordProfile.from(writer), plan.replacementProfile());
            assertTrue(plan.hashIfRecommended(INPUT).isEmpty());
            assertTrue(plan.hashIfRecommended(new char[] {'a'}).isEmpty());
            assertTrue(plan.hashIfRecommended(new char[] {(char) 0xd800}).isEmpty());
            assertEquals(0, runtime.statistics().completedOperations());
            var binary = plan.hashAfterApproval(INPUT);
            var text = plan.hashAfterApproval(new char[] {'a'});
            assertEquals(2, runtime.statistics().completedOperations());
            assertEquals(plan.replacementProfile(), PasswordProfile.from(binary));
            assertEquals(plan.replacementProfile(), PasswordProfile.from(text));
            assertTrue(writer.verify(INPUT, binary));
            assertTrue(writer.verify(INPUT, text));
        }
    }

    @Test
    void preflightChecksTheSelectedProfileWithoutAdmissionOrKeyLookup() {
        var keys = new Keys();
        var stored = engine().build().hashParsed(INPUT);
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var writer = engine().runtime(runtime).keyring(keys).build();
            var largeWriter = writer.toBuilder().memory(MemorySize.ofMiB(2)).build();
            var restrictedWriter = writer.toBuilder().verificationPolicy(VerificationPolicy.builder()
                    .allowedAlgorithms(Algorithm.ARGON2I).build()).build();
            var overBudget = RehashPlanFixture.plan(largeWriter, stored, Version.V13);
            var disallowed = RehashPlanFixture.plan(restrictedWriter, stored, Version.V13);
            var valid = RehashPlanFixture.plan(writer, stored, Version.V13);
            keys.unavailable = true;
            var before = runtime.statistics();
            valid.validateReplacement();
            assertThrows(ResourceLimitException.class, overBudget::validateReplacement);
            assertThrows(PasswordPolicyException.class, disallowed::validateReplacement);
            assertEquals(before, runtime.statistics());
            var replacement = valid.hashIfRecommended(new char[] {'a'}).orElseThrow();
            assertEquals(valid.replacementProfile(), PasswordProfile.from(replacement));
            assertTrue(writer.verify(INPUT, replacement));
        }
    }

    @Test
    void approvalKeepsThePinnedIdAndDoesNotOverrideACustomVeto() {
        var keys = new Keys();
        var writer = engine().keyring(keys).build();
        var original = writer.toBuilder().memory(MemorySize.ofKiB(128)).saltLength(24).outputLength(48)
                .build().hashParsed(INPUT);
        keys.index++;
        var selected = keys.currentKeyId();
        var retained = RehashPlanFixture.plan(writer, original, Version.V13);
        var vetoWriter = writer.toBuilder().verificationPolicy(VerificationPolicy.builder()
                .rehashPolicy(_ -> false).build()).build();
        var veto = RehashPlanFixture.plan(vetoWriter, original, Version.V13);
        keys.unavailable = true;
        assertTrue(retained.retainsProfile());
        assertEquals(24, retained.replacementProfile().saltLength());
        assertSame(veto, RehashPlanFixture.approve(veto));
        var adjusted = RehashPlanFixture.approve(retained);
        assertFalse(adjusted.retainsProfile());
        assertEquals(selected, adjusted.replacementProfile().parameters().keyId());
        assertEquals(64, adjusted.replacementProfile().parameters().memory().toKiBExact());
        var replacement = adjusted.hashIfRecommended(INPUT).orElseThrow();
        assertEquals(adjusted.replacementProfile(), PasswordProfile.from(replacement));
        assertEquals(128, retained.replacementProfile().parameters().memory().toKiBExact());
    }

    @Test
    void upgradeReportsUseOnlyTheAuthenticatedDecision() {
        var stored = engine().memory(MemorySize.ofKiB(128)).build().hashParsed(INPUT).encode();
        var calls = new AtomicInteger();
        var policy = VerificationPolicy.builder().rehashPolicy(_ -> {
            calls.incrementAndGet();
            return true;
        }).build();
        var reader = engine().verificationPolicy(policy).build();
        var failed = reader.verifyAndRehash(new byte[]{0}, stored);
        assertFalse(failed.verification().matches());
        assertFalse(failed.retainedProfile());
        assertTrue(failed.reductions().isEmpty());
        assertFalse(failed.wouldDowngrade());
        assertTrue(failed.appliedReductions().isEmpty());
        assertFalse(failed.downgraded());
        assertEquals(0, calls.get());

        var result = reader.verifyAndRehash(INPUT, stored);
        assertFalse(result.retainedProfile());
        assertEquals(Set.of(CostReduction.MEMORY), result.reductions());
        assertTrue(result.wouldDowngrade());
        assertTrue(result.downgraded());
        assertEquals(result.reductions(), result.appliedReductions());
        assertEquals(64, result.replacement().orElseThrow().memory().toKiBExact());
        assertEquals(1, calls.get());
    }
}
