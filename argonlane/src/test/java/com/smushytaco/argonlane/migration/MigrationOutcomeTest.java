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
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordEncoding;
import com.smushytaco.argonlane.password.PasswordHash;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/** Checks credential boundaries and the observations exposed to a custom rehash policy. */
@NullMarked
class MigrationOutcomeTest {
    @Test
    void sharedEncodingViewPreservesTextAndBinaryPlans() {
        var engine = Argon2.id();
        var hash = PasswordHash.of(engine.parameters(), new byte[16], new byte[32]);
        for (var encoding : List.of(PasswordEncoding.binary(), PasswordEncoding.UTF_8,
                PasswordEncoding.text(StandardCharsets.ISO_8859_1))) {
            RehashEncoding context = new RehashContext(hash, hash.parameters(), engine.parameters(), 16,
                    false, MigrationIntent.NONE, encoding, encoding);
            var migration = PasswordMigration.builder().source(engine).destination(engine).build();
            RehashEncoding plan = migration.planRehash(hash, encoding).plan().orElseThrow();
            assertEquals(encoding.charset(), context.sourceCharset());
            assertEquals(context.sourceCharset(), plan.sourceCharset());
            assertEquals(encoding.charset(), context.destinationCharset());
            assertFalse(context.charsetChanged());
            assertEquals(encoding == PasswordEncoding.binary() ? encoding : PasswordEncoding.UTF_8,
                    plan.destinationEncoding());
            assertEquals(!encoding.equals(plan.destinationEncoding()), plan.charsetChanged());
            assertEquals(plan.destinationEncoding().charset(), plan.destinationCharset());
        }
    }

    private static boolean hasReplacement(MigrationOutcome outcome) {
        return switch (outcome) {
            case MigrationResult result -> result.replacement().isPresent();
            case MigrationReport _ -> false;
        };
    }

    @Test
    void reportsContainOnlyTheSevenObservationComponents() {
        String marker = "synthetic-sensitive-replacement";
        var result = MigrationResult.migrated(marker, Set.of(CostReduction.MEMORY));
        var report = MigrationReport.from(result);
        assertTrue(hasReplacement(result));
        assertFalse(hasReplacement(report));
        assertFalse(report.toString().contains(marker));
        assertEquals(Set.of("status", "deferralReason", "violation", "admissionFailure",
                        "reductions", "retainedProfile", "assessment"),
                Arrays.stream(MigrationReport.class.getRecordComponents())
                        .map(RecordComponent::getName).collect(Collectors.toSet()));
        assertEquals(result.appliedReductions(), report.appliedReductions());
        var reductions = report.reductions();
        assertThrows(UnsupportedOperationException.class, reductions::clear);
        var failed = MigrationResult.failed();
        assertThrows(IllegalArgumentException.class, () -> MigrationReport.from(failed));
    }

    @Test
    void defaultAndCustomPoliciesSeeIdenticalSourceDifferences() {
        var engine = Argon2.id();
        var target = engine.parameters();
        var current = PasswordHash.of(target, new byte[16], new byte[32]);
        var versionless = PasswordHash.parse(current.encode().replace("$v=19", ""));
        for (var stored : List.of(current, versionless,
                PasswordHash.of(target, new byte[12], new byte[32]),
                PasswordHash.of(target, new byte[20], new byte[32]),
                PasswordHash.of(target.toBuilder().outputLength(24).build(), new byte[16], new byte[24]),
                PasswordHash.of(target.toBuilder().memory(MemorySize.ofMiB(128)).iterations(2).build(),
                        new byte[16], new byte[32]))) {
            var comparison = engine.assessRehash(stored, Version.V13);
            var context = new RehashContext(stored, stored.parameters(Version.V13), target, engine.saltLength(),
                    false, MigrationIntent.NONE);
            assertEquals(context.reasons(), comparison.reasons());
            assertEquals(context.reductions(), comparison.reductions());
            assertEquals(!context.reasons().isEmpty() && !context.wouldDowngrade(), comparison.recommended());
        }
        assertTrue(engine.assessRehash(versionless, Version.V13).reasons().contains(RehashReason.VERSION));
        var always = VerificationPolicy.builder().rehashPolicy(ignored -> true).build();
        var custom = engine.toBuilder().verificationPolicy(always).build();
        assertEquals(Set.of(RehashReason.CUSTOM_POLICY), custom.assessRehash(current).reasons());
        var several = PasswordHash.of(target.toBuilder().iterations(2).build(), new byte[12], new byte[32]);
        assertEquals(Set.of(RehashReason.CUSTOM_POLICY, RehashReason.ITERATIONS, RehashReason.SALT_LENGTH),
                custom.assessRehash(several).reasons());
    }

    @Test
    void customPolicyReusesImmutableObservationsBeforeApproval() {
        var defaults = Argon2.id();
        var mixed = defaults.parameters().toBuilder().memory(MemorySize.ofMiB(128)).iterations(2).build();
        var stored = PasswordHash.of(mixed, new byte[16], new byte[32]);
        var policy = VerificationPolicy.builder().rehashPolicy(context -> {
            var reasons = context.reasons();
            var reductions = context.reductions();
            assertSame(reasons, context.reasons());
            assertSame(reductions, context.reductions());
            assertEquals(Set.of(RehashReason.ITERATIONS), reasons);
            assertEquals(Set.of(CostReduction.MEMORY), reductions);
            assertTrue(context.wouldDowngrade());
            assertThrows(UnsupportedOperationException.class, reasons::clear);
            assertThrows(UnsupportedOperationException.class, reductions::clear);
            var copy = new RehashContext(stored, stored.parameters(), defaults.parameters(),
                    defaults.saltLength(), false, MigrationIntent.NONE);
            assertEquals(context, copy);
            assertEquals(context.hashCode(), copy.hashCode());
            assertNotEquals(context, new RehashContext(stored, stored.parameters(), defaults.parameters(),
                    defaults.saltLength(), false, MigrationIntent.ROUTE_CHANGE));
            assertFalse(context.toString().contains(stored.encode()));
            return true;
        }).build();
        var assessment = defaults.toBuilder().verificationPolicy(policy).build().assessRehash(stored);
        assertTrue(assessment.recommended());
        assertTrue(assessment.reasons().contains(RehashReason.CUSTOM_POLICY));
        assertEquals(Set.of(CostReduction.MEMORY), assessment.reductions());
    }
}
