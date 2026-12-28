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

import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.exception.PepperProviderException;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.*;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static com.smushytaco.argonlane.ContractFixture.Keys;
import static com.smushytaco.argonlane.ContractFixture.engine;
import static org.junit.jupiter.api.Assertions.*;

/** Checks key selection and profile preservation during rotation. */
@NullMarked
class KeyRotationContractTest {
    private static final byte[] INPUT = {97};

    /** Source refusals and destination diagnostics remain distinct even for identical policy limits. */
    @Test
    @SuppressWarnings("UnnecessaryLocalVariable")
    void destinationDiagnosticsAcrossPlanningAndWrites() {
        var source = engine().build();
        var stored = source.hashParsed(INPUT);
        var limited = source.toBuilder().verificationPolicy(VerificationPolicy.builder()
                .maxEncodedLength(20).build()).build();
        var route = PasswordMigration.between(source, limited);
        var result = route.verifyAndMigrate(INPUT, stored);
        for (var view : List.of(route.planRehash(stored), limited.writeAfterAuthentication(INPUT),
                result, MigrationReport.from(result))) {
            assertEquals(Optional.of(MigrationDeferralReason.DESTINATION_POLICY_REJECTED), view.deferralReason());
            assertEquals(Optional.of(PasswordPolicyViolation.ENCODED_LENGTH), view.violation());
            assertTrue(view.admissionFailure().isEmpty());
        }
        var refused = PasswordMigration.between(limited, source).planRehash(stored);
        assertEquals(Optional.of(PasswordPolicyViolation.ENCODED_LENGTH), refused.sourceViolation());
        MigrationDiagnostics destination = refused;
        assertTrue(destination.deferralReason().isEmpty());
        assertTrue(destination.violation().isEmpty());
        assertTrue(destination.admissionFailure().isEmpty());
    }

    @Test
    void authenticationDoesNotNeedMigrationOrWriteKey() {
        var keys = new Keys();
        var reader = engine().keyring(keys).build();
        var parsed = reader.hashParsed(INPUT);
        String encoded = parsed.encode();
        keys.unavailable = true;
        assertTrue(reader.verify(INPUT, parsed));
        assertTrue(reader.verify(new char[] {'a'}, encoded));
        assertFalse(reader.verify(new byte[0], encoded));
        assertTrue(reader.verifyDetailed(INPUT, parsed).matches());
        assertTrue(reader.verifyDetailed(new char[] {'a'}, encoded).matches());
        assertThrows(PepperProviderException.class, () -> reader.verifyAndAssess(INPUT, parsed));
        keys.unavailable = false;
        var policy = VerificationPolicy.builder().rehashPolicy(_ -> {
            throw new IllegalStateException("Policy unavailable");
        }).build();
        var custom = reader.toBuilder().verificationPolicy(policy).build();
        assertTrue(custom.verify(INPUT, encoded));
        assertTrue(custom.verify(new char[] {'a'}, parsed));
        assertTrue(custom.verifyDetailed(INPUT, encoded).matches());
        assertThrows(IllegalStateException.class, () -> custom.verifyAndAssess(INPUT, encoded));
        assertThrows(IllegalStateException.class, () -> custom.assessRehash(parsed));
        assertEquals(VerificationStatus.MISMATCH, custom.verifyAndRehash(new byte[0], parsed)
                .verification().status());
    }

    @Test
    @SuppressWarnings("java:S5961")
    void rotatingAKeyRetainsTheStrongerStoredProfile() {
        var keys = new Keys();
        var writer = engine().memory(MemorySize.ofKiB(128)).outputLength(48).saltLength(24).keyring(keys).build();
        var stored = writer.hashParsed(INPUT);
        var reader = engine().keyring(keys).build();
        keys.index = 2;
        var assessment = reader.assessRehash(stored.encode());
        assertTrue(assessment.requiresKeyRotation());
        assertEquals(Set.of(CostReduction.MEMORY, CostReduction.SALT_LENGTH, CostReduction.OUTPUT_LENGTH),
                assessment.reductions());
        var decision = PasswordMigration.within(reader).planRehash(stored);
        assertTrue(decision.plan().orElseThrow().retainsProfile());
        assertEquals(assessment.reductions(), decision.reductions());
        assertTrue(assessment.wouldDowngrade());
        assertTrue(assessment.recommended());
        var result = reader.verifyAndRehash(new char[] {'a'}, stored);
        assertEquals(assessment.reductions(), result.reductions());
        assertTrue(result.wouldDowngrade());
        assertTrue(result.replacementGenerated());
        assertTrue(result.retainedProfile());
        assertTrue(result.appliedReductions().isEmpty());
        assertFalse(result.downgraded());
        var replacement = result.replacement().orElseThrow();
        assertEquals(stored.parameters().toBuilder().keyId(keys.currentKeyId()).build(),
                replacement.parameters());
        assertEquals(24, replacement.salt().length);
        assertFalse(Arrays.equals(stored.salt(), replacement.salt()));
        assertTrue(reader.verify(INPUT, replacement));
        assertFalse(reader.needsRehash(replacement));
        var no = VerificationPolicy.builder().rehashPolicy(_ -> false).build();
        var custom = reader.toBuilder().verificationPolicy(no).build();
        assertTrue(custom.assessRehash(stored).requiresKeyRotation());
        assertEquals(128, custom.verifyAndRehash(INPUT, stored).replacement().orElseThrow()
                .parameters().memory().toKiBExact());
        var yes = no.toBuilder().rehashPolicy(_ -> true).build();
        var approved = reader.toBuilder().verificationPolicy(yes).build();
        var changed = approved.verifyAndRehash(INPUT, stored);
        assertEquals(64, changed.replacement().orElseThrow().parameters().memory().toKiBExact());
        assertEquals(result.reductions(), changed.reductions());
        assertTrue(changed.wouldDowngrade());
        assertTrue(changed.replacementGenerated());
        assertFalse(changed.retainedProfile());
        assertEquals(assessment.reductions(), changed.appliedReductions());
        assertTrue(changed.downgraded());
    }

    @Test
    void unpepperedMigrationRequiresOptIn() {
        var bare = engine().build().hashParsed(INPUT);
        var target = engine().keyring(new Keys()).build();
        assertEquals(VerificationStatus.UNKNOWN_KEY_ID, target.verifyDetailed(INPUT, bare).status());
        var migration = target.toBuilder().verificationPolicy(
                VerificationPolicy.builder().acceptUnpeppered(true).build()).build();
        var rotated = migration.verifyAndRehash(INPUT, bare).replacement().orElseThrow();
        assertFalse(rotated.parameters().keyId().isEmpty());
        assertTrue(target.verify(INPUT, rotated));
    }

    @Test
    void explicitVersionsMustAgreeBeforeSelectingAWriteKey() {
        var writer = engine().build();
        var text = writer.hash(INPUT);
        var stored = PasswordHash.parse(text);
        var charset = StandardCharsets.UTF_8;
        var binary = PasswordEncoding.binary();
        assertTrue(stored.hasExplicitVersion());
        assertEquals(writer.assessRehash(stored), writer.assessRehash(text, Version.V13));
        assertFalse(writer.needsRehash(stored, Version.V13));
        assertFalse(writer.needsRehash(text, Version.V13, charset));
        var keys = new Keys();
        keys.unavailable = true;
        var offline = writer.withKeyring(keys);
        var conflict = Version.V10;
        assertThrows(IllegalArgumentException.class, () -> offline.assessRehash(text, conflict));
        assertThrows(IllegalArgumentException.class, () -> offline.assessRehash(text, conflict, charset));
        assertThrows(IllegalArgumentException.class, () -> offline.assessRehash(text, conflict, binary));
        assertThrows(IllegalArgumentException.class, () -> offline.needsRehash(text, conflict));
        assertThrows(IllegalArgumentException.class, () -> offline.needsRehash(text, conflict, charset));
        assertThrows(IllegalArgumentException.class, () -> offline.needsRehash(text, conflict, binary));
        assertThrows(IllegalArgumentException.class, () -> offline.needsRehash(stored, conflict));
        assertThrows(IllegalArgumentException.class, () -> offline.needsRehash(stored, conflict, charset));
        assertThrows(IllegalArgumentException.class, () -> offline.needsRehash(stored, conflict, binary));
        assertThrows(IllegalArgumentException.class, () -> offline.assessRehash("invalid", conflict));
        assertThrows(IllegalArgumentException.class, () -> offline.needsRehash("invalid", conflict, binary));
    }

    @Test
    void unresolvedMetadataRequiresAnExplicitSourceRevisionBeforeReadingTheKeyring() {
        var writer = engine().build();
        var text = writer.hash(INPUT).replace("$v=19", "");
        var stored = PasswordHash.parse(text);
        var reader = engine().version(Version.V10).build();
        assertThrows(IllegalArgumentException.class, () -> reader.assessRehash(stored));
        assertThrows(IllegalArgumentException.class, () -> reader.assessRehash(text));
        assertThrows(IllegalArgumentException.class, () -> reader.needsRehash(text));
        assertThrows(IllegalArgumentException.class, () -> reader.needsRehash(stored));
        assertEquals(VerificationStatus.DISALLOWED, reader.verifyDetailed(INPUT, text).status());
        var keys = new Keys();
        keys.unavailable = true;
        var offline = reader.withKeyring(keys);
        assertThrows(IllegalArgumentException.class, () -> offline.assessRehash(stored));
        var resolved = reader.assessRehash(stored, Version.V13);
        assertTrue(resolved.wouldDowngrade());
        assertFalse(resolved.recommended());
        var policy = VerificationPolicy.builder().versionlessAs(Version.V13).build();
        assertEquals(resolved, reader.toBuilder().verificationPolicy(policy).build().assessRehash(text));
    }

    @Test
    void vetoedRotationKeepsEffectiveProfileEvenWhenTargetCostsIncrease() {
        var keys = new Keys();
        var reader = engine().keyring(keys).saltLength(12).outputLength(24).build();
        var stored = reader.hashParsed(INPUT);
        var veto = VerificationPolicy.builder().rehashPolicy(_ -> false).build();
        var writer = engine().keyring(keys).memory(MemorySize.ofKiB(128)).iterations(3).parallelism(2)
                .verificationPolicy(veto).build();
        var migration = PasswordMigration.builder().source(reader).destination(writer)
                .policy(MigrationPolicy.builder().allowCrossEngineCostReduction(true).build()).build();
        assertEquals(MigrationDeferralReason.POLICY_DECLINED, migration.planRehash(stored).deferralReason().orElseThrow());

        keys.index++;
        var expected = new PasswordProfile(stored.parameters().toBuilder().keyId(keys.currentKeyId()).build(), 12);
        var plan = migration.planRehash(stored).plan().orElseThrow();
        assertTrue(plan.retainsProfile());
        assertFalse(plan.assessment().wouldDowngrade());
        assertEquals(expected, plan.replacementProfile());
        assertFalse(migration.canUpgradeAutomatically(stored.encode()));
        var migrated = migration.verifyAndMigrate(INPUT, stored).replacement().orElseThrow();
        var rotation = writer.verifyAndRehash(INPUT, stored);
        assertTrue(rotation.retainedProfile());
        assertFalse(rotation.wouldDowngrade());
        assertFalse(rotation.downgraded());
        var upgraded = rotation.replacement().orElseThrow();
        assertEquals(expected, PasswordProfile.from(PasswordHash.parse(migrated)));
        assertEquals(expected, PasswordProfile.from(upgraded));
        assertTrue(writer.verify(INPUT, migrated));
        assertTrue(writer.verify(INPUT, upgraded));

        for (var policy : List.of(VerificationPolicy.defaults(), veto.toBuilder().rehashPolicy(_ -> true).build())) {
            var approved = writer.toBuilder().verificationPolicy(policy).build();
            var replacement = approved.verifyAndRehash(INPUT, stored).replacement().orElseThrow();
            assertEquals(128, replacement.parameters().memory().toKiBExact());
            assertEquals(32, replacement.tag().length);
        }
    }

    @Test
    void vetoAlsoCoversLaneOnlyChangesButAllowsIdenticalEffectiveProfiles() {
        var keys = new Keys();
        var writer = engine().keyring(keys).verificationPolicy(VerificationPolicy.builder()
                .rehashPolicy(_ -> false).build()).build();
        var otherLanes = writer.toBuilder().parallelism(2).build().hashParsed(INPUT);
        var same = writer.hashParsed(INPUT);
        keys.index++;
        var migration = PasswordMigration.builder().source(writer).destination(writer).build();
        assertFalse(migration.canUpgradeAutomatically(otherLanes.encode()));
        assertTrue(migration.canUpgradeAutomatically(same.encode()));
        var result = writer.verifyAndRehash(INPUT, otherLanes).replacement().orElseThrow();
        assertEquals(2, result.parameters().parallelism());
    }

    @Test
    void rotationKeepsBothEncodingsWithAndWithoutApprovedCostReduction() {
        var keys = new Keys();
        var writer = engine().keyring(keys).build();
        var reader = writer.toBuilder().memory(MemorySize.ofKiB(128)).build();
        var latin = StandardCharsets.ISO_8859_1;
        var utf8 = StandardCharsets.UTF_8;
        char[] password = {'é'};
        var stored = reader.hashParsed(password, latin);
        keys.index++;
        assertTrue(reader.verify(password, latin, stored));

        var route = PasswordMigration.between(reader, latin, writer, utf8);
        var retained = route.planRehash(stored).plan().orElseThrow();
        var approved = route.toBuilder().policy(MigrationPolicy.builder().allowCrossEngineCostReduction(true).build())
                .build().planRehash(stored).plan().orElseThrow();
        assertTrue(retained.retainsProfile());
        assertFalse(approved.retainsProfile());
        for (var plan : List.of(retained, approved)) {
            assertTrue(plan.charsetChanged());
            assertEquals(latin, plan.sourceCharset().orElseThrow());
            assertEquals(utf8, plan.destinationCharset().orElseThrow());
            assertTrue(writer.verify(password, plan.hashIfRecommended(password).orElseThrow()));
        }
    }
}
