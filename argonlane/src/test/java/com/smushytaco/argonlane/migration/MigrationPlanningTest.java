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
import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.password.VerificationStatus;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Checks route permissions, source revisions and preflight decisions. */
@NullMarked
class MigrationPlanningTest {
    private final Argon2 sourceEngine = MigrationFixture.newEngine();

    private void rejected(PasswordPolicyViolation violation, VerificationPolicy.Builder limits) {
        var engine = sourceEngine.toBuilder().verificationPolicy(limits.build()).build();
        assertEquals(violation, assertThrows(PasswordPolicyException.class, engine::validatePasswordHashing).violation());
    }

    private static void assertDisallowed(Argon2 reader, Argon2 writer, PasswordHash hash,
            PasswordPolicyViolation expected) {
        var migration = PasswordMigration.builder().source(reader).destination(writer).build();
        var decision = migration.planRehash(hash);
        assertEquals(MigrationDecision.Status.SOURCE_DISALLOWED, decision.status());
        assertEquals(expected, decision.sourceViolation().orElseThrow());
        assertTrue(decision.assessment().isEmpty());
        assertTrue(decision.plan().isEmpty());
        assertTrue(decision.deferralReason().isEmpty());
        assertTrue(decision.violation().isEmpty());
        assertFalse(migration.canUpgradeAutomatically(hash.encode()));
        assertFalse(migration.canUpgradeAutomatically(hash));
        assertFalse(migration.verifyAndMigrate(new byte[] {7}, hash).authenticated());
    }

    @Test
    void permissionsAreIndependentEvenWithoutAPublicPepperIdentifier() {
        try (var pepper = Secret.copyOf(new byte[] {1, 2})) {
            var source = sourceEngine.toBuilder().secret(pepper).associatedData(AssociatedData.of(new byte[] {1})).build();
            var password = "test".toCharArray();
            var stored = source.hashParsed(password);
            var builder = PasswordMigration.builder().source(source)
                    .destination(sourceEngine.toBuilder().memory(MemorySize.ofKiB(128)).build());
            var guarded = builder.build();
            assertTrue(stored.parameters().keyId().isEmpty());
            assertFalse(guarded.canUpgradeAutomatically(stored.encode()));
            assertFalse(guarded.canUpgradeAutomatically(stored));
            assertTrue(guarded.planRehash(stored).plan().isEmpty());
            assertEquals(MigrationStatus.AUTHENTICATION_FAILED,
                    guarded.verifyAndMigrate("wrong".toCharArray(), stored).status());
            assertEquals(MigrationDeferralReason.PEPPER_REMOVAL,
                    guarded.verifyAndMigrate(password, stored).deferralReason().orElseThrow());
            var permissions = MigrationPolicy.builder().allowPepperRemoval(true);
            var contextual = builder.policy(permissions.build()).build();
            assertEquals(MigrationDeferralReason.ASSOCIATED_DATA_CHANGE,
                    contextual.verifyAndMigrate(password, stored.encode()).deferralReason().orElseThrow());
            var weaker = builder.destination(sourceEngine.toBuilder().memory(MemorySize.ofKiB(32)).build())
                    .policy(permissions.allowAssociatedDataChange(true).build()).build();
            assertEquals(MigrationDeferralReason.COST_REDUCTION,
                    weaker.verifyAndMigrate(password, stored).deferralReason().orElseThrow());
            var permitted = builder.policy(permissions.allowCrossEngineCostReduction(true).build()).build();
            var result = permitted.verifyAndMigrate(password, stored);
            assertEquals(MigrationStatus.MIGRATED, result.status());
            assertTrue(sourceEngine.verify(password, result.replacement().orElseThrow()));
            assertTrue(permitted.planRehash(stored).plan().orElseThrow().assessment().recommended());
            assertTrue(guarded.planRehash(stored).plan().isEmpty());
        }
    }

    @Test
    void versionlessV10NeedsBothAnInterpretationAndPermissionBeforeMigrationToV13() {
        var password = new byte[] {7};
        var legacy = sourceEngine.toBuilder().version(Version.V10).build().hash(password);
        var stored = PasswordHash.parse(legacy.replace("$v=16", ""));
        assertTrue(stored.explicitVersion().isEmpty());
        assertDisallowed(sourceEngine, sourceEngine, stored, PasswordPolicyViolation.MISSING_VERSION);

        var policy = VerificationPolicy.builder().versionlessAs(Version.V10);
        var restricted = sourceEngine.toBuilder().verificationPolicy(policy.build()).build();
        assertDisallowed(restricted, restricted, stored, PasswordPolicyViolation.VERSION);
        assertEquals(VerificationStatus.DISALLOWED, restricted.verifyDetailed(password, stored).status());

        var permitted = policy.allowedVersions(Version.V10, Version.V13).build();
        var engine = sourceEngine.toBuilder().verificationPolicy(permitted).build();
        assertTrue(engine.verify(password, legacy));
        var migration = PasswordMigration.within(engine);
        var mismatch = migration.verifyAndMigrate(new byte[] {8}, stored);
        assertFalse(mismatch.authenticated());
        assertTrue(mismatch.replacement().isEmpty());

        var result = migration.verifyAndMigrate(password, stored.encode());
        assertEquals(MigrationStatus.MIGRATED, result.status());
        var replacement = PasswordHash.parse(result.replacement().orElseThrow());
        assertEquals(Optional.of(Version.V13), replacement.explicitVersion());
        assertTrue(sourceEngine.verify(password, replacement));
        assertEquals(MigrationStatus.CURRENT, migration.verifyAndMigrate(password, replacement).status());
    }

    @Test
    void resolvesVersionOnSourceAndChoosesOneKeyOnlyAfterAuthentication() {
        var source = sourceEngine.toBuilder().verificationPolicy(VerificationPolicy.builder()
                .versionlessAs(Version.V13).build()).build();
        var bytes = new byte[] {1, 2, 3};
        var stored = PasswordHash.parse(source.hash(bytes).replace("$v=19", ""));
        var calls = new AtomicInteger();
        var writer = sourceEngine.toBuilder().keyring(new PepperKeyring() {
            @Override public KeyId currentKeyId() {
                bytes[0] = 8;
                return KeyId.of(new byte[] {(byte) calls.incrementAndGet()});
            }

            @Override public Optional<Secret> open(KeyId id) {
                return Optional.of(Secret.copyOf(id.bytes()));
            }
        }).build();
        var builder = PasswordMigration.builder().source(sourceEngine).destination(writer);
        assertTrue(builder.build().planRehash(stored).plan().isEmpty());
        var migration = builder.source(source).build();
        assertFalse(migration.verifyAndMigrate(new byte[] {4}, stored).authenticated());
        assertFalse(migration.verifyAndMigrate(bytes, "malformed").authenticated());
        assertEquals(0, calls.get());
        var result = migration.verifyAndMigrate(bytes, stored.encode());
        assertEquals(1, calls.get());
        var replacement = PasswordHash.parse(result.replacement().orElseThrow());
        assertTrue(writer.verify(new byte[] {1, 2, 3}, replacement));
        assertFalse(writer.verify(bytes, replacement));
        assertFalse(result.toString().contains(replacement.encode()));
    }

    @Test
    void allPolicyFailuresHavePreciseReasons() {
        rejected(PasswordPolicyViolation.ALGORITHM, VerificationPolicy.builder().allowedAlgorithms(Algorithm.ARGON2I));
        rejected(PasswordPolicyViolation.VERSION, VerificationPolicy.builder().allowedVersions(Version.V10));
        rejected(PasswordPolicyViolation.MEMORY_COST, VerificationPolicy.builder().maxMemory(MemorySize.ofKiB(32)));
        rejected(PasswordPolicyViolation.ITERATIONS, VerificationPolicy.builder().maxIterations(1));
        rejected(PasswordPolicyViolation.PARALLELISM, VerificationPolicy.builder().maxParallelism(1));
        rejected(PasswordPolicyViolation.SALT_LENGTH, VerificationPolicy.builder().maxSaltLength(8));
        rejected(PasswordPolicyViolation.OUTPUT_LENGTH, VerificationPolicy.builder().maxTagLength(16));
        rejected(PasswordPolicyViolation.ENCODED_LENGTH, VerificationPolicy.builder().maxEncodedLength(20));
        var limited = sourceEngine.toBuilder().verificationPolicy(VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(2)).build()).build();
        var bytes = new byte[3];
        var salt = sourceEngine.generateSalt();
        var other = sourceEngine.parameters().toBuilder().associatedData(AssociatedData.of(new byte[] {2})).build();
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH,
                assertThrows(PasswordPolicyException.class, () -> limited.hash(bytes)).violation());
        assertEquals(PasswordPolicyViolation.ASSOCIATED_DATA,
                assertThrows(PasswordPolicyException.class, () -> sourceEngine.hashCustom(bytes, salt, other)).violation());
        assertEquals(VerificationStatus.DISALLOWED, limited.verifyDetailed(bytes, sourceEngine.hash(bytes)).status());
    }

    @Test
    void rejectedSourceMetadataCannotReachTheWriter() {
        var password = new byte[] {7};
        var stored = sourceEngine.hashParsed(password);
        var calls = new AtomicInteger();
        var writer = sourceEngine.toBuilder().keyring(new PepperKeyring() {
            @Override public KeyId currentKeyId() {
                calls.incrementAndGet();
                return KeyId.of(new byte[] {1});
            }

            @Override public Optional<Secret> open(KeyId id) {
                throw new AssertionError("No write key should be opened");
            }
        }).verificationPolicy(VerificationPolicy.builder().rehashPolicy(_ -> {
            calls.incrementAndGet();
            return true;
        }).build()).build();
        var checks = Map.of(
                PasswordPolicyViolation.MEMORY_COST, VerificationPolicy.builder().maxMemory(MemorySize.ofKiB(32)),
                PasswordPolicyViolation.ITERATIONS, VerificationPolicy.builder().maxIterations(1),
                PasswordPolicyViolation.PARALLELISM, VerificationPolicy.builder().maxParallelism(1),
                PasswordPolicyViolation.SALT_LENGTH, VerificationPolicy.builder().maxSaltLength(8),
                PasswordPolicyViolation.OUTPUT_LENGTH, VerificationPolicy.builder().maxTagLength(16),
                PasswordPolicyViolation.ENCODED_LENGTH, VerificationPolicy.builder().maxEncodedLength(stored.encode().length() - 1),
                PasswordPolicyViolation.ALGORITHM, VerificationPolicy.builder().allowedAlgorithms(Algorithm.ARGON2I),
                PasswordPolicyViolation.VERSION, VerificationPolicy.builder().allowedVersions(Version.V10));
        checks.forEach((expected, policy) -> {
            var reader = sourceEngine.toBuilder().verificationPolicy(policy.build()).build();
            assertEquals(VerificationStatus.DISALLOWED, reader.verifyDetailed(password, stored).status());
            assertDisallowed(reader, writer, stored, expected);
        });
        var context = sourceEngine.toBuilder().associatedData(AssociatedData.of(new byte[] {1})).build();
        assertDisallowed(context, writer, stored, PasswordPolicyViolation.ASSOCIATED_DATA);
        var legacy = PasswordHash.parse(stored.encode().replace("$v=19", ""));
        assertDisallowed(sourceEngine, writer, legacy, PasswordPolicyViolation.MISSING_VERSION);
        assertDisallowed(writer, writer, stored, PasswordPolicyViolation.MISSING_KEY_ID);
        assertEquals(VerificationStatus.UNKNOWN_KEY_ID, writer.verifyDetailed(password, stored).status());
        assertEquals(0, calls.get());
    }

    @Test
    void planningDistinguishesCurrentRecommendedAndDeferredRecords() {
        var hash = sourceEngine.hashParsed(new byte[] {7});
        var builder = PasswordMigration.builder().source(sourceEngine);
        var current = builder.destination(sourceEngine).build().planRehash(hash);
        assertEquals(MigrationDecision.Status.CURRENT, current.status());
        assertFalse(current.plan().orElseThrow().assessment().recommended());
        var writer = sourceEngine.toBuilder().memory(MemorySize.ofKiB(128)).build();
        var recommended = builder.destination(writer).build().planRehash(hash);
        assertEquals(MigrationDecision.Status.RECOMMENDED, recommended.status());
        assertTrue(recommended.plan().orElseThrow().assessment().recommended());
        assertTrue(recommended.deferralReason().isEmpty());
        var strict = writer.toBuilder().verificationPolicy(VerificationPolicy.builder().maxMemory(MemorySize.ofKiB(64)).build()).build();
        var migration = builder.destination(strict).build();
        var deferred = migration.planRehash(hash);
        assertEquals(MigrationDecision.Status.DEFERRED, deferred.status());
        assertTrue(deferred.plan().isEmpty());
        assertEquals(MigrationDeferralReason.DESTINATION_POLICY_REJECTED, deferred.deferralReason().orElseThrow());
        assertEquals(PasswordPolicyViolation.MEMORY_COST, deferred.violation().orElseThrow());
        var outcome = migration.verifyAndMigrate(new byte[] {7}, hash);
        assertEquals(deferred.violation(), outcome.violation());
        assertTrue(deferred.assessment().orElseThrow().recommended());
        assertEquals(deferred.assessment(), outcome.assessment());
        assertFalse(migration.canUpgradeAutomatically(hash.encode()));
        assertFalse(migration.canUpgradeAutomatically(hash));
    }

    @Test
    void factoriesDistinguishSameEngineChecksFromOneTimeRouteChanges() {
        var password = new byte[] {3};
        var current = sourceEngine.hashParsed(password);
        var within = PasswordMigration.within(sourceEngine);
        assertEquals(MigrationStatus.CURRENT, within.verifyAndMigrate(password, current).status());
        assertThrows(IllegalArgumentException.class, () -> PasswordMigration.between(sourceEngine, sourceEngine));

        var writer = sourceEngine.toBuilder().build();
        var move = PasswordMigration.between(sourceEngine, writer);
        var result = move.verifyAndMigrate(password, current);
        assertEquals(MigrationStatus.MIGRATED, result.status());
        var stored = result.replacement().orElseThrow();
        assertEquals(MigrationStatus.CURRENT, PasswordMigration.within(writer).verifyAndMigrate(password, stored).status());
        var alias = PasswordMigration.builder().source(sourceEngine).destination(sourceEngine).routeChanged(true).build();
        assertEquals(MigrationStatus.MIGRATED, alias.verifyAndMigrate(password, current).status());
    }

    /** All eight combinations must have distinct reasons, even for equal profiles and ASCII input. */
    @Test
    void engineRouteAndCharsetChangesAreIndependent() {
        var input = "test".toCharArray();
        var hash = sourceEngine.hashParsed(input);
        var other = sourceEngine.toBuilder().build();
        for (boolean separate : new boolean[]{false, true}) {
            for (boolean route : new boolean[]{false, true}) {
                for (boolean transcode : new boolean[]{false, true}) {
                    var expected = EnumSet.noneOf(RehashReason.class);
                    if (separate) expected.add(RehashReason.ENGINE_CHANGE);
                    if (route) expected.add(RehashReason.ROUTE_CHANGE);
                    if (transcode) expected.add(RehashReason.CHARSET_CHANGE);
                    var migration = PasswordMigration.builder().source(sourceEngine).destination(separate ? other : sourceEngine)
                            .routeChanged(route).sourceCharset(transcode ? StandardCharsets.ISO_8859_1 : StandardCharsets.UTF_8)
                            .build();
                    var decision = migration.planRehash(hash);
                    var plan = decision.plan().orElseThrow();
                    var assessment = plan.assessment();
                    assertSame(assessment, decision.assessment().orElseThrow());
                    assertEquals(expected, assessment.reasons());
                    assertEquals(separate, assessment.engineChanged());
                    assertEquals(route, assessment.routeChanged());
                    assertEquals(transcode, assessment.charsetChanged());
                    assertEquals(plan.charsetChanged(), assessment.charsetChanged());
                    var context = new RehashContext(hash, hash.parameters(), sourceEngine.parameters(),
                            sourceEngine.saltLength(), false, assessment.migrationIntent(),
                            plan.sourceEncoding(), plan.destinationEncoding());
                    assertEquals(!expected.isEmpty(), context.migrationRequested());
                    assertEquals(context.migrationRequested(), assessment.migrationRequested());
                    assertEquals(!expected.isEmpty(), assessment.recommended());
                    var result = migration.verifyAndMigrate(input, hash);
                    assertEquals(expected.isEmpty() ? MigrationStatus.CURRENT : MigrationStatus.MIGRATED, result.status());
                    assertEquals(assessment, result.assessment().orElseThrow());
                    assertTrue(result.deferralReason().isEmpty());
                }
            }
        }
    }

    /** Route and charset changes alone cannot authorize lower costs, even with cross-engine permission. */
    @Test
    void localMigrationDoesNotApproveReductions() {
        var stronger = sourceEngine.toBuilder().iterations(3).build();
        var stored = stronger.hashParsed("test".toCharArray());
        var permission = MigrationPolicy.builder().allowCrossEngineCostReduction(true).build();
        var local = PasswordMigration.within(sourceEngine, StandardCharsets.ISO_8859_1, StandardCharsets.UTF_8)
                .toBuilder().routeChanged(true).policy(permission).build();
        var refused = local.planRehash(stored);
        assertEquals(MigrationDeferralReason.COST_REDUCTION, refused.deferralReason().orElseThrow());
        assertTrue(refused.plan().isEmpty());
        var comparison = refused.assessment().orElseThrow();
        assertEquals(MigrationIntent.ROUTE_CHANGE, comparison.migrationIntent());
        assertFalse(comparison.routeChanged());
        assertTrue(comparison.charsetChanged());
        assertTrue(comparison.migrationRequested());
        var approved = local.toBuilder().source(stronger).build().planRehash(stored).plan().orElseThrow();
        assertEquals(Set.of(RehashReason.ENGINE_CHANGE, RehashReason.ROUTE_CHANGE, RehashReason.CHARSET_CHANGE),
                approved.assessment().reasons());
        assertEquals(Set.of(CostReduction.ITERATIONS), approved.assessment().reductions());
    }

    @Test
    void policiesSeeIntentExactlyOnceBeforeEachDecision() {
        var password = "test".toCharArray();
        var hash = sourceEngine.hashParsed(password);
        var seen = new ArrayList<MigrationIntent>();
        var policy = VerificationPolicy.builder().rehashPolicy(context -> {
            seen.add(context.migrationIntent());
            assertTrue(context.reasons().isEmpty());
            assertEquals(context.migrationIntent() != MigrationIntent.NONE, context.migrationRequested());
            return context.migrationRequested() && !context.wouldDowngrade();
        }).build();
        var writer = sourceEngine.toBuilder().verificationPolicy(policy).build();
        assertFalse(writer.assessRehash(hash).recommended());
        assertEquals(List.of(MigrationIntent.NONE), seen);
        for (var intent : MigrationIntent.values()) {
            boolean separate = intent == MigrationIntent.ENGINE_CHANGE || intent == MigrationIntent.ENGINE_AND_ROUTE_CHANGE;
            boolean route = intent == MigrationIntent.ROUTE_CHANGE || intent == MigrationIntent.ENGINE_AND_ROUTE_CHANGE;
            var migration = PasswordMigration.builder().source(separate ? sourceEngine : writer)
                    .destination(writer).routeChanged(route).build();
            seen.clear();
            var assessment = migration.planRehash(hash).plan().orElseThrow().assessment();
            assertEquals(List.of(intent), seen);
            assertEquals(intent, assessment.migrationIntent());
            assertEquals(separate, assessment.engineChanged());
            assertEquals(route, assessment.routeChanged());
            assertFalse(assessment.charsetChanged());
            assertEquals(intent != MigrationIntent.NONE, assessment.migrationRequested());
            assertEquals(intent != MigrationIntent.NONE, assessment.reasons().contains(RehashReason.CUSTOM_POLICY));
            seen.clear();
            assertEquals(intent == MigrationIntent.NONE ? MigrationStatus.CURRENT : MigrationStatus.MIGRATED,
                    migration.verifyAndMigrate(password, hash).status());
            assertEquals(List.of(intent), seen);
            seen.clear();
            assertFalse(migration.verifyAndMigrate("wrong".toCharArray(), hash).authenticated());
            assertTrue(seen.isEmpty());
        }
    }

    @Test
    void aRewriteRequestDoesNotOverrideThePolicyVeto() {
        var policy = VerificationPolicy.builder().rehashPolicy(context -> {
            assertTrue(context.migrationRequested());
            assertTrue(context.wouldDowngrade());
            return false;
        }).build();
        var writer = sourceEngine.toBuilder().memory(MemorySize.ofKiB(32)).verificationPolicy(policy).build();
        var migration = PasswordMigration.builder().source(sourceEngine).destination(writer)
                .policy(MigrationPolicy.builder().allowCrossEngineCostReduction(true).build()).build();
        var hash = sourceEngine.hashParsed("test".toCharArray());
        assertEquals(MigrationDeferralReason.POLICY_DECLINED, migration.planRehash(hash).deferralReason().orElseThrow());
        assertEquals(MigrationDeferralReason.POLICY_DECLINED,
                migration.verifyAndMigrate("test".toCharArray(), hash).deferralReason().orElseThrow());
    }

    @Test
    void policyComparesEffectivePhcProfilesWithoutChangingRawLengths() {
        var callbacks = new AtomicInteger();
        var rule = VerificationPolicy.builder().versionlessAs(Version.V13).rehashPolicy(context -> {
            callbacks.incrementAndGet();
            assertEquals(Version.V13, context.sourceProfile().parameters().version());
            assertEquals(context.effectiveParameters(), context.target());
            assertEquals(32, context.target().outputLength().orElseThrow());
            return !context.sourceProfile().equals(context.targetProfile());
        }).build();
        var writer = sourceEngine.toBuilder().verificationPolicy(rule).build();
        var password = "test".toCharArray();
        var current = writer.hashParsed(password);
        assertTrue(writer.verifyAndRehash(password, current).replacement().isEmpty());
        assertTrue(writer.verifyAndRehash(password, current.encode().replace("$v=19", "")).replacement().isEmpty());
        var shortSalt = writer.hashParsed(password, new byte[8]);
        var replacement = writer.verifyAndRehash(password, shortSalt).replacement().orElseThrow();
        assertEquals(writer.saltLength(), replacement.salt().length);
        assertTrue(writer.verifyAndRehash(password, replacement).replacement().isEmpty());
        assertEquals(4, callbacks.get());
        assertTrue(writer.parameters().outputLength().isEmpty());
        assertEquals(48, writer.deriveKey(password, current.salt(), 48).length);
    }

    @Test
    void rawOnlyOutputRemainsInspectableBeforePolicyPreflight() {
        var rule = VerificationPolicy.builder().rehashPolicy(context -> {
            assertEquals(4, context.target().outputLength().orElseThrow());
            assertEquals(PasswordPolicyViolation.OUTPUT_LENGTH,
                    assertThrows(PasswordPolicyException.class, context::targetProfile).violation());
            return true;
        }).build();
        var writer = sourceEngine.toBuilder().outputLength(4).verificationPolicy(rule).build();
        var migration = PasswordMigration.builder().source(sourceEngine).destination(writer).build();
        var password = new byte[] {1};
        var hash = sourceEngine.hashParsed(password);
        var decision = migration.planRehash(hash);
        assertEquals(PasswordPolicyViolation.OUTPUT_LENGTH, decision.violation().orElseThrow());
        assertTrue(decision.sourceViolation().isEmpty());
        assertEquals(Set.of(CostReduction.OUTPUT_LENGTH), decision.reductions());
        var refused = migration.verifyAndMigrate(password, hash);
        assertEquals(PasswordPolicyViolation.OUTPUT_LENGTH, refused.violation().orElseThrow());
        assertEquals(decision.reductions(), refused.reductions());
    }
}
