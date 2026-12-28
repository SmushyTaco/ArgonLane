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
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordEncoding;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.password.VerificationStatus;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/** Checks the profile and rotation snapshots passed to rehash callbacks. */
@NullMarked
class RehashPolicyTest {
    private static final Argon2 ENGINE = Argon2.builder().memory(MemorySize.ofKiB(64)).parallelism(1).build();
    private final byte[] salt = new byte[16];
    private final byte[] password = {1, 2, 3};

    /** Only the immutable unchanged assessment is reused across matching calls. */
    @Test
    void planningAndUpgradeReuseTheEffectiveOutputLength() {
        var variable = ENGINE.toBuilder().variableOutputLength().build();
        var fixed = ENGINE.toBuilder().outputLength(32).build();
        var stored = variable.hashParsed(password, salt);
        for (var engine : List.of(variable, fixed)) {
            var migration = PasswordMigration.within(engine);
            var unchanged = engine.assessRehash(stored);
            var decision = migration.planRehash(stored);
            assertEquals(MigrationDecision.Status.CURRENT, decision.status());
            assertSame(unchanged, decision.assessment().orElseThrow());
            assertEquals(32, decision.plan().orElseThrow().replacementProfile().tagLength());
            var upgrade = engine.verifyAndRehash(password, stored);
            assertTrue(upgrade.replacement().isEmpty());
            assertSame(unchanged, upgrade.verification().assessment().orElseThrow());
        }
        assertTrue(variable.parameters().outputLength().isEmpty());
        assertEquals(32, fixed.parameters().outputLength().orElseThrow());
    }

    /** Profile reuse must not mask differences outside the derived cost parameters. */
    @Test
    void normalizedPlanningPreservesReasonsAndReductions() {
        var policy = VerificationPolicy.builder().versionlessAs(Version.V13).build();
        var engine = ENGINE.toBuilder().variableOutputLength().verificationPolicy(policy).build();
        var migration = PasswordMigration.within(engine);
        var parameters = engine.parameters();
        var stored = PasswordHash.of(parameters, salt, new byte[32]);
        var omitted = PasswordHash.parse(stored.encode().replace("$v=19", ""));
        var shortSalt = PasswordHash.of(parameters, new byte[12], new byte[32]);
        var shortTag = PasswordHash.of(parameters, salt, new byte[16]);
        var longTag = PasswordHash.of(parameters, salt, new byte[48]);
        assertEquals(Set.of(RehashReason.VERSION), migration.planRehash(omitted).assessment().orElseThrow().reasons());
        assertEquals(Set.of(RehashReason.SALT_LENGTH), migration.planRehash(shortSalt).assessment().orElseThrow().reasons());
        assertEquals(Set.of(RehashReason.OUTPUT_LENGTH), migration.planRehash(shortTag).assessment().orElseThrow().reasons());
        assertEquals(Set.of(CostReduction.OUTPUT_LENGTH), migration.planRehash(longTag).reductions());
        var transcode = PasswordMigration.within(engine, StandardCharsets.ISO_8859_1, StandardCharsets.UTF_8);
        assertEquals(Set.of(RehashReason.CHARSET_CHANGE), transcode.planRehash(stored).assessment().orElseThrow().reasons());
    }

    /** Mixed bidirectional changes keep version presence separate from revision ordering. */
    @Test
    void defaultAndCallbackComparisonsAgreeOnMixedProfiles() {
        var source = ENGINE.parameters().toBuilder().memory(MemorySize.ofKiB(32)).iterations(4)
                .outputLength(24).version(Version.V13).build();
        var stored = PasswordHash.of(source, new byte[24], new byte[24]);
        var omitted = PasswordHash.parse(stored.encode().replace("$v=19", ""));
        for (var revision : Version.values()) {
            var target = ENGINE.toBuilder().version(revision).outputLength(32).build();
            for (var hash : List.of(stored, omitted)) {
                var reasons = EnumSet.of(RehashReason.MEMORY, RehashReason.OUTPUT_LENGTH);
                var reductions = EnumSet.of(CostReduction.ITERATIONS, CostReduction.SALT_LENGTH);
                if (!hash.hasExplicitVersion() || revision == Version.V10) reasons.add(RehashReason.VERSION);
                if (revision == Version.V10) reductions.add(CostReduction.VERSION);
                var direct = target.assessRehash(hash, Version.V13);
                assertEquals(reasons, direct.reasons());
                assertEquals(reductions, direct.reductions());
                assertFalse(direct.recommended());
                var calls = new AtomicInteger();
                var custom = target.toBuilder().verificationPolicy(VerificationPolicy.builder()
                        .rehashPolicy(context -> {
                            calls.incrementAndGet();
                            assertEquals(reasons, context.reasons());
                            assertEquals(reductions, context.reductions());
                            return false;
                        }).build()).build();
                assertEquals(direct, custom.assessRehash(hash, Version.V13));
                assertEquals(1, calls.get());
            }
        }
    }

    /** Custom decisions must still be made for every call, even on identical inputs. */
    @Test
    void matchingProfileDoesNotCachePolicyDecisions() {
        var calls = new AtomicInteger();
        var policy = VerificationPolicy.builder().rehashPolicy(context -> {
            assertEquals(32, context.target().outputLength().orElseThrow());
            return calls.incrementAndGet() == 2;
        }).build();
        var engine = ENGINE.toBuilder().variableOutputLength().verificationPolicy(policy).build();
        var migration = PasswordMigration.within(engine);
        var stored = PasswordHash.of(engine.parameters(), salt, new byte[32]);
        assertEquals(MigrationDecision.Status.CURRENT, migration.planRehash(stored).status());
        assertEquals(MigrationDecision.Status.RECOMMENDED, migration.planRehash(stored).status());
        assertEquals(2, calls.get());
    }

    /** Parsed records, cached assessments and policy contexts enforce the same revision rule. */
    @Test
    void explicitVersionConflictsAgreeAcrossProfilesAndEntryPoints() {
        var target = ENGINE.parameters().toBuilder().outputLength(32).build();
        for (var revision : Version.values()) {
            var other = revision == Version.V13 ? Version.V10 : Version.V13;
            var engine = ENGINE.toBuilder().version(other).outputLength(32).build();
            for (long iterations : new long[]{target.iterations(), target.iterations() + 1}) {
                var source = target.toBuilder().version(revision).iterations(iterations).build();
                var stored = PasswordHash.of(source, salt, new byte[32]);
                var conflict = source.toBuilder().version(other).build();
                var direct = assertThrows(IllegalArgumentException.class, () -> stored.parameters(other));
                var context = assertThrows(IllegalArgumentException.class,
                        () -> new RehashContext(stored, conflict, target, salt.length, false, MigrationIntent.NONE));
                var assessment = assertThrows(IllegalArgumentException.class, () -> engine.assessRehash(stored, other));
                assertEquals("Source revision conflicts with explicit version", direct.getMessage());
                assertEquals(direct.getMessage(), context.getMessage());
                assertEquals(direct.getMessage(), assessment.getMessage());
                assertEquals(source, stored.parameters(revision));
                var omitted = PasswordHash.parse(stored.encode().replace("$v=" + revision.number(), ""));
                assertEquals(conflict, omitted.parameters(other));
                assertTrue(engine.assessRehash(omitted, other).reasons().contains(RehashReason.VERSION));
            }
        }
    }

    /** The policy sees the original encoding exactly once per match and never sees a failed attempt. */
    @Test
    void assessmentCompletionPreservesEncodingAndSkipsFailedAttempts() {
        var seen = new ArrayList<PasswordEncoding>();
        var policy = VerificationPolicy.builder().rehashPolicy(context -> {
            assertEquals(context.sourceEncoding(), context.destinationEncoding());
            seen.add(context.sourceEncoding());
            return false;
        }).build();
        var reader = ENGINE.toBuilder().verificationPolicy(policy).build();
        var charset = StandardCharsets.ISO_8859_1;
        var text = "café";
        var bytes = text.getBytes(charset);
        var stored = reader.hashParsed(bytes, salt);
        var binary = reader.verifyAndAssess(bytes, stored);
        assertTrue(binary.matches());
        assertEquals(binary, reader.verifyAndAssess(text.toCharArray(), charset, stored));
        var wrong = reader.verifyAndAssess(new byte[bytes.length], stored);
        assertEquals(VerificationStatus.MISMATCH, wrong.status());
        assertEquals(wrong, reader.verifyAndAssess(new char[text.length()], charset, stored));
        var unmappable = reader.verifyAndAssess(text.toCharArray(), StandardCharsets.US_ASCII, stored);
        assertEquals(VerificationStatus.UNMAPPABLE, unmappable.status());
        assertTrue(unmappable.assessment().isEmpty());
        assertEquals(List.of(PasswordEncoding.binary(), PasswordEncoding.text(charset)), seen);
    }

    /** Requires a policy callback and clears its context so the next operation must supply its own. */
    private static RehashContext takeContext(AtomicReference<@Nullable RehashContext> observed) {
        var context = observed.getAndSet(null);
        assertNotNull(context, "Expected the rehash policy to run");
        return context;
    }

    /** Matching metadata can reuse resolved parameters, including when the caller supplies a missing revision. */
    @Test
    void matchingRevisionReusesTheProfileWithoutChangingTheRecord() {
        var observed = new AtomicReference<@Nullable RehashContext>();
        var policy = VerificationPolicy.builder().versionlessAs(Version.V10).rehashPolicy(context -> {
            observed.set(context);
            return false;
        }).build();
        var engine = ENGINE.toBuilder().outputLength(32).verificationPolicy(policy).build();
        var stored = PasswordHash.of(engine.parameters(), salt, new byte[32]);
        assertFalse(engine.needsRehash(stored, Version.V13));
        assertSame(engine.parameters(), takeContext(observed).effectiveParameters());

        var omitted = PasswordHash.parse(stored.encode().replace("$v=19", ""));
        engine.assessRehash(omitted, Version.V13, PasswordEncoding.binary());
        var context = takeContext(observed);
        assertSame(engine.parameters(), context.effectiveParameters());
        assertSame(omitted, context.stored());
        assertFalse(omitted.hasExplicitVersion());
        engine.assessRehash(omitted);
        assertEquals(Version.V10, takeContext(observed).effectiveParameters().version());
        engine.assessRehash(omitted, Version.V10);
        assertEquals(Version.V10, takeContext(observed).effectiveParameters().version());
    }

    /** Checking a profile without reconstructing it must still reject every inconsistent field. */
    @Test
    void contextRequiresAnExactSourceProfile() {
        var source = ENGINE.parameters().toBuilder().outputLength(32).build();
        var stored = PasswordHash.of(source, salt, new byte[32]);
        for (var mismatch : List.of(
                source.toBuilder().algorithm(Algorithm.ARGON2I).build(),
                source.toBuilder().version(Version.V10).build(),
                source.toBuilder().memory(MemorySize.ofKiB(128)).build(),
                source.toBuilder().iterations(1).build(),
                source.toBuilder().parallelism(2).build(),
                source.toBuilder().outputLength(16).build(),
                source.toBuilder().variableOutputLength().build(),
                source.toBuilder().keyId(KeyId.of(new byte[] {1})).build(),
                source.toBuilder().associatedData(AssociatedData.of(new byte[] {2})).build())) {
            assertThrows(IllegalArgumentException.class,
                    () -> new RehashContext(stored, mismatch, source, salt.length, false, MigrationIntent.NONE));
        }
    }

    /** Empty, single and multiple observations stay immutable regardless of the snapshot path. */
    @Test
    void snapshotsPreserveAllChangesAndRejectMutation() {
        var current = ENGINE.parameters().toBuilder().outputLength(32).build();
        var matched = PasswordHash.of(current, salt, new byte[32]);
        var unchanged = ENGINE.assessRehash(matched, Version.V13);
        assertTrue(unchanged.reasons().isEmpty());
        assertTrue(unchanged.reductions().isEmpty());
        assertThrows(UnsupportedOperationException.class, unchanged.reasons()::clear);
        assertThrows(UnsupportedOperationException.class, unchanged.reductions()::clear);

        var mixed = current.toBuilder().iterations(1).memory(MemorySize.ofKiB(128)).build();
        var single = ENGINE.assessRehash(PasswordHash.of(mixed, salt, new byte[32]), Version.V13);
        assertEquals(Set.of(RehashReason.ITERATIONS), single.reasons());
        assertEquals(Set.of(CostReduction.MEMORY), single.reductions());
        assertThrows(UnsupportedOperationException.class, single.reasons()::clear);
        assertThrows(UnsupportedOperationException.class, single.reductions()::clear);

        var shorter = mixed.toBuilder().outputLength(16).build();
        var multiple = ENGINE.assessRehash(PasswordHash.of(shorter, new byte[24], new byte[16]), Version.V13);
        assertEquals(Set.of(RehashReason.ITERATIONS, RehashReason.OUTPUT_LENGTH), multiple.reasons());
        assertEquals(Set.of(CostReduction.MEMORY, CostReduction.SALT_LENGTH), multiple.reductions());
        assertThrows(UnsupportedOperationException.class, multiple.reasons()::clear);
        assertThrows(UnsupportedOperationException.class, multiple.reductions()::clear);
    }

    /** A supplied version matching the writer must still agree with the record before key selection. */
    @Test
    void matchingWriterCannotMaskAConflictingStoredRevision() {
        var old = ENGINE.parameters().toBuilder().version(Version.V10).build();
        var stored = PasswordHash.of(old, salt, new byte[32]);
        var engine = ENGINE.withKeyring(new PepperKeyring() {
            @Override public KeyId currentKeyId() {
                throw new AssertionError("Selected a key before validating the source");
            }

            @Override public Optional<Secret> open(KeyId id) {
                throw new AssertionError("Opened a key during assessment");
            }
        });
        var text = stored.encode();
        var binary = PasswordEncoding.binary();
        assertThrows(IllegalArgumentException.class, () -> engine.assessRehash(stored, Version.V13));
        assertThrows(IllegalArgumentException.class, () -> engine.needsRehash(text, Version.V13, binary));
    }

    /** Direct assessment keeps the original cost reductions even when rotation would retain the profile. */
    @Test
    void explicitRotationSelectsOneKeyAndRunsPolicyOncePerAssessment() {
        var selections = new AtomicInteger();
        var policies = new AtomicInteger();
        var current = KeyId.of(new byte[] {2});
        var old = ENGINE.parameters().toBuilder().keyId(KeyId.of(new byte[] {1})).iterations(4).build();
        var stored = PasswordHash.of(old, salt, new byte[32]);
        var ring = new PepperKeyring() {
            @Override public KeyId currentKeyId() {
                selections.incrementAndGet();
                return current;
            }

            @Override public Optional<Secret> open(KeyId id) {
                throw new AssertionError("Metadata must not open keys");
            }
        };
        var policy = VerificationPolicy.builder().rehashPolicy(context -> {
            policies.incrementAndGet();
            assertEquals(stored.parameters(), context.effectiveParameters());
            assertEquals(current, context.target().keyId());
            assertTrue(context.sourceEncoding().isBinary());
            assertEquals(context.sourceEncoding(), context.destinationEncoding());
            return false;
        }).build();
        var engine = ENGINE.toBuilder().keyring(ring).verificationPolicy(policy).build();
        var binary = PasswordEncoding.binary();
        var assessment = engine.assessRehash(stored, Version.V13, binary);
        assertEquals(Set.of(CostReduction.ITERATIONS), assessment.reductions());
        assertTrue(assessment.requiresKeyRotation());
        assertTrue(assessment.recommended());
        assertEquals(1, selections.get());
        assertEquals(1, policies.get());
        assertEquals(assessment, engine.assessRehash(stored, binary));
        assertTrue(engine.needsRehash(stored, Version.V13, binary));
        assertEquals(3, selections.get());
        assertEquals(3, policies.get());
    }

    /** Rotation compares effective lengths while retaining the selected ID and any stronger tag. */
    @Test
    void rotationComparesNormalizedTargetsWithoutReusingTheWriteKey() {
        var selections = new AtomicInteger();
        var ring = new PepperKeyring() {
            @Override public KeyId currentKeyId() {
                return KeyId.of(new byte[]{(byte) selections.incrementAndGet()});
            }

            @Override public Optional<Secret> open(KeyId id) {
                throw new AssertionError("Planning must not open a key");
            }
        };
        var policies = new AtomicInteger();
        var veto = VerificationPolicy.builder().rehashPolicy(context -> {
            policies.incrementAndGet();
            assertEquals(32L, context.target().outputLength().orElseThrow());
            assertArrayEquals(new byte[]{(byte) selections.get()}, context.target().keyId().bytes());
            return false;
        }).build();
        var original = ENGINE.parameters().toBuilder().variableOutputLength().keyId(KeyId.of(new byte[]{0})).build();
        int calls = 0;
        for (var policy : List.of(VerificationPolicy.defaults(), veto)) {
            var writer = ENGINE.toBuilder().variableOutputLength().keyring(ring).verificationPolicy(policy).build();
            var migration = PasswordMigration.within(writer);
            for (int length : new int[]{32, 48}) {
                var stored = PasswordHash.of(original, salt, new byte[length]);
                var plan = migration.planRehash(stored).plan().orElseThrow();
                var replacement = plan.replacementProfile();
                assertTrue(plan.assessment().requiresKeyRotation());
                assertEquals(length > 32, plan.retainsProfile());
                assertEquals(length, replacement.tagLength());
                calls++;
                assertEquals(calls, selections.get());
                assertArrayEquals(new byte[]{(byte) calls}, replacement.parameters().keyId().bytes());
                assertTrue(writer.parameters().outputLength().isEmpty());
            }
        }
        assertEquals(2, policies.get());
    }

    @Test
    void rotationUsesOneSnapshotForPolicyAndReplacement() {
        var calls = new AtomicInteger();
        var observed = new AtomicReference<@Nullable RehashContext>();
        var ring = new PepperKeyring() {
            @Override public KeyId currentKeyId() {
                return KeyId.of(new byte[] {(byte) (calls.getAndIncrement() % 2 + 1)});
            }

            @Override public Optional<Secret> open(KeyId id) {
                return Optional.of(Secret.copyOf(id.bytes()));
            }
        };
        var policy = VerificationPolicy.builder().rehashPolicy(context -> {
            observed.set(context);
            return false;
        }).build();
        var engine = ENGINE.toBuilder().keyring(ring).verificationPolicy(policy).build();
        var original = engine.hashParsed(password);
        var result = engine.verifyAndRehash(password, original);
        var upgraded = result.replacement().orElseThrow();
        assertEquals(2, calls.get());
        var context = takeContext(observed);
        assertEquals(Set.of(RehashReason.KEY_ROTATION), context.reasons());
        assertEquals(context.target().keyId(), upgraded.parameters().keyId());
        assertArrayEquals(new byte[] {2}, upgraded.parameters().keyId().bytes());
        assertTrue(engine.verify(password, upgraded));
        assertEquals(2, calls.get());
        assertArrayEquals(ENGINE.deriveKey(password, salt, 16),
                engine.toBuilder().withoutSecret().build().deriveKey(password, salt, 16));
    }

    @Test
    void callbackSeesEffectiveVersionAndFrozenReasons() {
        var passwordHash = ENGINE.hash(password).replace("$v=19", "");
        var captured = new AtomicReference<@Nullable RehashContext>();
        var policy = VerificationPolicy.builder().versionlessAs(Version.V13)
                .rehashPolicy(context -> { captured.set(context); return true; }).build();
        var engine = ENGINE.toBuilder().saltLength(24).verificationPolicy(policy).build();
        assertTrue(engine.verifyAndRehash(password, passwordHash).replacement().isPresent());
        var context = takeContext(captured);
        assertFalse(context.stored().hasExplicitVersion());
        assertEquals(Version.V13, context.effectiveParameters().version());
        assertEquals(24, context.targetSaltLength());
        var reasons = context.reasons();
        assertTrue(reasons.contains(RehashReason.SALT_LENGTH));
        assertThrows(UnsupportedOperationException.class, reasons::clear);
        var reset = policy.toBuilder().rejectVersionless().defaultRehashPolicy().build();
        assertTrue(reset.rehashPolicy().isEmpty());
        assertTrue(reset.versionlessAs().isEmpty());
        assertFalse(engine.toBuilder().verificationPolicy(reset).build().verify(password, passwordHash));
    }
}
