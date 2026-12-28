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

package com.smushytaco.argonlane.password;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.*;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static com.smushytaco.argonlane.ContractFixture.Keys;
import static com.smushytaco.argonlane.ContractFixture.engine;
import static org.junit.jupiter.api.Assertions.*;

/** Checks verification results, explicit revisions and PHC limits. */
@NullMarked
class VerificationContractTest {
    private static final byte[] INPUT = {97};

    private static final byte[] SALT = new byte[16];

    /** All verification views preserve the same status and policy details, including failed upgrades. */
    @Test
    void verificationOutcomePreservesAuthenticationOnly() {
        var writer = engine().build();
        var stored = writer.hashParsed(INPUT);
        for (var status : VerificationStatus.values()) {
            var violation = status == VerificationStatus.DISALLOWED
                    ? Optional.of(PasswordPolicyViolation.ENCODED_LENGTH) : Optional.<PasswordPolicyViolation>empty();
            var assessment = status == VerificationStatus.MATCH
                    ? Optional.of(writer.assessRehash(stored)) : Optional.<RehashAssessment>empty();
            var assessed = new AssessedVerification(status, assessment, violation);
            for (var result : List.<VerificationOutcome>of(new Verification(status, violation), assessed,
                    new UpgradeResult(assessed, Optional.empty(), false))) {
                assertEquals(status, result.status());
                assertEquals(violation, result.violation());
                assertEquals(status == VerificationStatus.MATCH, result.matches());
                assertEquals(status == VerificationStatus.UNMAPPABLE, result.unmappable());
            }
        }
    }

    @Test
    void exactPhcLengthIsCheckedBeforeComputation() {
        try (var runtime = Argon2Runtime.builder().build()) {
            var keys = new Keys();
            var writer = engine().runtime(runtime).keyring(keys).saltLength(17).outputLength(31)
                    .associatedData(AssociatedData.of(new byte[] {3, 4})).build();
            int size = writer.hash(INPUT).length();
            var limit = writer.verificationPolicy().toBuilder().maxEncodedLength(size).build();
            var exact = writer.toBuilder().verificationPolicy(limit).build();
            exact.validatePasswordHashing();
            assertEquals(size, exact.hash(INPUT).length());
            var smaller = limit.toBuilder().maxEncodedLength(size - 1).build();
            var invalid = writer.toBuilder().verificationPolicy(smaller).build();
            assertThrows(IllegalArgumentException.class, invalid::validatePasswordHashing);
            assertThrows(IllegalArgumentException.class, () -> invalid.hash(INPUT));
            assertEquals(2, runtime.statistics().completedOperations());
            var raw = engine().runtime(runtime).outputLength(4).build();
            assertThrows(IllegalArgumentException.class, raw::validatePasswordHashing);
            assertEquals(4, raw.deriveKey(INPUT, SALT, 4).length);
        }
    }

    @Test
    void copiedPoliciesAndVersionlessRecordsAreExplicit() {
        RehashPolicy custom = _ -> false;
        var policy = VerificationPolicy.builder().allowedAlgorithms(Algorithm.ARGON2ID)
                .allowedVersions(Version.V13).maxEncodedLength(190).maxMemory(MemorySize.ofKiB(1000))
                .maxIterations(4).maxParallelism(3).maxSaltLength(21).maxTagLength(43)
                .maxPasswordSize(MemorySize.ofBytes(123)).acceptUnpeppered(true).versionlessAs(Version.V13)
                .rehashPolicy(custom).build();
        var copy = policy.toBuilder().build();
        assertEquals(Set.of(Algorithm.ARGON2ID), copy.allowedAlgorithms());
        assertEquals(Set.of(Version.V13), copy.allowedVersions());
        assertEquals(190, copy.maxEncodedLength());
        assertEquals(1000, copy.maxMemory().toKiBExact());
        assertEquals(4, copy.maxIterations());
        assertEquals(3, copy.maxParallelism());
        assertEquals(21, copy.maxSaltLength());
        assertEquals(43, copy.maxTagLength());
        assertEquals(123, copy.maxPasswordSize().toBytes());
        assertTrue(copy.acceptUnpeppered());
        assertSame(custom, copy.rehashPolicy().orElseThrow());
        assertEquals(Version.V13, copy.versionlessAs().orElseThrow());
        var reader = engine().verificationPolicy(copy).build();
        var explicit = reader.hashParsed(INPUT);
        var legacy = PasswordHash.parse(explicit.encode().replace("$v=19", ""));
        assertTrue(legacy.explicitVersion().isEmpty());
        assertEquals(Version.V13, explicit.explicitVersion().orElseThrow());
        assertTrue(reader.verify(INPUT, legacy));
        assertFalse(engine().build().verify(INPUT, legacy));
    }

    @Test
    @SuppressWarnings("java:S5961")
    void detailedChecksNeverAssessAndAssessedChecksPreserveDeferredReasons() {
        var calls = new AtomicInteger();
        var reader = engine().verificationPolicy(VerificationPolicy.builder()
                .rehashPolicy(_ -> { calls.incrementAndGet(); return false; }).build()).build();
        var parsed = engine().iterations(1).build().hashParsed(INPUT);
        var encoded = parsed.encode();
        char[] chars = {'a'};
        assertTrue(reader.verifyDetailed(INPUT, encoded).matches());
        assertTrue(reader.verifyDetailed(INPUT, parsed).matches());
        assertTrue(reader.verifyDetailed(chars, encoded).matches());
        assertTrue(reader.verifyDetailed(chars, parsed).matches());
        assertTrue(reader.verifyAndAssess(new byte[0], parsed).assessment().isEmpty());
        assertEquals(VerificationStatus.MALFORMED, reader.verifyAndAssess(chars, "bad").status());
        assertEquals(VerificationStatus.DISALLOWED, reader.verifyAndAssess(INPUT, "a".repeat(513)).status());
        assertEquals(0, calls.get());
        for (var assessed : List.of(reader.verifyAndAssess(INPUT, encoded),
                reader.verifyAndAssess(INPUT, parsed), reader.verifyAndAssess(chars, encoded),
                reader.verifyAndAssess(chars, parsed))) {
            assertTrue(assessed.matches());
            assertTrue(assessed.assessment().isPresent());
            assertFalse(assessed.needsRehash());
            assertEquals(Set.of(RehashReason.ITERATIONS), assessed.reasons());
        }
        assertEquals(4, calls.get());
        var result = reader.verifyAndRehash(INPUT, parsed);
        assertEquals(5, calls.get());
        assertTrue(result.replacement().isEmpty());
        assertEquals(Set.of(RehashReason.ITERATIONS), result.verification().reasons());
        var missing = Optional.<RehashAssessment>empty();
        assertThrows(IllegalArgumentException.class, () -> new AssessedVerification(VerificationStatus.MATCH, missing));
    }

    @Test
    void passwordProfilesRetainSaltSizeAndRequireResolvedVersions() {
        var writer = engine().saltLength(8).outputLength(24).build();
        var stored = writer.hashParsed(INPUT);
        var profile = PasswordProfile.from(stored);
        assertEquals(PasswordProfile.from(writer), profile);
        assertEquals(stored, Argon2.builder().profile(profile).build().hashParsed(INPUT, stored.salt()));
        var implicit = PasswordHash.parse(stored.encode().replace("$v=19", ""));
        assertThrows(IllegalArgumentException.class, () -> PasswordProfile.from(implicit));
        assertEquals(profile, PasswordProfile.from(implicit, Version.V13));
        assertThrows(IllegalArgumentException.class, () -> PasswordProfile.from(stored, Version.V10));
        assertThrows(IllegalArgumentException.class, () -> writer.assessRehash(stored, Version.V10));
        var p = writer.parameters();
        assertThrows(IllegalArgumentException.class, () -> new PasswordProfile(p, 7));
        var raw = p.toBuilder().outputLength(8).build();
        assertThrows(IllegalArgumentException.class, () -> new PasswordProfile(raw, 16));
        assertEquals(16, PasswordProfile.rfc9106LowMemory().saltLength());
        assertEquals(Argon2Parameters.rfc9106HighMemory(), PasswordProfile.rfc9106HighMemory().parameters());
        var defaults = MigrationPolicy.defaults();
        var changed = defaults.toBuilder().allowCrossEngineCostReduction(true).build();
        assertFalse(defaults.allowCrossEngineCostReduction());
        assertEquals(changed, changed.toBuilder().build());
    }

    @Test
    void explicitSourceRevisionUsesTheSamePolicyForTextAndParsedRecords() {
        var original = engine().version(Version.V10).build().hash(INPUT);
        var text = original.replace("$v=16", "");
        var stored = PasswordHash.parse(text);
        var latin = StandardCharsets.ISO_8859_1;
        var binary = PasswordEncoding.binary();
        var contexts = new ArrayList<RehashContext>();
        var policy = VerificationPolicy.builder().rehashPolicy(context -> {
            contexts.add(context);
            return context.sourceEncoding().isBinary();
        }).build();
        var writer = engine().verificationPolicy(policy).build();
        var source = Version.V10;
        assertEquals(writer.assessRehash(stored, source), writer.assessRehash(text, source));
        assertFalse(writer.needsRehash(stored, source));
        assertFalse(writer.needsRehash(text, source));
        assertEquals(writer.assessRehash(stored, source, latin), writer.assessRehash(text, source, latin));
        assertFalse(writer.needsRehash(stored, source, latin));
        assertFalse(writer.needsRehash(text, source, latin));
        assertEquals(writer.assessRehash(stored, source, binary), writer.assessRehash(text, source, binary));
        assertTrue(writer.needsRehash(stored, source, binary));
        assertTrue(writer.needsRehash(text, source, binary));

        assertEquals(12, contexts.size());
        var encodings = List.of(PasswordEncoding.UTF_8, PasswordEncoding.text(latin), binary);
        for (int i = 0; i < contexts.size(); i++) {
            var context = contexts.get(i);
            assertEquals(encodings.get(i / 4), context.sourceEncoding());
            assertEquals(context.sourceEncoding(), context.destinationEncoding());
            assertEquals(source, context.effectiveParameters().version());
            assertEquals(Version.V13, context.target().version());
            assertFalse(context.stored().hasExplicitVersion());
        }
        assertTrue(stored.explicitVersion().isEmpty());
        assertEquals(text, stored.encode());
        assertEquals(VerificationStatus.DISALLOWED, writer.verifyDetailed(INPUT, stored).status());
    }

    @Test
    void normalizedProfilesLeaveRawDerivationVariable() {
        var raw = engine().build();
        var stored = raw.hashParsed(INPUT);
        assertEquals(PasswordProfile.from(stored), PasswordProfile.from(raw));
        assertTrue(raw.parameters().outputLength().isEmpty());
        assertEquals(17, raw.deriveKey(INPUT, SALT, 17).length);
        var profile = PasswordProfile.from(raw);
        assertEquals(Argon2Parameters.DEFAULT_OUTPUT_LENGTH, profile.parameters().outputLength().orElseThrow());
        assertEquals(profile, PasswordProfile.from(engine().profile(profile).build()));
    }
}
