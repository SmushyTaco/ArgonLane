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

package com.smushytaco.argonlane.bench.password;

import com.smushytaco.argonlane.bench.adapter.AdapterBenchmark;
import com.smushytaco.argonlane.bench.adapter.RoutedTextBenchmark;
import com.smushytaco.argonlane.bench.support.BenchmarkChecks;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.migration.CostReduction;
import com.smushytaco.argonlane.migration.RehashReason;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.Verification;
import com.smushytaco.argonlane.password.VerificationStatus;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Protects timed verification paths against measuring rejected or otherwise unexpected operations. */
@NullMarked
class VerificationBenchmarkTest {
    /** Write benchmarks must derive usable records with their advertised salt and tag sizes. */
    @Test
    void passwordWriteFixtures() {
        var writes = new PasswordWriteBenchmark();
        writes.check();
        var explicit = writes.explicitSalt();
        assertEquals(16, explicit.saltLength());
        assertEquals(32, explicit.tagLength());
        var large = writes.wideRecord();
        assertEquals(32, large.saltLength());
        assertEquals(64, large.tagLength());
        assertFalse(writes.keyedWrite().keyId().isEmpty());
        assertTrue(writes.publicFactory().keyId().isEmpty());
    }

    /** All PHC benchmark combinations must retain their original canonical spelling. */
    @Test
    void phcFixturesRoundTrip() {
        var fixture = new PhcParsingBenchmark();
        for (var revision : new String[]{"omitted", "16", "19"}) {
            fixture.revision = revision;
            for (var metadata : new String[]{"none", "keyid", "data", "both", "maximum"}) {
                fixture.metadata = metadata;
                fixture.setup();
                var formatted = fixture.encode();
                assertEquals(fixture.parse().encodedLength(), formatted.length());
                assertEquals(formatted, fixture.roundTrip());
            }
        }
    }

    /** Unexpected results must fail even when JVM assertions are disabled. */
    @Test
    void checksRequireTheExactOutcome() {
        assertTrue(BenchmarkChecks.verified(true));
        assertThrows(AssertionError.class, () -> BenchmarkChecks.verified(false));
        for (var status : VerificationStatus.values()) {
            var result = status == VerificationStatus.DISALLOWED
                    ? new Verification(status, Optional.of(PasswordPolicyViolation.PASSWORD_LENGTH))
                    : new Verification(status);
            assertSame(result, BenchmarkChecks.expect(result, status));
            for (var expected : VerificationStatus.values()) {
                if (status != expected)
                    assertThrows(AssertionError.class, () -> BenchmarkChecks.expect(result, expected));
            }
        }
    }

    /** Ensures repeated benchmark calls exercise successful operations and reusable scratch. */
    @Test
    void adapterFixtureRemainsValidAfterRepeatedCalls() {
        var fixture = new AdapterBenchmark();
        try {
            fixture.checkFixture();
            fixture.checkFixture();
        } finally {
            fixture.close();
        }
    }

    /** Both encodings and sizes must exercise successful authentication without a rewrite. */
    @Test
    void routedTextFixturesAuthenticate() {
        var fixture = new RoutedTextBenchmark();
        for (var encoding : new String[]{"UTF8", "LATIN1"}) {
            fixture.encoding = encoding;
            for (int groups : new int[]{1, 819}) {
                fixture.groups = groups;
                fixture.setup();
                assertTrue(fixture.verify().authenticated());
            }
        }
    }

    /** Ensures the timed recommendation paths agree for all synthetic records. */
    @Test
    void rehashAssessmentProfilesExerciseExpectedDecisions() {
        var fixture = new RehashAssessmentBenchmark();
        for (var profile : new String[]{"current", "historical", "versionless", "rotation", "rotationVeto", "mixedRotation"}) {
            fixture.profile = profile;
            fixture.setup();
            var assessed = fixture.explicit();
            assertEquals(fixture.inferred(), assessed);
            assertEquals(assessed, fixture.plan().assessment().orElseThrow());
            assertEquals(fixture.encodedExplicit(), assessed);
            assertEquals(assessed.recommended(), fixture.needsExplicit());
            assertEquals(!profile.equals("current"), assessed.recommended());
            boolean rotation = profile.equals("rotation") || profile.equals("rotationVeto") || profile.equals("mixedRotation");
            assertEquals(rotation, assessed.requiresKeyRotation());
            assertEquals(rotation, assessed.wouldDowngrade());
            if (profile.equals("mixedRotation")) {
                assertEquals(Set.of(RehashReason.MEMORY, RehashReason.OUTPUT_LENGTH, RehashReason.KEY_ROTATION),
                        assessed.reasons());
                assertEquals(Set.of(CostReduction.ITERATIONS, CostReduction.SALT_LENGTH), assessed.reductions());
            }
            assertEquals(rotation, fixture.plan().plan().orElseThrow().retainsProfile());
        }
    }

    /** Supplies the low-cost profile normally injected by JMH. */
    @SuppressWarnings("DataFlowIssue")
    private static ParsedVerificationBenchmark smallFixture() {
        var fixture = new ParsedVerificationBenchmark();
        fixture.memoryKiB = 64;
        fixture.cacheSize = "1MiB";
        fixture.lanes = 1;
        fixture.passes = 1;
        fixture.workers = 1;
        return fixture;
    }

    /** Exercise the timed methods again after setup with current and historical profiles. */
    @Test
    void verificationFixtureChecksTightAndAutomaticCacheLimits() {
        for (var size : new String[]{"1MiB", "1MiB + 63B", "auto"}) {
            var fixture = smallFixture();
            fixture.memoryKiB = 1024;
            fixture.cacheSize = size;
            fixture.setup();
            try {
                assertTrue(fixture.verify());
            } finally {
                fixture.close();
            }
        }
    }

    /** The tag-size sweep must measure the requested record on every verification route. */
    @Test
    void tagLengthsRoundTripForOwnedAndParsedRecords() {
        for (int size : new int[]{16, 32, 64}) {
            var fixture = smallFixture();
            fixture.tagBytes = size;
            fixture.saltBytes = size == 64 ? 32 : 16;
            fixture.setup();
            try {
                assertEquals(size, fixture.parse().tagLength());
                assertEquals(fixture.saltBytes, fixture.parse().saltLength());
                assertTrue(fixture.verify());
                assertTrue(fixture.verifyEncoded());
                assertTrue(fixture.verifySpring());
                assertEquals(VerificationStatus.MISMATCH, fixture.verifyMismatch().status());
            } finally {
                fixture.close();
            }
        }
    }

    @Test
    void measuredPathsCheckMatchesAndMismatches() {
        for (boolean fixed : new boolean[]{false, true}) {
            for (boolean historical : new boolean[]{false, true}) {
                for (boolean keyed : new boolean[]{false, true}) {
                    var fixture = smallFixture();
                    fixture.fixed = fixed;
                    fixture.historical = historical;
                    fixture.keyed = keyed;
                    fixture.context = true;
                    fixture.observed = true;
                    fixture.setup();
                    try {
                        assertTrue(fixture.verify());
                        assertTrue(fixture.verifyEncoded());
                        assertTrue(fixture.verifySpring());
                        assertEquals(VerificationStatus.MISMATCH, fixture.verifyMismatch().status());
                        assertTrue(fixture.verify());
                    } finally {
                        fixture.close();
                    }
                }
            }
        }
    }

    /** Exercise both source revisions, including revision-only differences and omitted metadata. */
    @Test
    void revisionMatrixUsesTheConfiguredSource() {
        for (var revision : Version.values()) {
            for (boolean versionless : new boolean[]{false, true}) {
                for (boolean historical : new boolean[]{false, true}) {
                    var fixture = smallFixture();
                    fixture.revision = revision;
                    fixture.versionless = versionless;
                    fixture.historical = historical;
                    fixture.setup();
                    try {
                        var passwordHash = fixture.parse();
                        assertEquals(!versionless, passwordHash.hasExplicitVersion());
                        assertEquals(revision, passwordHash.parameters(revision).version());
                        assertTrue(fixture.verify());
                        assertTrue(fixture.verifyEncoded());
                        assertTrue(fixture.verifySpring());
                        assertEquals(VerificationStatus.MISMATCH, fixture.verifyMismatch().status());
                    } finally {
                        fixture.close();
                    }
                }
            }
        }
    }

    /** Expected policy rejections remain distinct from a completed mismatch. */
    @Test
    void oversizedFixtureIsDisallowed() {
        var fixture = new PasswordLimitBenchmark();
        fixture.units = 1366;
        try {
            fixture.setup();
            var refusal = fixture.reject();
            assertEquals(VerificationStatus.DISALLOWED, refusal.status());
            assertEquals(Optional.of(PasswordPolicyViolation.PASSWORD_LENGTH), refusal.violation());
        } finally {
            fixture.close();
        }
    }
}
