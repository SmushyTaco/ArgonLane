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

package com.smushytaco.argonlane.spring;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.*;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.PasswordProfile;
import com.smushytaco.argonlane.platform.FailureReason;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.userdetails.User;

import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

import static com.smushytaco.argonlane.spring.RouteFixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** Checks migration reports for invalid or contradictory outcomes. */
@NullMarked
class MigrationReportTest {
    @Test
    void springReportDistinguishesRetainedApprovedAndRejectedRotationWrites() {
        var keys = new Keys();
        var source = Argon2.builder().keyring(keys).memory(MemorySize.ofKiB(128)).build();
        var stored = "{legacy}" + source.hash("test".toCharArray());
        keys.index++;
        for (var mode : List.of("retain", "approve", "reject")) {
            boolean approve = mode.equals("approve");
            boolean reject = mode.equals("reject");
            var limits = VerificationPolicy.builder().maxMemory(MemorySize.ofKiB(reject ? 64 : 128)).build();
            var writer = source.toBuilder().memory(MemorySize.ofKiB(64)).verificationPolicy(limits).build();
            var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer))
                    .register("legacy", ArgonLanePasswordVerifier.of(source))
                    .migrationPolicy(MigrationPolicy.builder().allowCrossEngineCostReduction(approve).build()).build();
            var reports = new ArrayList<MigrationReport>();
            var updated = new AtomicReference<@Nullable String>();
            var provider = router.authenticationProvider(
                    name -> User.withUsername(name).password(stored).roles("USER").build(),
                    (_, _, next) -> updated.compareAndSet(null, next),
                    PasswordProfile.from(writer), reports::add);
            keys.reads = 0;
            assertTrue(Objects.requireNonNull(provider.authenticate(token("ok"))).isAuthenticated());
            assertEquals(1, keys.reads);
            assertEquals(1, reports.size());
            var report = reports.getFirst();
            assertEquals(Set.of(CostReduction.MEMORY), report.reductions());
            assertTrue(report.wouldDowngrade());
            assertEquals(mode.equals("retain"), report.retainedProfile());
            assertTrue(report.assessment().orElseThrow().requiresKeyRotation());
            assertEquals(report.reductions(), report.assessment().orElseThrow().reductions());
            assertEquals(approve, report.downgraded());
            assertEquals(approve ? report.reductions() : Set.of(), report.appliedReductions());
            if (reject) {
                assertNull(updated.get());
                assertEquals(MigrationStatus.DEFERRED, report.status());
                assertEquals(PasswordPolicyViolation.MEMORY_COST, report.violation().orElseThrow());
            } else {
                assertEquals(MigrationStatus.MIGRATED, report.status());
                var encoded = updated.get();
                assertNotNull(encoded);
                var replacement = PasswordHash.parse(encoded.substring(PREFIX.length()));
                assertEquals(approve ? 64 : 128, replacement.memory().toKiBExact());
            }
        }
    }

    @Test
    void anUnrepresentableDestinationDefersWithoutHidingCallbackFailures() {
        var keys = new Keys();
        var source = Argon2.builder().keyring(keys).memory(MemorySize.ofKiB(64)).build();
        var stored = source.hash("test".toCharArray());
        var policy = VerificationPolicy.builder().maxEncodedLength(stored.length()).build();
        var writer = source.toBuilder().verificationPolicy(policy).build();
        var direct = ArgonLanePasswordEncoder.of(writer);
        var router = ArgonLaneEncoders.delegating(direct).build();
        keys.wide = true;
        assertTrue(router.matches("test", PREFIX + stored));
        var result = router.verifyAndMigrate("test", PREFIX + stored);
        assertTrue(result.authenticated());
        assertEquals(MigrationDeferralReason.DESTINATION_POLICY_REJECTED, result.deferralReason().orElseThrow());
        assertTrue(result.replacement().isEmpty());
        assertEquals(PasswordPolicyViolation.ENCODED_LENGTH, result.violation().orElseThrow());
        var reports = new ArrayList<MigrationReport>();
        var provider = router.authenticationProvider(
                name -> User.withUsername(name).password(PREFIX + stored).roles("USER").build(),
                (_, _, _) -> fail("Unexpected write"), PasswordProfile.from(writer), reports::add);
        assertTrue(Objects.requireNonNull(provider.authenticate(token("ok"))).isAuthenticated());
        assertEquals(List.of(new MigrationReport(MigrationStatus.DEFERRED,
                Optional.of(MigrationDeferralReason.DESTINATION_POLICY_REJECTED),
                Optional.of(PasswordPolicyViolation.ENCODED_LENGTH), Optional.empty(), Set.of(), false, result.assessment())), reports);
        assertTrue(reports.getFirst().assessment().orElseThrow().recommended());
        assertEquals(PasswordPolicyViolation.ENCODED_LENGTH,
                assertThrows(PasswordPolicyException.class, () -> direct.encode("test")).violation());
        var bug = new IllegalArgumentException("callback failed");
        var custom = VerificationPolicy.builder().rehashPolicy(_ -> { throw bug; }).build();
        var failing = ArgonLanePasswordEncoder.of(source.toBuilder().verificationPolicy(custom).build());
        var route = ArgonLaneEncoders.delegating(failing).build();
        var tagged = PREFIX + stored;
        assertSame(bug, assertThrows(IllegalArgumentException.class, () -> route.verifyAndMigrate("test", tagged)));
    }

    @Test
    void earlyReportSummariesCannotReportReductions() {
        var reduced = Set.of(CostReduction.ITERATIONS);
        var violation = Optional.<PasswordPolicyViolation>empty();
        var admission = Optional.<FailureReason>empty();
        for (var cause : List.of(MigrationDeferralReason.INVALID_TEXT, MigrationDeferralReason.PEPPER_REMOVAL,
                MigrationDeferralReason.ASSOCIATED_DATA_CHANGE)) {
            var reason = Optional.of(cause);
            assertThrows(IllegalArgumentException.class, () -> new MigrationReport(
                    MigrationStatus.DEFERRED, reason, violation, admission, reduced, false), cause.name());
            var early = new MigrationReport(MigrationStatus.DEFERRED, reason, violation, admission, Set.of(), false);
            assertFalse(early.wouldDowngrade());
        }
        var late = new MigrationReport(MigrationStatus.DEFERRED, Optional.of(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE),
                violation, admission, reduced, false);
        assertTrue(late.wouldDowngrade());
        assertTrue(late.appliedReductions().isEmpty());
    }

    @Test
    void reportRequiresConsistentComparisonMetadata() {
        var reason = Optional.<MigrationDeferralReason>empty();
        var violation = Optional.<PasswordPolicyViolation>empty();
        var admission = Optional.<FailureReason>empty();
        var none = Set.<CostReduction>of();
        var reduced = Set.of(CostReduction.MEMORY);
        var rewrite = Optional.of(new RehashAssessment(Set.of(RehashReason.ENGINE_CHANGE), true, none));
        var approved = Optional.of(new RehashAssessment(Set.of(RehashReason.CUSTOM_POLICY), true, reduced));
        var declined = Optional.of(new RehashAssessment(Set.of(), false, reduced, MigrationIntent.ROUTE_CHANGE));
        for (var cause : Set.of(MigrationDeferralReason.POLICY_DECLINED, MigrationDeferralReason.COST_REDUCTION)) {
            var refusal = Optional.of(cause);
            assertThrows(IllegalArgumentException.class, () -> new MigrationReport(
                    MigrationStatus.DEFERRED, refusal, violation, admission, reduced, false, approved));
            var report = new MigrationReport(MigrationStatus.DEFERRED, refusal, violation, admission, reduced, false, declined);
            assertEquals(declined, report.assessment());
        }
        var late = Optional.of(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE);
        assertThrows(IllegalArgumentException.class, () -> new MigrationReport(
                MigrationStatus.DEFERRED, late, violation, admission, reduced, false, declined));
        var report = new MigrationReport(MigrationStatus.DEFERRED, late, violation, admission, reduced, false, approved);
        assertEquals(approved, report.assessment());
        var current = Optional.of(new RehashAssessment(Set.of(), false, none));
        assertThrows(IllegalArgumentException.class, () -> new MigrationReport(
                MigrationStatus.MIGRATED, reason, violation, admission, none, false, current));
        assertThrows(IllegalArgumentException.class, () -> new MigrationReport(
                MigrationStatus.CURRENT, reason, violation, admission, none, false, rewrite));
        assertThrows(IllegalArgumentException.class, () -> new MigrationReport(
                MigrationStatus.CURRENT, reason, violation, admission, reduced, false, current));
        assertThrows(IllegalArgumentException.class, () -> new MigrationReport(
                MigrationStatus.MIGRATED, reason, violation, admission, none, true, rewrite));
    }

    @Test
    void reportsRequireMatchingAdmissionDetails() {
        var refused = Optional.of(MigrationDeferralReason.ADMISSION_REJECTED);
        var noViolation = Optional.<PasswordPolicyViolation>empty();
        var missing = Optional.<FailureReason>empty();
        var invalid = Optional.of(FailureReason.KEY_PROVIDER);
        Set<CostReduction> none = Set.of();
        assertThrows(IllegalArgumentException.class,
                () -> new MigrationReport(MigrationStatus.DEFERRED, refused, noViolation, missing, none, false));
        assertThrows(IllegalArgumentException.class,
                () -> new MigrationReport(MigrationStatus.DEFERRED, refused, noViolation, invalid, none, false));
    }
}
