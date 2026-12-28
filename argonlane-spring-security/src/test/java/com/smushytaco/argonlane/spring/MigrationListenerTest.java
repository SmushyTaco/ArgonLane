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
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.*;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.PasswordProfile;
import com.smushytaco.argonlane.platform.FailureReason;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

import static com.smushytaco.argonlane.spring.RouteFixture.PREFIX;
import static com.smushytaco.argonlane.spring.RouteFixture.token;
import static org.junit.jupiter.api.Assertions.*;

/** Verifies the diagnostics delivered by Spring migration callbacks. */
@NullMarked
class MigrationListenerTest {
    @Test
    void listenerKeepsTheRequestedEngineAndRouteOnVeto() {
        var calls = new AtomicInteger();
        var policy = VerificationPolicy.builder().rehashPolicy(context -> {
            calls.incrementAndGet();
            assertEquals(MigrationIntent.ENGINE_AND_ROUTE_CHANGE, context.migrationIntent());
            return false;
        }).build();
        var source = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var writer = source.toBuilder().verificationPolicy(policy).build();
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer))
                .register("old", ArgonLanePasswordVerifier.of(source)).build();
        var stored = "{old}" + source.hash("test".toCharArray());
        var reports = new ArrayList<MigrationReport>();
        var provider = router.authenticationProvider(
                name -> User.withUsername(name).password(stored).roles("USER").build(),
                (_, _, _) -> fail("Policy refused the rewrite"), PasswordProfile.from(writer), reports::add);
        assertTrue(Objects.requireNonNull(provider.authenticate(token("ok"))).isAuthenticated());
        assertEquals(1, calls.get());
        var report = reports.getFirst();
        assertEquals(MigrationDeferralReason.POLICY_DECLINED, report.deferralReason().orElseThrow());
        var comparison = report.assessment().orElseThrow();
        assertEquals(MigrationIntent.ENGINE_AND_ROUTE_CHANGE, comparison.migrationIntent());
        assertTrue(comparison.migrationRequested());
        assertFalse(comparison.recommended());
        assertTrue(comparison.reasons().isEmpty());
    }

    @Test
    void providerReportsTheOriginalComparisonWithoutEvaluatingPolicyTwice() {
        for (boolean approve : List.of(false, true)) {
            var calls = new AtomicInteger();
            var policy = VerificationPolicy.builder().rehashPolicy(_ -> {
                calls.incrementAndGet();
                return approve;
            }).build();
            var writer = Argon2.builder().memory(MemorySize.ofKiB(64)).iterations(2).verificationPolicy(policy).build();
            var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer)).build();
            var stored = PREFIX + writer.toBuilder().memory(MemorySize.ofKiB(128)).iterations(1).build().hash("test".toCharArray());
            var reports = new ArrayList<MigrationReport>();
            var writes = new AtomicInteger();
            var provider = router.authenticationProvider(
                    name -> User.withUsername(name).password(stored).roles("USER").build(),
                    (_, _, _) -> {
                        writes.incrementAndGet();
                        return true;
                    }, PasswordProfile.from(writer), reports::add);
            assertTrue(Objects.requireNonNull(provider.authenticate(token("ok"))).isAuthenticated());
            assertEquals(1, calls.get());
            assertEquals(approve ? 1 : 0, writes.get());
            assertEquals(1, reports.size());
            var report = reports.getFirst();
            assertEquals(approve ? MigrationStatus.MIGRATED : MigrationStatus.DEFERRED, report.status());
            assertTrue(report.wouldDowngrade());
            assertEquals(Set.of(CostReduction.MEMORY), report.reductions());
        }
    }

    @Test
    void providerReportsTheExactConstraintWithoutCredentials() {
        var reader = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var writer = reader.toBuilder().verificationPolicy(
                VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(3)).build()).build();
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer))
                .acceptBareArgon2(ArgonLanePasswordVerifier.of(reader)).build();
        var stored = reader.hash("test".toCharArray());
        var reports = new ArrayList<MigrationReport>();
        var provider = router.authenticationProvider(
                name -> User.withUsername(name).password(stored).roles("USER").build(),
                (_, _, _) -> fail("Deferred update"), PasswordProfile.from(writer), reports::add);
        assertTrue(Objects.requireNonNull(provider.authenticate(token("ok"))).isAuthenticated());
        assertEquals(List.of(new MigrationReport(MigrationStatus.DEFERRED,
                Optional.of(MigrationDeferralReason.PASSWORD_TOO_LONG), Optional.of(PasswordPolicyViolation.PASSWORD_LENGTH),
                Optional.empty(), Set.of(), false, router.verifyAndMigrate("test", stored).assessment())), reports);
        assertTrue(reports.getFirst().assessment().orElseThrow().engineChanged());
        var reason = Optional.of(MigrationDeferralReason.DESTINATION_POLICY_REJECTED);
        var length = Optional.of(PasswordPolicyViolation.PASSWORD_LENGTH);
        var missing = Optional.<PasswordPolicyViolation>empty();
        var noAdmission = Optional.<FailureReason>empty();
        Set<CostReduction> none = Set.of();
        var reduction = Optional.of(MigrationDeferralReason.COST_REDUCTION);
        var lowered = Set.of(CostReduction.MEMORY);
        assertThrows(IllegalArgumentException.class,
                () -> new MigrationReport(MigrationStatus.DEFERRED, reduction, missing, noAdmission, lowered, true));
        var sourceOnly = Optional.of(PasswordPolicyViolation.MISSING_VERSION);
        assertThrows(IllegalArgumentException.class,
                () -> new MigrationReport(MigrationStatus.DEFERRED, reason, sourceOnly, noAdmission, none, false));
        assertThrows(IllegalArgumentException.class,
                () -> new MigrationReport(MigrationStatus.DEFERRED, reduction, missing, noAdmission, none, false));
        assertThrows(IllegalArgumentException.class, () -> new MigrationReport(MigrationStatus.DEFERRED, reason, missing, noAdmission, none, false));
        assertThrows(IllegalArgumentException.class, () -> new MigrationReport(MigrationStatus.DEFERRED, reason, length, noAdmission, none, false));
        assertThrows(IllegalArgumentException.class, () -> new MigrationReport(MigrationStatus.CURRENT, reason, missing, noAdmission, none, false));
    }

    @Test
    void springReportsAdmissionCausesForBothArgonLaneAndThirdPartyRoutes() {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).maxQueuedOperations(0).build()) {
            var writer = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(1008)).build();
            var source = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
            var legacy = new PasswordEncoder() {
                @Override public String encode(@Nullable CharSequence raw) { throw new AssertionError("Read only"); }
                @Override public boolean matches(@Nullable CharSequence raw, @Nullable String stored) {
                    return raw != null && "test".contentEquals(raw) && "legacy".equals(stored);
                }
            };
            var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer))
                    .register("old", source).register("other", legacy).build();
            try (var held = runtime.allocateWorkspace(writer.parameters())) {
                assertEquals(held.allocationSize(), runtime.statistics().chargedMemory());
                for (String stored : List.of("{old}" + source.encode("test"), "{other}legacy")) {
                    var reports = new ArrayList<MigrationReport>();
                    var provider = router.authenticationProvider(
                            name -> User.withUsername(name).password(stored).roles("USER").build(),
                            (_, _, _) -> fail("Unexpected replacement"),
                            PasswordProfile.from(writer), reports::add);
                    assertTrue(Objects.requireNonNull(provider.authenticate(token("ok"))).isAuthenticated());
                    assertEquals(List.of(new MigrationReport(MigrationStatus.DEFERRED,
                            Optional.of(MigrationDeferralReason.ADMISSION_REJECTED), Optional.empty(),
                            Optional.of(FailureReason.QUEUE_FULL), Set.of(), false,
                            router.verifyAndMigrate("test", stored).assessment())), reports);
                    assertEquals(stored.startsWith("{old}"), reports.getFirst().assessment().isPresent());
                }
            }
        }
    }
}
