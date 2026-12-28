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
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.exception.AdmissionTimeoutException;
import com.smushytaco.argonlane.exception.Argon2Exception;
import com.smushytaco.argonlane.exception.PepperProviderException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.*;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.PasswordProfile;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.spring.exception.StaleCredentialException;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;

import java.security.SecureRandom;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static com.smushytaco.argonlane.spring.RouteFixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** Exercises credential rotation, write permissions and failed updates. */
@NullMarked
class CredentialUpdateTest {
    @Test
    void vetoedMigrationRotatesOnceAndPreservesTheSourceProfile() {
        var keys = new Keys();
        var seen = new AtomicReference<@Nullable KeyId>();
        var policy = VerificationPolicy.builder().rehashPolicy(context -> {
            seen.set(context.target().keyId());
            return false;
        }).build();
        var writer = Argon2.builder().keyring(keys).memory(MemorySize.ofKiB(64)).verificationPolicy(policy).build();
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer)).build();
        var strong = writer.toBuilder().memory(MemorySize.ofKiB(128)).saltLength(24).outputLength(48).build();
        var smaller = writer.toBuilder().memory(MemorySize.ofKiB(32)).saltLength(12).outputLength(16).build();
        for (var source : List.of(strong, smaller, writer)) {
            keys.advance = false;
            var hash = source.hashParsed("test".toCharArray());
            var stored = PREFIX + hash.encode();
            keys.index++;
            assertEquals(source == writer, router.upgradeEncoding(stored));
            keys.reads = 0;
            keys.advance = true;
            seen.set(null);
            var result = router.verifyAndMigrate("test", stored);
            assertEquals(1, keys.reads);
            assertEquals(source == strong, result.wouldDowngrade());
            assertEquals(source != writer, result.retainedProfile());
            assertFalse(result.downgraded());
            assertTrue(result.appliedReductions().isEmpty());
            assertEquals(source == strong
                    ? Set.of(CostReduction.MEMORY, CostReduction.SALT_LENGTH, CostReduction.OUTPUT_LENGTH)
                    : Set.of(), result.reductions());
            var replacement = result.replacement().orElseThrow();
            var parsed = PasswordHash.parse(replacement.substring(PREFIX.length()));
            var targetKeyId = Objects.requireNonNull(seen.get(), "Rehash policy did not capture the target key ID");
            assertEquals(hash.parameters().toBuilder().keyId(targetKeyId).build(), parsed.parameters());
            assertEquals(hash.salt().length, parsed.salt().length);
            assertTrue(router.matches("test", replacement));
        }
    }

    @Test
    void staleUpdateStopsSiblingAndParentProviders() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var hash = engine.hash("test".toCharArray());
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(engine))
                .acceptBareArgon2().upgradeLegacyIds(true).build();
        var fallbackReads = new AtomicInteger();
        var writes = new AtomicInteger();
        UserDetailsService users = name -> User.withUsername(name).password(hash).roles("USER").build();
        var provider = router.authenticationProvider(users, (_, _, _) -> {
            writes.incrementAndGet();
            return false;
        }, PasswordProfile.from(engine));
        var fallback = ArgonLanePasswordVerifier.of(engine).authenticationProvider(name -> {
            fallbackReads.incrementAndGet();
            return users.loadUserByUsername(name);
        });
        var manager = new ProviderManager(List.of(provider, fallback), new ProviderManager(fallback));
        var request = token("user");
        assertThrows(StaleCredentialException.class, () -> manager.authenticate(request));
        assertEquals(1, writes.get());
        assertEquals(0, fallbackReads.get());
        var authentication = fallback.authenticate(token("user"));
        assertNotNull(authentication);
        assertTrue(authentication.isAuthenticated());
    }

    @Test
    void automaticUpgradePreflightsTheSelectedKeyBeforeDaoRequestsAReplacement() {
        var keys = new Keys();
        var source = Argon2.builder().memory(MemorySize.ofKiB(64)).keyring(keys).build();
        var stored = source.hash("test".toCharArray());
        var policy = VerificationPolicy.builder().maxEncodedLength(stored.length()).build();
        var direct = ArgonLanePasswordEncoder.of(source.toBuilder().verificationPolicy(policy).build());
        var router = ArgonLaneEncoders.delegating(direct).build();
        var dao = new DaoAuthenticationProvider(name -> User.withUsername(name)
                .password(stored).roles("USER").build());
        dao.setPasswordEncoder(direct);
        dao.setUserDetailsPasswordService((_, _) -> {
            throw new AssertionError("No valid replacement fits");
        });
        assertTrue(dao.authenticate(token("user")).isAuthenticated());
        keys.index++;
        keys.reads = 0;
        assertTrue(direct.upgradeEncoding(stored));
        assertEquals(1, keys.reads);
        keys.wide = true;
        assertFalse(direct.upgradeEncoding(stored));
        assertFalse(router.upgradeEncoding(PREFIX + stored));
        assertTrue(dao.authenticate(token("user")).isAuthenticated());
        keys.offline = true;
        assertFalse(direct.upgradeEncoding(stored));
        assertFalse(router.upgradeEncoding(PREFIX + stored));
        assertTrue(dao.authenticate(token("user")).isAuthenticated());
    }

    @Test
    void rotationHonorsCrossEncoderPermissionWithoutChangingSameRouteProtection() {
        var keys = new Keys();
        var legacy = Argon2.builder().memory(MemorySize.ofKiB(128)).keyring(keys).build();
        var original = legacy.hash("test".toCharArray());
        var stored = "{old}" + original;
        var policy = VerificationPolicy.builder().maxMemory(MemorySize.ofKiB(64)).build();
        var engine = legacy.toBuilder().memory(MemorySize.ofKiB(64)).verificationPolicy(policy).build();
        var direct = ArgonLanePasswordEncoder.of(engine);
        var source = ArgonLanePasswordEncoder.of(legacy);
        var routes = ArgonLaneEncoders.delegating(direct).register("old", source);
        var permissions = MigrationPolicy.builder().allowCrossEngineCostReduction(true).build();
        keys.index++;
        var conservative = routes.build();
        assertFalse(conservative.upgradeEncoding(stored));
        assertEquals(MigrationDeferralReason.DESTINATION_POLICY_REJECTED,
                conservative.verifyAndMigrate("test", stored).deferralReason().orElseThrow());
        var approved = routes.migrationPolicy(permissions).build();
        assertTrue(approved.upgradeEncoding(stored));
        keys.reads = 0;
        keys.advance = true;
        var result = approved.verifyAndMigrate("test", stored);
        assertEquals(1, keys.reads);
        var next = result.replacement().orElseThrow();
        var parsed = PasswordHash.parse(next.substring(PREFIX.length()));
        assertEquals(64, parsed.parameters().memory().toKiBExact());
        assertEquals(KeyId.of(new byte[] {2}), parsed.parameters().keyId());
        assertTrue(approved.matches("test", next));
        keys.advance = false;
        var unrestricted = ArgonLanePasswordEncoder.of(legacy.toBuilder().memory(MemorySize.ofKiB(64)).build());
        var sameRoute = ArgonLaneEncoders.delegating(unrestricted).migrationPolicy(permissions).build();
        assertFalse(sameRoute.upgradeEncoding(PREFIX + original));
        var rotated = sameRoute.verifyAndMigrate("test", PREFIX + original).replacement().orElseThrow();
        assertEquals(128, PasswordHash.parse(rotated.substring(PREFIX.length())).parameters().memory().toKiBExact());
        var veto = policy.toBuilder().rehashPolicy(_ -> false).build();
        var protectedWriter = ArgonLanePasswordEncoder.of(engine.toBuilder().verificationPolicy(veto).build());
        var protectedRoute = ArgonLaneEncoders.delegating(protectedWriter)
                .register("old", source).migrationPolicy(permissions).build();
        assertFalse(protectedRoute.upgradeEncoding(stored));
        assertEquals(MigrationDeferralReason.DESTINATION_POLICY_REJECTED,
                protectedRoute.verifyAndMigrate("test", stored).deferralReason().orElseThrow());
    }

    @Test
    void retiredKeyringNeedsOnlyHistoricalKeysAndCannotSilentlyLoseProtection() {
        var keys = new Keys();
        var old = Argon2.builder().memory(MemorySize.ofKiB(64)).keyring(keys).build();
        var stored = "{old}" + old.hash("test".toCharArray());
        keys.offline = true;
        keys.reads = 0;
        var verifier = ArgonLanePasswordVerifier.of(old);
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(128)).build();
        var routes = ArgonLaneEncoders.delegating(writer).register("old", verifier);
        var guarded = routes.build();
        assertTrue(guarded.matches("test", stored));
        assertFalse(guarded.upgradeEncoding(stored));
        assertFalse(guarded.verifyAndMigrate("wrong", stored).authenticated());
        assertEquals(MigrationDeferralReason.PEPPER_REMOVAL,
                guarded.verifyAndMigrate("test", stored).deferralReason().orElseThrow());
        var allowed = routes.migrationPolicy(MigrationPolicy.builder().allowPepperRemoval(true).build()).build();
        assertTrue(allowed.upgradeEncoding(stored));
        var replacement = allowed.verifyAndMigrate("test", stored).replacement().orElseThrow();
        assertTrue(replacement.startsWith(PREFIX + "$argon2"));
        assertTrue(allowed.matches("test", replacement));
        assertEquals(0, keys.reads);
    }

    @Test
    void automaticUpgradeHonorsSourceMetadataBeforeChoosingAKey() {
        var keys = new Keys();
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(128)).keyring(keys).build();
        var old = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var stored = "{legacy}" + old.hash("test".toCharArray());
        var reader = old.toBuilder().verificationPolicy(VerificationPolicy.builder().maxMemory(MemorySize.ofKiB(32)).build()).build();
        var router = ArgonLaneEncoders.delegating(writer).register("legacy", ArgonLanePasswordVerifier.of(reader)).build();
        keys.reads = 0;
        assertFalse(router.upgradeEncoding(stored));
        assertFalse(router.verifyAndMigrate("test", stored).authenticated());
        assertEquals(0, keys.reads);
    }

    @Test
    void sourceBudgetPreventsAutomaticUpgradeWithoutSelectingAWriteKey() {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var reader = Argon2.builder().memory(MemorySize.ofKiB(64)).runtime(runtime).build();
            var keys = new Keys();
            var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofMiB(3)).keyring(keys).build();
            var router = ArgonLaneEncoders.delegating(writer)
                    .register("legacy", ArgonLanePasswordVerifier.of(reader)).build();
            var stored = "{legacy}" + Argon2.builder().memory(MemorySize.ofMiB(2)).build().hash("test".toCharArray());
            keys.reads = 0;
            assertFalse(router.upgradeEncoding(stored));
            assertEquals(0, keys.reads);
        }
    }

    /** The persisted report and the generated result must agree on rotation and retention. */
    @Test
    void onlyCustomApprovalOrAnEngineChangeCanExplainAppliedRotationReductions() {
        var replacement = Optional.of("replacement");
        var reason = Optional.<MigrationDeferralReason>empty();
        var violation = Optional.<PasswordPolicyViolation>empty();
        var admission = Optional.<FailureReason>empty();
        var reduced = Set.of(CostReduction.MEMORY);
        for (var reasons : List.of(Set.of(RehashReason.KEY_ROTATION),
                Set.of(RehashReason.KEY_ROTATION, RehashReason.ROUTE_CHANGE),
                Set.of(RehashReason.KEY_ROTATION, RehashReason.CHARSET_CHANGE))) {
            var rotation = Optional.of(new RehashAssessment(reasons, true, reduced));
            assertThrows(IllegalArgumentException.class, () -> new MigrationReport(
                    MigrationStatus.MIGRATED, reason, violation, admission, reduced, false, rotation));
            assertThrows(IllegalArgumentException.class, () -> new MigrationResult(
                    MigrationStatus.MIGRATED, replacement, reason, violation, admission, reduced, false, rotation));
            var retained = new MigrationReport(MigrationStatus.MIGRATED, reason, violation, admission,
                    reduced, true, rotation);
            assertTrue(retained.appliedReductions().isEmpty());
            var late = new MigrationReport(MigrationStatus.DEFERRED,
                    Optional.of(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE), violation, admission,
                    reduced, false, rotation);
            assertTrue(late.appliedReductions().isEmpty());
        }
        for (var approval : List.of(RehashReason.CUSTOM_POLICY, RehashReason.ENGINE_CHANGE)) {
            var comparison = Optional.of(new RehashAssessment(Set.of(RehashReason.KEY_ROTATION, approval), true, reduced));
            var result = new MigrationResult(MigrationStatus.MIGRATED, replacement, reason, violation, admission,
                    reduced, false, comparison);
            var report = new MigrationReport(MigrationStatus.MIGRATED, reason, violation, admission,
                    reduced, false, comparison);
            assertEquals(reduced, result.appliedReductions());
            assertEquals(reduced, report.appliedReductions());
        }
    }

    @Test
    void routedMigrationPropagatesPolicyFailuresUnchanged() {
        var reader = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var stored = "{old}" + reader.hash("test".toCharArray());
        var failure = new PepperProviderException();
        var policy = VerificationPolicy.builder().rehashPolicy(_ -> { throw failure; }).build();
        var writer = reader.toBuilder().verificationPolicy(policy).build();
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer))
                .register("old", ArgonLanePasswordEncoder.of(reader)).build();
        assertSame(failure, assertThrows(PepperProviderException.class, () -> router.upgradeEncoding(stored)));
        assertSame(failure, assertThrows(PepperProviderException.class, () -> router.verifyAndMigrate("test", stored)));
    }

    @Test
    void saltSourceFailuresPropagateForBothArgon2AndThirdPartyRoutes() {
        var reader = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        var stored = "{old}" + reader.encode("test");
        var legacy = legacyVerifier();
        for (var failure : List.of(new PepperProviderException(), new AdmissionTimeoutException(),
                new ResourceLimitException(FailureReason.QUEUE_FULL))) {
            var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).secureRandom(new SecureRandom() {
                @Override public void nextBytes(byte[] bytes) { throw failure; }
            }).build();
            var router = ArgonLaneEncoders.delegating(writer).register("old", reader).register("other", legacy).build();
            for (var hash : List.of(stored, "{other}legacy")) {
                assertFalse(router.verifyAndMigrate("wrong", hash).authenticated());
                assertSame(failure, assertThrows(Argon2Exception.class, () -> router.verifyAndMigrate("test", hash)));
            }
        }
    }
}
