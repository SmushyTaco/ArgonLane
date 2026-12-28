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
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.*;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.platform.FailureReason;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/** Verifies routing, automatic upgrades and migration across encoders. */
@NullMarked
class DelegatingEncoderTest {
    @Test
    void migrateAfterSuccessOnly() {
        var legacy = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
        String pwd = "correct-ß-🧪";
        String hash = legacy.encode(pwd);
        var direct = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofMiB(16)).iterations(3).build();
        assertTrue(legacy.matches(pwd, direct.encode(pwd)));
        var routes =
                ArgonLaneEncoders.delegating(direct)
                        .springArgon2Aliases()
                        .acceptBareArgon2()
                        .build();
        assertTrue(routes.matches(pwd, hash));
        assertTrue(routes.matches(pwd, "{argon2}" + hash));
        assertFalse(routes.matches(pwd, "{unknown}" + hash));
        var stored = new AtomicReference<>("{argon2@SpringSecurity_v5_8}" + hash);
        UserDetailsService users =
                name -> User.withUsername(name).password(stored.get()).roles("USER").build();
        var provider = new DaoAuthenticationProvider(users);
        provider.setPasswordEncoder(routes);
        provider.setUserDetailsPasswordService(
                (user, replacement) -> {
                    assertTrue(stored.compareAndSet(user.getPassword(), replacement));
                    return users.loadUserByUsername(user.getUsername());
                });
        var wrong = UsernamePasswordAuthenticationToken.unauthenticated("test", "invalid");
        assertThrows(BadCredentialsException.class, () -> provider.authenticate(wrong));
        assertTrue(stored.get().startsWith("{argon2@"));
        assertTrue(
                provider.authenticate(
                                UsernamePasswordAuthenticationToken.unauthenticated("test", pwd))
                        .isAuthenticated());
        assertTrue(stored.get().startsWith("{argonlane}"));
        assertTrue(routes.matches(pwd, stored.get()));
    }

    /** Registration, matching, upgrade detection and replacement writes use the same ID bounds. */
    @Test
    void maximumLengthIdsRoundTripAndOnlyLegacyRoutesRewrite() {
        var encoder = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        String id = "a".repeat(91) + "@._-7";
        String legacy = "b".repeat(96);
        String oversized = id + "x";
        var builder = ArgonLaneEncoders.delegating(encoder).writeId(id).register(legacy, encoder)
                .upgradeLegacyIds(true);
        assertThrows(IllegalArgumentException.class, () -> builder.writeId(oversized));
        assertThrows(IllegalArgumentException.class, () -> builder.register(oversized, encoder));
        var router = builder.build();
        String prefix = "{" + id + "}";
        String current = Objects.requireNonNull(router.encode("test"));
        assertTrue(current.startsWith(prefix));
        assertTrue(router.matches("test", current));
        assertFalse(router.upgradeEncoding(current));
        String body = current.substring(prefix.length());
        String old = "{" + legacy + "}" + body;
        assertTrue(router.upgradeEncoding(old));
        var replacement = router.verifyAndMigrate("test", old).replacement().orElseThrow();
        assertTrue(replacement.startsWith(prefix));
        assertTrue(router.matches("test", replacement));
        assertFalse(router.upgradeEncoding(replacement));
        for (String invalid : List.of("{", "{}", "{" + id, "{" + oversized + "}")) {
            assertFalse(router.matches("test", invalid + body));
            assertFalse(router.upgradeEncoding(invalid + body));
        }
    }

    @Test
    void aliasOnlyMigrationIsExplicitAndCannotReduceCosts() {
        var encoder = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        var builder = ArgonLaneEncoders.delegating(encoder).acceptBareArgon2()
                .springArgon2Aliases().writeId("current");
        var original = builder.build();
        var migrating = builder.upgradeLegacyIds(true).build();
        var hash = encoder.encode("test");
        for (var prefix : List.of("", "{argon2}", "{argon2@SpringSecurity_v5_8}")) {
            assertTrue(migrating.matches("test", prefix + hash));
            assertFalse(original.upgradeEncoding(prefix + hash));
            assertTrue(migrating.upgradeEncoding(prefix + hash));
        }
        assertFalse(migrating.upgradeEncoding("{current}" + hash));
        assertFalse(migrating.upgradeEncoding("{unknown}" + hash));
        assertFalse(migrating.upgradeEncoding("{argon2}broken"));
        var larger = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(128)).build().encode("test");
        assertFalse(migrating.upgradeEncoding("{argon2}" + larger));
    }

    @Test
    void migrationFromSeparateArgonLaneRouteHonorsDowngradePolicy() {
        var strong = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(128)).build();
        var weak = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        var stored = "{old}" + strong.encode("test");
        var router = ArgonLaneEncoders.delegating(weak).register("old", strong).build();
        assertTrue(router.matches("test", stored));
        assertFalse(router.upgradeEncoding(stored));
        assertFalse(router.upgradeEncoding("{old}malformed"));
        var stronger = ArgonLaneEncoders.delegating(strong).register("old", weak).build();
        assertTrue(stronger.upgradeEncoding("{old}" + weak.encode("test")));
        var approved = VerificationPolicy.builder().rehashPolicy(RehashContext::wouldDowngrade).build();
        var target = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).verificationPolicy(approved).build();
        assertTrue(ArgonLaneEncoders.delegating(target).register("old", strong)
                .build().upgradeEncoding(stored));
    }

    /** The source payload limit excludes the prefix and applies before accessing the raw password. */
    @Test
    void routeChecksTheSelectedReadersLimitForBareAndPrefixedRecords() {
        var writer = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var stored = writer.hash("test".toCharArray());
        var policy = VerificationPolicy.builder().maxEncodedLength(stored.length()).build();
        var reader = ArgonLanePasswordVerifier.of(writer.toBuilder().verificationPolicy(policy).build());
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer))
                .acceptBareArgon2(reader).register("old", reader).upgradeLegacyIds(true).build();
        var unreadable = new CharSequence() {
            @Override public int length() { throw new AssertionError("Read length before routing"); }
            @Override public char charAt(int index) { throw new AssertionError("Read password"); }
            @Override public CharSequence subSequence(int start, int end) { throw new AssertionError(); }
        };
        for (String prefix : new String[]{"", "{old}"}) {
            var exact = prefix + stored;
            assertTrue(router.matches("test", exact));
            assertTrue(router.upgradeEncoding(exact));
            assertTrue(router.verifyAndMigrate("test", exact).authenticated());
            var oversized = exact + "x";
            assertFalse(router.matches(unreadable, oversized));
            assertFalse(router.upgradeEncoding(oversized));
            assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate(unreadable, oversized).status());
        }
    }

    @Test
    void routePermissionsAreIndependentAndCannotBypassAnExplicitVeto() {
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        try (var secret = Secret.copyOf(new byte[] {7})) {
            var previous = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(128)).secret(secret)
                    .associatedData(AssociatedData.of(new byte[] {1})).build();
            var stored = "{old}" + previous.encode("test");
            var builder = ArgonLaneEncoders.delegating(writer).register("old", previous);
            assertTrue(builder.build().matches("test", stored));
            assertFalse(builder.build().upgradeEncoding(stored));
            for (int mask = 0; mask < 8; mask++) {
                var policy = MigrationPolicy.builder().allowPepperRemoval((mask & 1) != 0)
                        .allowAssociatedDataChange((mask & 2) != 0)
                        .allowCrossEngineCostReduction((mask & 4) != 0).build();
                assertEquals(mask == 7, builder.migrationPolicy(policy).build().upgradeEncoding(stored));
            }
            var veto = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64))
                    .verificationPolicy(VerificationPolicy.builder().rehashPolicy(_ -> false).build())
                    .build();
            var vetoed = ArgonLaneEncoders.delegating(veto).register("legacy", writer).build();
            assertFalse(vetoed.upgradeEncoding("{legacy}" + writer.encode("test")));
            var reset = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64))
                    .keyId(KeyId.of(new byte[] {7})).associatedData(AssociatedData.of(new byte[] {1}))
                    .secret(secret).clearKeyId().clearAssociatedData().withoutSecret().build();
            var hash = Objects.requireNonNull(reset.encode("test"));
            assertTrue(PasswordHash.parse(hash).parameters().keyId().isEmpty());
            assertTrue(writer.matches("test", hash));
        }
    }

    @Test
    void separateRoutesCarryForwardTheAuthenticatedVersion() {
        var source = Argon2.builder().memory(MemorySize.ofKiB(64)).verificationPolicy(VerificationPolicy.builder()
                .versionlessAs(Version.V13).build()).build();
        var stored = "{old}" + source.hash("test".toCharArray()).replace("$v=19", "");
        var old = ArgonLanePasswordEncoder.of(source);
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).version(Version.V10).build();
        var router = ArgonLaneEncoders.delegating(writer).register("old", old).build();
        assertTrue(router.matches("test", stored));
        assertFalse(router.upgradeEncoding(stored));
        var deferred = router.verifyAndMigrate("test", stored);
        assertTrue(deferred.authenticated());
        assertEquals(MigrationStatus.DEFERRED, deferred.status());
        assertEquals(MigrationDeferralReason.COST_REDUCTION, deferred.deferralReason().orElseThrow());
        assertTrue(deferred.replacement().isEmpty());

        var seen = new AtomicReference<@Nullable RehashContext>();
        var policy = VerificationPolicy.builder().rehashPolicy(context -> {
            seen.set(context);
            return false;
        }).build();
        var custom = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).version(Version.V10)
                .verificationPolicy(policy).build();
        var result = ArgonLaneEncoders.delegating(custom).register("old", old).build()
                .verifyAndMigrate("test", stored);
        assertEquals(MigrationDeferralReason.POLICY_DECLINED, result.deferralReason().orElseThrow());
        var context = Objects.requireNonNull(seen.get(), "Rehash policy did not capture the context");
        assertFalse(context.stored().hasExplicitVersion());
        assertEquals(Version.V13, context.effectiveParameters().version());
        assertTrue(context.wouldDowngrade());
    }

    @Test
    void widerSourceKeepsDaoLoginWorkingAndAllowsExplicitMigrationWhenItFits() {
        var old = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        var dest = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64))
                .verificationPolicy(VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(32)).build()).build();
        var router = ArgonLaneEncoders.delegating(dest).register("old", old).build();
        var longInput = "x".repeat(33);
        var stored = "{old}" + old.encode(longInput);
        var provider = new DaoAuthenticationProvider(name -> User.withUsername(name)
                .password(stored).roles("USER").build());
        provider.setPasswordEncoder(router);
        provider.setUserDetailsPasswordService((_, _) -> {
            throw new AssertionError("Automatic upgrade should be deferred");
        });
        assertTrue(provider.authenticate(UsernamePasswordAuthenticationToken
                .unauthenticated("user", longInput)).isAuthenticated());
        assertFalse(router.upgradeEncoding(stored));
        for (var value : List.of(longInput, "é".repeat(17), "🧪".repeat(9))) {
            var hash = "{old}" + old.encode(value);
            var deferred = router.verifyAndMigrate(value, hash);
            assertTrue(deferred.authenticated());
            assertEquals(MigrationDeferralReason.PASSWORD_TOO_LONG, deferred.deferralReason().orElseThrow());
            assertTrue(deferred.replacement().isEmpty());
        }
        var failed = router.verifyAndMigrate("y".repeat(33), stored);
        assertEquals(MigrationStatus.AUTHENTICATION_FAILED, failed.status());
        assertFalse(failed.authenticated());
        assertTrue(failed.deferralReason().isEmpty());
        var shortInput = "🧪".repeat(8);
        var previous = "{old}" + old.encode(shortInput);
        var result = router.verifyAndMigrate(shortInput, previous);
        var replacement = result.replacement().orElseThrow();
        assertEquals(MigrationStatus.MIGRATED, result.status());
        assertFalse(result.toString().contains(replacement));
        assertTrue(router.matches(shortInput, replacement));
        assertEquals(MigrationStatus.CURRENT, router.verifyAndMigrate(shortInput, replacement).status());
        assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate(null, stored).status());
        assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate("test", "{unknown}x").status());
    }

    @Test
    void opaqueRoutesRequireCredentialAwareMigration() {
        var legacy = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
        var dest = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        var router = ArgonLaneEncoders.delegating(dest).register("legacy", legacy).build();
        var hash = "{legacy}" + legacy.encode("pass");
        assertFalse(router.upgradeEncoding(hash));
        var result = router.verifyAndMigrate("pass", hash);
        assertEquals(MigrationStatus.MIGRATED, result.status());
        assertTrue(router.matches("pass", result.replacement().orElseThrow()));
    }

    @Test
    void writeOutagesDeferOnlyAfterAuthentication() {
        var source = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        var stored = "{old}" + source.encode("test");
        var available = new AtomicBoolean(true);
        var keys = new PepperKeyring() {
            @Override public KeyId currentKeyId() {
                if (!available.get()) throw new IllegalStateException();
                return KeyId.of(new byte[] {1});
            }
            @Override public Optional<Secret> open(KeyId id) {
                throw new IllegalStateException();
            }
        };
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).keyring(keys).build();
        var router = ArgonLaneEncoders.delegating(writer).register("old", source).build();
        for (boolean canSelect : new boolean[] {true, false}) {
            available.set(canSelect);
            assertEquals(MigrationStatus.AUTHENTICATION_FAILED, router.verifyAndMigrate("wrong", stored).status());
            var deferred = router.verifyAndMigrate("test", stored);
            assertTrue(deferred.authenticated());
            assertEquals(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE, deferred.deferralReason().orElseThrow());
        }
    }

    @Test
    void writerAdmissionFailureDefersOnlyTheReplacement() {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).maxQueuedOperations(0).build()) {
            var source = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
            var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(1008)).runtime(runtime).build();
            var router = ArgonLaneEncoders.delegating(writer).register("old", source).build();
            var stored = "{old}" + source.encode("test");
            var parameters = Argon2Parameters.builder().memory(MemorySize.ofKiB(1008)).build();
            try (var _ = runtime.allocateWorkspace(parameters)) {
                var result = router.verifyAndMigrate("test", stored);
                assertTrue(result.authenticated());
                assertEquals(MigrationStatus.DEFERRED, result.status());
                assertEquals(MigrationDeferralReason.ADMISSION_REJECTED, result.deferralReason().orElseThrow());
                assertEquals(FailureReason.QUEUE_FULL, result.admissionFailure().orElseThrow());
                assertTrue(result.replacement().isEmpty());
            }
            assertEquals(MigrationStatus.MIGRATED, router.verifyAndMigrate("test", stored).status());
        }
    }

    @Test
    void migrationResultRejectsInconsistentPayloads() {
        Set<CostReduction> none = Set.of();
        Optional<String> absent = Optional.empty();
        var replacement = Optional.of("{new}hash");
        Optional<PasswordPolicyViolation> noViolation = Optional.empty();
        Optional<FailureReason> noAdmission = Optional.empty();
        Optional<MigrationDeferralReason> noReason = Optional.empty();
        var reason = Optional.of(MigrationDeferralReason.PASSWORD_TOO_LONG);
        assertThrows(IllegalArgumentException.class,
                () -> new MigrationResult(MigrationStatus.CURRENT, replacement, noReason, noViolation, noAdmission, none, false));
        assertThrows(IllegalArgumentException.class,
                () -> new MigrationResult(MigrationStatus.AUTHENTICATION_FAILED, absent, reason, noViolation, noAdmission, none, false));
        assertThrows(IllegalArgumentException.class,
                () -> new MigrationResult(MigrationStatus.MIGRATED, absent, noReason, noViolation, noAdmission, none, false));
        assertThrows(IllegalArgumentException.class,
                () -> new MigrationResult(MigrationStatus.DEFERRED, absent, noReason, noViolation, noAdmission, none, false));
    }
}
