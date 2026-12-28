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
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.memory.MemoryLock;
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
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static com.smushytaco.argonlane.spring.RouteFixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** Checks authentication and provider fallback during credential migration. */
@NullMarked
class MigrationProviderTest {
    @Test
    void providerChecksAccountsAndPerformsOneConditionalUpdate() {
        try (var runtime = Argon2Runtime.builder().build()) {
            var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).saltLength(8).build();
            var stored = new AtomicReference<>(engine.hash("test".toCharArray()));
            var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(engine))
                    .acceptBareArgon2().upgradeLegacyIds(true).build();
            var statuses = new ArrayList<MigrationStatus>();
            var writes = new AtomicInteger();
            var provider = router.authenticationProvider(name -> {
                if (name.equals("missing")) throw new UsernameNotFoundException("missing");
                return User.withUsername(name).password(stored.get()).roles("USER")
                        .disabled(name.equals("disabled")).credentialsExpired(name.equals("expired")).build();
            }, (_, expected, replacement) -> {
                writes.incrementAndGet();
                return stored.compareAndSet(expected, replacement);
            }, PasswordProfile.from(engine), report -> {
                statuses.add(report.status());
                assertTrue(report.deferralReason().isEmpty());
                assertTrue(report.violation().isEmpty());
                throw new IllegalStateException("observer");
            });
            var before = runtime.statistics().completedOperations();
            var missing = token("missing");
            assertThrows(BadCredentialsException.class, () -> provider.authenticate(missing));
            assertEquals(before + 1, runtime.statistics().completedOperations());
            var disabled = token("disabled");
            assertThrows(DisabledException.class, () -> provider.authenticate(disabled));
            var expired = token("expired");
            assertThrows(CredentialsExpiredException.class, () -> provider.authenticate(expired));
            var wrong = UsernamePasswordAuthenticationToken.unauthenticated("ok", "wrong");
            assertThrows(BadCredentialsException.class, () -> provider.authenticate(wrong));
            assertEquals(0, writes.get());
            assertTrue(statuses.isEmpty());
            before = runtime.statistics().completedOperations();
            assertTrue(Objects.requireNonNull(provider.authenticate(token("ok"))).isAuthenticated());
            assertEquals(before + 2, runtime.statistics().completedOperations());
            assertTrue(stored.get().startsWith(PREFIX));
            assertTrue(Objects.requireNonNull(provider.authenticate(token("ok"))).isAuthenticated());
            assertEquals(1, writes.get());
            assertEquals(List.of(MigrationStatus.MIGRATED, MigrationStatus.CURRENT), statuses);
        }
    }

    @Test
    void providerDefersWriteOutagesButRejectsStaleCredentials() {
        var keys = new Keys();
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).keyring(keys).build();
        var stored = PREFIX + engine.hash("test".toCharArray());
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(engine)).build();
        var notices = new ArrayList<MigrationDeferralReason>();
        UserDetailsService users = name -> User.withUsername(name).password(stored).roles("USER").build();
        var updates = new AtomicInteger();
        var profile = PasswordProfile.from(engine);
        keys.offline = true;
        var provider = router.authenticationProvider(users, (_, original, _) -> {
            assertEquals(stored, original);
            updates.incrementAndGet();
            return false;
        }, profile, report -> {
            assertEquals(MigrationStatus.DEFERRED, report.status());
            assertTrue(report.violation().isEmpty());
            notices.add(report.deferralReason().orElseThrow());
        });
        assertTrue(Objects.requireNonNull(provider.authenticate(token("user"))).isAuthenticated());
        assertEquals(0, updates.get());
        assertEquals(List.of(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE), notices);
        keys.offline = false;
        keys.index++;
        var staleRequest = token("user");
        assertThrows(StaleCredentialException.class, () -> provider.authenticate(staleRequest));
        assertEquals(1, updates.get());
        assertEquals(1, notices.size());
        var storageFailure = new IllegalStateException("database");
        var failing = router.authenticationProvider(users, (_, _, _) -> {
            throw storageFailure;
        }, profile);
        var failingRequest = token("user");
        assertSame(storageFailure, assertThrows(IllegalStateException.class, () -> failing.authenticate(failingRequest)));
    }

    @Test
    void nestedMigratorsCannotConcealLegacySettings() {
        var legacy = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(128)).build();
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        var nested = ArgonLaneEncoders.delegating(legacy).acceptBareArgon2().build();
        var routes = ArgonLaneEncoders.delegating(writer);
        assertThrows(IllegalArgumentException.class, () -> routes.register("old", nested));
        var direct = routes.register("old", legacy).build();
        var stored = "{old}" + legacy.encode("test");
        assertTrue(direct.matches("test", stored));
        assertFalse(direct.upgradeEncoding(stored));
        assertEquals(MigrationDeferralReason.COST_REDUCTION,
                direct.verifyAndMigrate("test", stored).deferralReason().orElseThrow());
    }

    @Test
    void providerPreservesLoginWhenDestinationEncodingCannotReservePages() {
        var reader = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var stored = reader.hash("test".toCharArray());
        try (var runtime = Argon2Runtime.builder().temporaryMemoryLock(MemoryLock.BEST_EFFORT)
                .temporaryMemoryBudget(MemorySize.ofBytes(1)).build()) {
            var writer = reader.toBuilder().runtime(runtime).build();
            var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer, StandardCharsets.UTF_16LE))
                    .acceptBareArgon2(ArgonLanePasswordVerifier.of(reader)).build();
            var reports = new ArrayList<MigrationReport>();
            var provider = router.authenticationProvider(
                    name -> User.withUsername(name).password(stored).roles("USER").build(),
                    (_, _, _) -> fail("Deferred update"), PasswordProfile.from(writer), reports::add);
            assertTrue(Objects.requireNonNull(provider.authenticate(token("ok"))).isAuthenticated());
            assertEquals(List.of(new MigrationReport(MigrationStatus.DEFERRED,
                    Optional.of(MigrationDeferralReason.ADMISSION_REJECTED), Optional.empty(),
                    Optional.of(FailureReason.BUDGET_EXCEEDED), Set.of(), false,
                    router.verifyAndMigrate("test", stored).assessment())), reports);
            assertTrue(reports.getFirst().assessment().orElseThrow().charsetChanged());
        }
    }

    @Test
    void bareCredentialsUseOnlyTheSelectedVerifierAndItsOwnPermissions() {
        try (var secret = Secret.copyOf(new byte[] {7})) {
            var seen = new AtomicReference<@Nullable MigrationIntent>();
            var writer = Argon2.builder().memory(MemorySize.ofKiB(64)).verificationPolicy(
                    VerificationPolicy.builder().rehashPolicy(context -> {
                        seen.set(context.migrationIntent());
                        return context.migrationRequested() && !context.wouldDowngrade();
                    }).build()).build();
            var reader = writer.withSecret(secret);
            var source = ArgonLanePasswordVerifier.of(reader);
            var original = reader.hash("test".toCharArray());
            var current = writer.hash("test".toCharArray());
            var builder = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer)).acceptBareArgon2();
            var standard = builder.build();
            var guarded = builder.acceptBareArgon2(source).build();
            assertTrue(standard.matches("test", current));
            assertFalse(standard.matches("test", original));
            assertTrue(guarded.matches("test", original));
            assertFalse(guarded.matches("test", current));
            assertFalse(guarded.matches("test", "{unknown}" + original));
            assertFalse(guarded.upgradeEncoding(original));
            assertEquals(MigrationDeferralReason.PEPPER_REMOVAL,
                    guarded.verifyAndMigrate("test", original).deferralReason().orElseThrow());
            var allowed = MigrationPolicy.builder().allowPepperRemoval(true).build();
            var migrator = builder.acceptBareArgon2(source, allowed).build();
            assertTrue(migrator.upgradeEncoding(original));
            assertFalse(migrator.verifyAndMigrate("bad", original).authenticated());
            var next = migrator.verifyAndMigrate("test", original).replacement().orElseThrow();
            assertEquals(MigrationIntent.ENGINE_AND_ROUTE_CHANGE, seen.get());
            assertTrue(next.startsWith(PREFIX));
            assertTrue(migrator.matches("test", next));
            assertEquals(MigrationStatus.CURRENT, migrator.verifyAndMigrate("test", next).status());
            assertEquals(MigrationIntent.NONE, seen.get());
            var denied = builder.acceptBareArgon2(source, MigrationPolicy.defaults()).migrationPolicy(allowed).build();
            assertFalse(denied.upgradeEncoding(original));
        }
    }

    @Test
    void thirdPartyMigrationPinsOneKeyAndChecksTheEncodedSizeBeforeDrawingSalt() {
        var keys = new Keys();
        var reference = Argon2.builder().memory(MemorySize.ofKiB(64)).keyring(keys).build();
        var original = reference.hash("test".toCharArray());
        var draws = new AtomicInteger();
        var writer = reference.toBuilder().verificationPolicy(VerificationPolicy.builder()
                .maxEncodedLength(original.length()).build()).secureRandom(new SecureRandom() {
            @Override public void nextBytes(byte[] salt) {
                if (keys.offline || keys.wide) fail("A rejected profile must not reach the salt generator");
                draws.incrementAndGet();
                super.nextBytes(salt);
            }
        }).build();
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(writer))
                .register("old", ArgonLanePasswordVerifier.of(reference)).register("other", legacyVerifier()).build();
        for (String passwordHash : List.of("{old}" + original, "{other}legacy")) {
            keys.reads = 0;
            keys.offline = true;
            assertEquals(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE, router.verifyAndMigrate("test", passwordHash).deferralReason().orElseThrow());
            assertEquals(1, keys.reads);
            keys.offline = false;
            keys.wide = true;
            assertEquals(PasswordPolicyViolation.ENCODED_LENGTH,
                    router.verifyAndMigrate("test", passwordHash).violation().orElseThrow());
            assertEquals(2, keys.reads);
            keys.wide = false;
            assertEquals(0, draws.get());
        }
        keys.index = 7;
        keys.advance = true;
        keys.reads = 0;
        var hash = router.verifyAndMigrate("test", "{other}legacy").replacement().orElseThrow();
        assertTrue(hash.startsWith(PREFIX));
        assertEquals(KeyId.of(new byte[] {7}), PasswordHash.parse(hash.substring(PREFIX.length())).parameters().keyId());
        assertTrue(router.matches("test", hash));
        assertEquals(1, draws.get());
        assertEquals(1, keys.reads);
    }

    @Test
    void onlyVerifiedLegacyPasswordsProduceAuthenticatedWriteOutcomes() {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(2)).maxQueuedOperations(0).build()) {
            var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofMiB(1)).build();
            var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(engine))
                    .register("other", legacyVerifier()).build();
            var original = "{other}legacy";
            try (var held = runtime.allocateWorkspace(engine.parameters())) {
                assertFalse(router.verifyAndMigrate("wrong", original).authenticated());
                assertEquals(0, runtime.statistics().rejectedOperations());
                var deferred = router.verifyAndMigrate("test", original);
                assertTrue(deferred.authenticated());
                assertEquals(MigrationStatus.DEFERRED, deferred.status());
                assertEquals(MigrationDeferralReason.ADMISSION_REJECTED, deferred.deferralReason().orElseThrow());
                assertEquals(FailureReason.QUEUE_FULL, deferred.admissionFailure().orElseThrow());
                assertTrue(deferred.replacement().isEmpty());
                assertTrue(deferred.violation().isEmpty());
                assertEquals(1, runtime.statistics().rejectedOperations());
                assertEquals(held.allocationSize(), runtime.statistics().chargedMemory());
            }
            var migrated = router.verifyAndMigrate("test", original);
            assertEquals(MigrationStatus.MIGRATED, migrated.status());
            assertTrue(migrated.authenticated());
            var replacement = migrated.replacement().orElseThrow();
            assertTrue(replacement.startsWith(PREFIX + "$argon2"));
            assertTrue(router.matches("test", replacement));
        }
    }
}
