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
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.AssociatedData;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.CostReduction;
import com.smushytaco.argonlane.migration.MigrationDeferralReason;
import com.smushytaco.argonlane.migration.MigrationPolicy;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

import java.util.List;
import java.util.Objects;
import java.util.Set;

import static com.smushytaco.argonlane.spring.RouteFixture.Keys;
import static com.smushytaco.argonlane.spring.RouteFixture.PREFIX;
import static org.junit.jupiter.api.Assertions.*;

/** Checks route selection, aliases and per-route permissions. */
@NullMarked
class MigrationRoutingTest {
    @Test
    void sharedRegistrationResolvesWriterAliasAndBareRoutesPerBuild() {
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        var builder = ArgonLaneEncoders.delegating(writer).springArgon2Aliases()
                .acceptBareArgon2().writeId("argon2");
        var preserve = builder.upgradeLegacyIds(false).build();
        var rewrite = builder.upgradeLegacyIds(true).build();
        var bare = Objects.requireNonNull(writer.encode("sample"));
        var current = "{argon2}" + bare;
        assertFalse(rewrite.upgradeEncoding(current));
        assertEquals(MigrationStatus.CURRENT, rewrite.verifyAndMigrate("sample", current).status());
        for (var legacy : List.of(bare, "{argon2@SpringSecurity_v5_8}" + bare)) {
            assertFalse(preserve.upgradeEncoding(legacy));
            assertEquals(MigrationStatus.CURRENT, preserve.verifyAndMigrate("sample", legacy).status());
            assertTrue(rewrite.upgradeEncoding(legacy));
            var result = rewrite.verifyAndMigrate("sample", legacy);
            assertEquals(MigrationStatus.MIGRATED, result.status());
            var replacement = result.replacement().orElseThrow();
            assertTrue(replacement.startsWith("{argon2}"));
            assertFalse(rewrite.upgradeEncoding(replacement));
            assertTrue(rewrite.matches("sample", replacement));
        }
    }

    @Test
    void reusedRouteObservesRotationAndAuthenticatesEveryRequest() {
        var keys = new Keys();
        var writer = ArgonLanePasswordEncoder.builder().keyring(keys).memory(MemorySize.ofKiB(64)).build();
        var router = ArgonLaneEncoders.delegating(writer).build();
        var stored = Objects.requireNonNull(router.encode("sample"));
        assertEquals(MigrationStatus.CURRENT, router.verifyAndMigrate("sample", stored).status());
        keys.index++;
        assertFalse(router.verifyAndMigrate("wrong", stored).authenticated());
        var rotated = router.verifyAndMigrate("sample", stored);
        assertEquals(MigrationStatus.MIGRATED, rotated.status());
        var replacement = rotated.replacement().orElseThrow();
        assertEquals(MigrationStatus.CURRENT, router.verifyAndMigrate("sample", replacement).status());
    }

    @Test
    void versionlessLegacyRouteUsesResolvedParametersAndRewritesOnlyOnce() {
        var legacy = Argon2.builder().memory(MemorySize.ofKiB(64)).verificationPolicy(VerificationPolicy.builder()
                .versionlessAs(Version.V13).build()).build();
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        var router = ArgonLaneEncoders.delegating(writer)
                .register("old", ArgonLanePasswordVerifier.of(legacy)).build();
        var stored = "{old}" + legacy.hash("sample".toCharArray()).replace("$v=19", "");
        var moved = router.verifyAndMigrate("sample", stored);
        assertEquals(MigrationStatus.MIGRATED, moved.status());
        var next = moved.replacement().orElseThrow();
        assertTrue(next.startsWith(PREFIX));
        assertFalse(router.upgradeEncoding(next));
        assertEquals(MigrationStatus.CURRENT, router.verifyAndMigrate("sample", next).status());
    }

    @Test
    void unpepperedLegacyReadsDoNotRequirePepperRemovalPermission() {
        var keys = new Keys();
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var source = engine.toBuilder().keyring(keys).verificationPolicy(
                VerificationPolicy.builder().acceptUnpeppered(true).build()).build();
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(engine))
                .register("old", ArgonLanePasswordEncoder.of(source)).build();
        var bare = engine.hashParsed("test".toCharArray());
        assertFalse(source.usesPepper(bare));
        assertEquals(MigrationStatus.MIGRATED, router.verifyAndMigrate("test", "{old}" + bare.encode()).status());
        var protectedHash = source.hashParsed("test".toCharArray());
        assertTrue(source.usesPepper(protectedHash));
        var denied = router.verifyAndMigrate("test", "{old}" + protectedHash.encode());
        assertEquals(MigrationDeferralReason.PEPPER_REMOVAL, denied.deferralReason().orElseThrow());
        try (var fixed = Secret.copyOf(new byte[] {1})) {
            assertTrue(engine.withSecret(fixed).usesPepper(bare));
        }
    }

    @Test
    void verificationOnlyRouteCanReadWhenItsConfiguredWriterIsDisallowed() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var stored = "{old}" + engine.hash("test".toCharArray());
        var reader = engine.toBuilder().memory(MemorySize.ofKiB(128)).verificationPolicy(
                VerificationPolicy.builder().maxMemory(MemorySize.ofKiB(64)).build()).build();
        assertThrows(PasswordPolicyException.class, reader::validatePasswordHashing);
        var verifier = ArgonLanePasswordVerifier.of(reader);
        var writer = ArgonLanePasswordEncoder.of(engine);
        var routes = ArgonLaneEncoders.delegating(writer).register("old", verifier);
        assertThrows(IllegalArgumentException.class, () -> routes.register("old", writer));
        assertEquals(MigrationStatus.MIGRATED, routes.build().verifyAndMigrate("test", stored).status());
        var conflicting = ArgonLaneEncoders.delegating(writer).register("argonlane", verifier);
        assertThrows(IllegalArgumentException.class, conflicting::build);
    }

    @Test
    void passwordLengthRejectionIsIndependentOfEncoding() {
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64))
                .verificationPolicy(VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(4)).build()).build();
        for (String password : List.of("abcde", "ééx", "😀x")) {
            var error = assertThrows(PasswordPolicyException.class, () -> writer.encode(password));
            assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, error.violation());
        }
        assertTrue(writer.matches("éé", writer.encode("éé")));
    }

    @Test
    void routePermissionsReplaceDefaultsAndStayIsolatedAcrossRegistrations() {
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        var previous = Argon2.builder().memory(MemorySize.ofKiB(128)).build();
        var stored = previous.hash("test".toCharArray());
        var encoder = ArgonLanePasswordEncoder.of(previous);
        var verifier = ArgonLanePasswordVerifier.of(previous);
        var allow = MigrationPolicy.builder().allowCrossEngineCostReduction(true).build();
        var deny = MigrationPolicy.defaults();
        var routes = ArgonLaneEncoders.delegating(writer)
                .register("allowed", encoder, allow)
                .register("blocked", verifier, deny)
                .register("inherited", verifier);
        var first = routes.build();
        var second = routes.migrationPolicy(allow).build();
        for (var router : List.of(first, second)) {
            for (var id : List.of("allowed", "blocked", "inherited")) {
                var value = "{" + id + "}" + stored;
                boolean permitted = id.equals("allowed") || (id.equals("inherited") && router == second);
                assertTrue(router.matches("test", value));
                assertEquals(permitted, router.upgradeEncoding(value));
                var result = router.verifyAndMigrate("test", value);
                assertTrue(result.authenticated());
                if (permitted) {
                    assertEquals(MigrationStatus.MIGRATED, result.status());
                    assertTrue(router.matches("test", result.replacement().orElseThrow()));
                } else {
                    assertEquals(MigrationDeferralReason.COST_REDUCTION, result.deferralReason().orElseThrow());
                }
            }
        }
        assertThrows(IllegalArgumentException.class, () -> routes.register("allowed", verifier, deny));
    }

    @Test
    void routeOverridesCannotInheritUnrelatedProtectionPermissions() {
        try (var pepper = Secret.copyOf(new byte[] {7})) {
            var old = Argon2.builder().memory(MemorySize.ofKiB(64)).secret(pepper)
                    .associatedData(AssociatedData.of(new byte[] {9})).build();
            var hash = old.hash("test".toCharArray());
            var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
            var permitPepper = MigrationPolicy.builder().allowPepperRemoval(true).build();
            var permitContext = MigrationPolicy.builder().allowAssociatedDataChange(true).build();
            var routes = ArgonLaneEncoders.delegating(writer)
                    .migrationPolicy(permitContext.toBuilder().allowPepperRemoval(true).build())
                    .register("pepper", ArgonLanePasswordVerifier.of(old), permitPepper)
                    .register("context", ArgonLanePasswordEncoder.of(old), permitContext)
                    .register("both", ArgonLanePasswordVerifier.of(old)).build();
            assertEquals(MigrationDeferralReason.ASSOCIATED_DATA_CHANGE,
                    routes.verifyAndMigrate("test", "{pepper}" + hash).deferralReason().orElseThrow());
            assertEquals(MigrationDeferralReason.PEPPER_REMOVAL,
                    routes.verifyAndMigrate("test", "{context}" + hash).deferralReason().orElseThrow());
            assertEquals(MigrationStatus.MIGRATED, routes.verifyAndMigrate("test", "{both}" + hash).status());
        }
    }

    @Test
    void aliasHandlingDependsOnEngineIdentityAcrossBothSpringAdapters() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var writer = ArgonLanePasswordEncoder.of(engine);
        var hash = engine.hash("test".toCharArray());
        var routes = ArgonLaneEncoders.delegating(writer).acceptBareArgon2()
                .register("writer", writer)
                .register("wrapper", ArgonLanePasswordEncoder.of(engine))
                .register("reader", ArgonLanePasswordVerifier.of(engine))
                .register("other", ArgonLanePasswordVerifier.of(engine.toBuilder().build()));
        for (boolean upgrade : new boolean[] {false, true}) {
            var router = routes.upgradeLegacyIds(upgrade).build();
            for (var prefix : List.of("", "{writer}", "{wrapper}", "{reader}", PREFIX, "{other}")) {
                boolean rewrite = prefix.equals("{other}") || (upgrade && !prefix.equals(PREFIX));
                var stored = prefix + hash;
                assertEquals(rewrite, router.upgradeEncoding(stored), prefix);
                var result = router.verifyAndMigrate("test", stored);
                assertEquals(rewrite ? MigrationStatus.MIGRATED : MigrationStatus.CURRENT, result.status(), prefix);
                assertEquals(rewrite, result.assessment().orElseThrow().recommended(), prefix);
                assertEquals(prefix.equals("{other}"), result.assessment().orElseThrow().engineChanged(), prefix);
            }
        }
    }

    @Test
    void writeIdRecognizesTheSameEngineAndEquivalentEffectivePolicies() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var writer = ArgonLanePasswordEncoder.of(engine);
        var wrapped = ArgonLanePasswordEncoder.of(engine);
        var verifier = ArgonLanePasswordVerifier.of(engine);
        var policy = MigrationPolicy.builder().allowAssociatedDataChange(true).build();
        for (var routes : List.of(
                ArgonLaneEncoders.delegating(writer).register("current", writer),
                ArgonLaneEncoders.delegating(writer).register("current", wrapped),
                ArgonLaneEncoders.delegating(writer).register("current", verifier),
                ArgonLaneEncoders.delegating(writer).register("current", verifier, policy.toBuilder().build()))) {
            var router = routes.writeId("current").migrationPolicy(policy).upgradeLegacyIds(true).build();
            var stored = Objects.requireNonNull(router.encode("test"));
            assertTrue(stored.startsWith("{current}"));
            assertTrue(router.matches("test", stored));
            assertFalse(router.upgradeEncoding(stored));
            assertEquals(MigrationStatus.CURRENT, router.verifyAndMigrate("test", stored).status());
        }
    }

    @Test
    void writeIdStillRejectsOtherEnginesOpaqueEncodersAndPolicyConflicts() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var writer = ArgonLanePasswordEncoder.of(engine);
        var other = ArgonLanePasswordEncoder.of(engine.toBuilder().build());
        var verifier = ArgonLanePasswordVerifier.of(engine);
        var allow = MigrationPolicy.builder().allowCrossEngineCostReduction(true).build();
        var opaque = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
        for (var routes : List.of(
                ArgonLaneEncoders.delegating(writer).register("argonlane", other),
                ArgonLaneEncoders.delegating(writer).register("argonlane", opaque),
                ArgonLaneEncoders.delegating(writer).register("argonlane", writer, allow),
                ArgonLaneEncoders.delegating(writer).register("argonlane", verifier, MigrationPolicy.defaults())
                        .migrationPolicy(allow))) {
            assertThrows(IllegalArgumentException.class, routes::build);
        }
    }

    @Test
    void failedAliasRegistrationLeavesBothRoutesUntouched() {
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        var hash = writer.encode("test");
        var aliases = List.of("argon2", "argon2@SpringSecurity_v5_8");
        for (var existing : aliases) {
            var builder = ArgonLaneEncoders.delegating(writer).register(existing, writer);
            assertThrows(IllegalArgumentException.class, builder::springArgon2Aliases);
            var router = builder.build();
            for (var name : aliases)
                assertEquals(name.equals(existing), router.matches("test", "{" + name + "}" + hash));
        }
    }

    @Test
    void springEncodesButNeverMatchesEmptyPasswords() {
        var writer = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        var router = ArgonLaneEncoders.delegating(writer).build();
        var direct = writer.encode("");
        var tagged = router.encode("");
        assertNotNull(direct);
        assertNotNull(tagged);
        assertFalse(writer.matches("", direct));
        assertFalse(router.matches("", tagged));
        assertFalse(router.verifyAndMigrate("", tagged).authenticated());
    }

    /** A registered alias shares the writer's protections even with a route-specific permission. */
    @Test
    void onlyDistinctEnginesCanUseCrossEngineCostPermission() {
        var current = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        var stored = current.toBuilder().memory(MemorySize.ofKiB(128)).build().hash("sample".toCharArray());
        var allow = MigrationPolicy.builder().allowCrossEngineCostReduction(true).build();
        var router = ArgonLaneEncoders.delegating(ArgonLanePasswordEncoder.of(current))
                .register("alias", ArgonLanePasswordVerifier.of(current), allow)
                .register("other", ArgonLanePasswordVerifier.of(current.toBuilder().build()), allow)
                .upgradeLegacyIds(true).build();
        assertFalse(router.upgradeEncoding("{alias}" + stored));
        var deferred = router.verifyAndMigrate("sample", "{alias}" + stored);
        assertEquals(MigrationDeferralReason.COST_REDUCTION, deferred.deferralReason().orElseThrow());
        assertTrue(router.upgradeEncoding("{other}" + stored));
        var migrated = router.verifyAndMigrate("sample", "{other}" + stored);
        assertEquals(Set.of(CostReduction.MEMORY), migrated.appliedReductions());
        assertTrue(router.matches("sample", migrated.replacement().orElseThrow()));
    }
}
