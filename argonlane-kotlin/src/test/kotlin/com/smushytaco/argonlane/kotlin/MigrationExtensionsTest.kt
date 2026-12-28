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

package com.smushytaco.argonlane.kotlin

import com.smushytaco.argonlane.Secret
import com.smushytaco.argonlane.config.AssociatedData
import com.smushytaco.argonlane.config.KeyId
import com.smushytaco.argonlane.exception.AdmissionTimeoutException
import com.smushytaco.argonlane.exception.PasswordPolicyException
import com.smushytaco.argonlane.migration.*
import com.smushytaco.argonlane.password.PasswordPolicyViolation
import com.smushytaco.argonlane.password.PepperKeyring
import com.smushytaco.argonlane.password.UpgradeResult
import com.smushytaco.argonlane.spring.ArgonLaneEncoders
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder
import org.junit.jupiter.api.Test
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.userdetails.User
import java.util.*
import kotlin.test.*

/** Covers migration planning, approvals, deferrals and reported costs. */
class MigrationExtensionsTest {
    @Test
    fun requiredEnginesSupportDefaultsAndExplicitRouteChanges() {
        val engine = argon2id { memory = 64.KiB }
        val password = "example".toCharArray()
        val stored = engine.hashParsed(password)
        val ordinary = passwordMigration(source = engine, destination = engine)
        assertEquals(Charsets.UTF_8, ordinary.sourceCharset())
        assertEquals(Charsets.UTF_8, ordinary.destinationCharset())
        assertEquals(MigrationStatus.CURRENT, ordinary.verifyAndMigrate(password, stored).status())

        val alias = passwordMigration(engine, engine) { routeChanged = true }
        val rewritten = alias.verifyAndMigrate(password, stored)
        assertEquals(MigrationStatus.MIGRATED, rewritten.status())
        assertTrue(engine.verify(password, assertNotNull(rewritten.replacementOrNull)))
        assertEquals(MigrationStatus.CURRENT, ordinary.verifyAndMigrate(password, stored).status())
    }

    @Test
    fun deferredMigrationDistinguishesProposedAndAppliedReductions() {
        val source = argon2id { memory = 128.KiB }
        val target = argon2id { memory = 64.KiB }
        val password = "demo".toCharArray()
        val stored = source.hashParsed(password)
        assertTrue(stored.assessRehash(target).wouldDowngrade)
        assertFalse(stored.needsRehash(target))
        val result = source.migrationTo(target).verifyAndMigrate(password, stored)
        assertEquals(MigrationStatus.DEFERRED, result.status())
        assertEquals(MigrationDeferralReason.COST_REDUCTION, result.deferralReasonOrNull)
        assertTrue(result.wouldDowngrade)
        assertEquals(setOf(CostReduction.MEMORY), result.reductions)
        assertFalse(result.wasDowngraded)
        assertTrue(result.appliedReductions.isEmpty())
        assertNull(result.replacementOrNull)
    }

    @Test
    fun normalizedMigrationProfileAndProvider() {
        val engine = argon2 { memory = 64.KiB }
        val hash = engine.hashParsed("test".toCharArray())
        assertEquals(hash.passwordProfile, engine.passwordProfile)
        assertEquals(32, engine.passwordProfile.tagLength)
        assertFalse(assertNotNull(hash.planMigrationOrNull(passwordMigration(source = engine, destination = engine))).preservesSourceProfile)
        val writer = ArgonLanePasswordEncoder.of(engine)
        val router = ArgonLaneEncoders.delegating(writer)
            .acceptBareArgon2().upgradeLegacyIds(true).build()
        var stored = hash.encode()
        var notifications = 0
        val provider = router.asAuthenticationProvider(
            users = { name ->
                User.withUsername(name)
                    .password(stored).roles("USER").build()
            },
            updates = { _, original, replacement ->
                assertEquals(stored, original)
                stored = replacement
                true
            },
            timingProfile = engine.passwordProfile,
        ) { report ->
            assertEquals(MigrationStatus.MIGRATED, report.status())
            assertNull(report.deferralReasonOrNull)
            assertNull(report.violationOrNull)
            notifications++
        }
        val token = UsernamePasswordAuthenticationToken
            .unauthenticated("user", "test")
        assertTrue(assertNotNull(provider.authenticate(token)).isAuthenticated)
        assertEquals(1, notifications)
        assertTrue(stored.startsWith("{argonlane}"))
    }

    @Test
    fun crossEngineMigrationUsesSourceAndTypedPolicyFailures() {
        val old = argon2id { memory = 64.KiB; associatedData = AssociatedData.of(byteArrayOf(1)) }
        val writer = argon2id { memory = 128.KiB }
        val password = "test".toCharArray()
        val hash = old.hashParsed(password)
        val guarded = passwordMigration(source = old, destination = writer)
        assertNull(hash.planMigrationOrNull(guarded))
        val deferred = guarded.verifyAndMigrate(password, hash)
        assertTrue(deferred.isAuthenticated)
        assertEquals(MigrationDeferralReason.ASSOCIATED_DATA_CHANGE, deferred.deferralReasonOrNull)
        assertNull(deferred.replacementOrNull)
        assertNull(deferred.violationOrNull)
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH,
            MigrationResult.deferred(MigrationDeferralReason.PASSWORD_TOO_LONG).violationOrNull)
        val approved = passwordMigration(source = old, destination = writer) {
            policy = migrationPolicy(allowAssociatedDataChange = true)
        }
        val result = approved.verifyAndMigrate("test".encodeToByteArray(), hash.encode())
        assertTrue(writer.verify(password, assertNotNull(result.replacementOrNull)))
        assertNull(result.deferralReasonOrNull)
        val limited = verificationPolicy { maxPasswordSize = 2.bytes }
        val failure = assertFailsWith<PasswordPolicyException> { limited.checkPasswordLength(3) }
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, failure.violation)
    }

    @Test
    fun typedPlanningAndRouteOverrides() {
        val old = argon2id { memory = 128.KiB }
        val writer = argon2id { memory = 64.KiB }
        val hash = old.hashParsed("test".toCharArray())
        val denied = hash.planMigration(passwordMigration(source = old, destination = writer))
        assertEquals(MigrationDecision.Status.DEFERRED, denied.status())
        assertEquals(MigrationDeferralReason.COST_REDUCTION, denied.deferralReasonOrNull)
        assertNull(denied.planOrNull)
        assertNull(denied.violationOrNull)
        val approved = hash.planMigration(passwordMigration(source = old, destination = writer) {
            policy = migrationPolicy(allowCrossEngineCostReduction = true)
        })
        assertEquals(MigrationDecision.Status.RECOMMENDED, approved.status())
        assertTrue(assertNotNull(approved.planOrNull).assessment().isRecommended)
        val adapter = ArgonLanePasswordEncoder.of(writer)
        val previous = ArgonLanePasswordEncoder.of(old)
        val router = ArgonLaneEncoders.delegating(adapter)
            .registerRoute("reader", old.asPasswordVerifier()) { allowCrossEngineCostReduction(true) }
            .registerRoute("encoder", previous) { allowCrossEngineCostReduction(false) }
            .build()
        assertTrue(router.upgradeEncoding("{reader}" + hash.encode()))
        assertFalse(router.upgradeEncoding("{encoder}" + hash.encode()))
        assertEquals(MigrationStatus.MIGRATED, router.verifyAndMigrate("test", "{reader}" + hash.encode()).status())
        assertEquals(MigrationDeferralReason.COST_REDUCTION, router.verifyAndMigrate("test", "{encoder}" + hash.encode()).deferralReasonOrNull)
    }

    @Test
    fun sourceBudgetStatusAndSameEngineWriteId() {
        withRuntime({ workspaceMemoryBudget = 1.MiB }) { pool ->
            val reader = argon2id { runtime = pool; memory = 64.KiB }
            val writer = argon2id { memory = 3.MiB }
            val migration = passwordMigration(source = reader, destination = writer)
            val password = "test".toCharArray()
            val stored = argon2id { memory = 2.MiB }.hashParsed(password)
            val decision = stored.planMigration(migration)
            assertTrue(decision.isSourceBudgetExceeded)
            assertNull(decision.planOrNull)
            assertNull(stored.planMigrationOrNull(migration))
            assertFalse(reader.hashParsed(password).planMigration(migration).isSourceBudgetExceeded)
            val adapter = ArgonLanePasswordEncoder.of(writer)
            val router = ArgonLaneEncoders.delegating(adapter)
                .registerRoute("argonlane", writer.asPasswordVerifier()) {}
                .build()
            assertTrue(router.matches("test", router.encode("test")))
        }
    }

    /** A charset-only plan stays distinct from a simultaneous engine and route change. */
    @Test
    fun migrationReasonsAreIndependent() {
        val engine = argon2 { memory = 64.KiB }
        val stored = engine.hashParsed("test".toCharArray())
        val local = engine.migrationWithin(Charsets.ISO_8859_1)
        val text = assertNotNull(stored.planMigrationOrNull(local)).assessment()
        assertTrue(text.isMigrationRequested)
        assertTrue(text.charsetChanged)
        assertFalse(text.engineChanged)
        assertFalse(text.routeChanged)
        val combined = local.copy {
            destination(engine.toBuilder().build())
            routeChanged(true)
        }
        val all = assertNotNull(stored.planMigrationOrNull(combined)).assessment()
        assertTrue(all.engineChanged && all.routeChanged && all.charsetChanged)
        assertTrue(all.migrationIntent.engineChangeRequested && all.migrationIntent.routeChangeRequested)
        assertEquals(MigrationIntent.NONE, text.migrationIntent)
        assertTrue(all.isMigrationRequested)
        assertEquals(all, combined.verifyAndMigrate("test".toCharArray(), stored).assessmentOrNull)
        assertNull(combined.verifyAndMigrate("wrong".toCharArray(), stored).assessmentOrNull)
        assertFalse(stored.assessRehash(engine).isMigrationRequested)
    }

    /** A route veto keeps its request even when the profiles and encodings are identical. */
    @Test
    fun vetoedRouteKeepsItsIntent() {
        val engine = argon2 {
            memory = 64.KiB
            verificationPolicy = verificationPolicy { rehashPolicy = RehashPolicy { false } }
        }
        val migration = engine.migrationWithin().copy { routeChanged(true) }
        val input = "test".toCharArray()
        val stored = engine.hashParsed(input)
        val result = migration.verifyAndMigrate(input, stored)
        val comparison = assertNotNull(result.assessmentOrNull)
        assertEquals(stored.planMigration(migration).assessmentOrNull, comparison)
        assertTrue(comparison.isMigrationRequested)
        assertTrue(comparison.migrationIntent.routeChangeRequested)
        assertFalse(comparison.migrationIntent.engineChangeRequested)
        assertFalse(comparison.routeChanged)
        assertFalse(comparison.isRecommended)
        assertEquals(MigrationDeferralReason.POLICY_DECLINED, result.deferralReasonOrNull)
    }

    @Test
    fun migrationDslPreservesExceptionsFromRehashPolicy() {
        val reader = argon2 { memory = 64.KiB }
        val failure = AdmissionTimeoutException()
        val writer = argon2 {
            memory = 64.KiB
            verificationPolicy = verificationPolicy {
                rehashPolicy = RehashPolicy { throw failure }
            }
        }
        val migration = passwordMigration(source = reader, destination = writer)
        val password = byteArrayOf(1)
        val stored = reader.hashParsed(password)
        assertSame(failure, assertFailsWith<AdmissionTimeoutException> { stored.planMigration(migration) })
        assertSame(failure, assertFailsWith<AdmissionTimeoutException> { migration.verifyAndMigrate(password, stored) })
    }

    /** Shared Kotlin receivers preserve the observations even when the report omits the hash. */
    @Test
    fun costPropertiesWorkAcrossMigrationViews() {
        val reductions = setOf(CostReduction.MEMORY)
        val migrated = MigrationResult.migrated("replacement", reductions)
        val retained: CostOutcome = MigrationResult.migrated("rotated", reductions, true).toReport()
        val current: CostOutcome = MigrationResult.current(reductions)
        val report: CostOutcome = migrated.toReport()
        for (comparison in listOf<CostComparison>(migrated, report, retained, current)) {
            assertTrue(comparison.wouldDowngrade)
            assertEquals(reductions, comparison.reductions)
        }
        assertTrue(report.replacementGenerated)
        assertFalse(report.retainedProfile)
        assertTrue(report.wasDowngraded)
        assertEquals(reductions, report.appliedReductions)
        assertTrue(retained.replacementGenerated)
        assertTrue(retained.retainedProfile)
        assertFalse(current.replacementGenerated)
        assertFalse(current.retainedProfile)
        for (outcome in listOf(current, retained)) {
            assertFalse(outcome.wasDowngraded)
            assertTrue(outcome.appliedReductions.isEmpty())
        }
    }

    @Test
    fun upgradeReportsDistinguishRetainedAndAppliedReductions() {
        var selected = KeyId.of(byteArrayOf(1))
        val keys = object : PepperKeyring {
            override fun currentKeyId(): KeyId = selected
            override fun open(id: KeyId): Optional<Secret> =
                Optional.of(Secret.copyOf(id.bytes()))
        }
        val writer = argon2id { memory = 64.KiB; keyring = keys }
        val password = charArrayOf('a')
        val stored = writer.toBuilder().memory(128.KiB).build().hash(password)
        selected = KeyId.of(byteArrayOf(2))
        val retained = writer.verifyAndRehash(password, stored)
        assertTrue(retained.replacementGenerated)
        assertTrue(retained.retainedProfile)
        assertTrue(retained.wouldDowngrade)
        assertEquals(setOf(CostReduction.MEMORY), retained.reductions)
        assertTrue(retained.appliedReductions.isEmpty())
        assertFalse(retained.wasDowngraded)
        val replacement = checkNotNull(retained.replacementOrNull)
        assertEquals(128L, replacement.memory().toKiBExact())
        assertTrue(replacement.hasExplicitVersion())
        assertEquals(selected, replacement.keyId())
        assertFailsWith<IllegalArgumentException> {
            UpgradeResult(retained.verification, retained.replacement, false)
        }

        val approved = writer.toBuilder().verificationPolicy(verificationPolicy {
            rehashPolicy = RehashPolicy { true }
        }).build().verifyAndRehash(password, stored)
        assertFalse(approved.retainedProfile)
        assertTrue(approved.wouldDowngrade)
        assertTrue(approved.wasDowngraded)
        assertEquals(retained.reductions, approved.appliedReductions)
        assertEquals(64L, checkNotNull(approved.replacementOrNull).memory().toKiBExact())
    }

    /** Named policy arguments and the Spring route DSL use the same cross-engine permission. */
    @Test
    fun crossEnginePermissionExcludesAliases() {
        val writer = argon2id { memory = 64.KiB }
        val stored = writer.toBuilder().memory(128.KiB).build().hash("demo".toCharArray())
        val policy = migrationPolicy(allowCrossEngineCostReduction = true)
        assertTrue(policy.allowCrossEngineCostReduction())
        val router = ArgonLaneEncoders.delegating(writer.asPasswordEncoder())
            .upgradeLegacyIds(true)
            .registerRoute("alias", writer.asPasswordVerifier()) { allowCrossEngineCostReduction(true) }
            .register("reader", writer.toBuilder().build().asPasswordVerifier(), policy)
            .build()
        assertEquals(MigrationDeferralReason.COST_REDUCTION, router.verifyAndMigrate("demo", "{alias}$stored").deferralReasonOrNull)
        assertTrue(router.verifyAndMigrate("demo", "{reader}$stored").wasDowngraded)
    }
}
