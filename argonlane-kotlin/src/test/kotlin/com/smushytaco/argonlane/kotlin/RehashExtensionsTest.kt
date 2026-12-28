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
import com.smushytaco.argonlane.config.Version
import com.smushytaco.argonlane.migration.*
import com.smushytaco.argonlane.platform.FailureReason
import com.smushytaco.argonlane.spring.ArgonLaneEncoders
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder
import org.junit.jupiter.api.Test
import kotlin.test.*

/** Checks rehash decisions for stored profiles, overrides and credentials. */
class RehashExtensionsTest {
    @Test
    fun defaultRehashExtensionsUseUtf8AndRespectTrustedVersions() {
        val engine = argon2id { memory = 128.KiB }
        val stored = engine.hashParsed("demo".toCharArray())
        assertEquals(stored.assessRehash(engine, Charsets.UTF_8), stored.assessRehash(engine))
        assertFalse(stored.needsRehash(engine))
        assertFailsWith<IllegalArgumentException> { stored.assessRehash(engine, Version.V10) }

        val versionless = stored.encode().replace($$"$v=19", "").parseArgon2Hash()
        assertFailsWith<IllegalArgumentException> { versionless.assessRehash(engine) }
        assertFailsWith<IllegalArgumentException> { versionless.needsRehash(engine) }
        val assessment = versionless.assessRehash(engine, sourceVersion = Version.V13)
        assertEquals(versionless.assessRehash(engine, Version.V13, Charsets.UTF_8), assessment)
        assertTrue(assessment.isRecommended)
        assertFalse(assessment.wouldDowngrade)

        val reader = argon2id {
            memory = 128.KiB
            verificationPolicy = verificationPolicy { versionlessAs = Version.V13 }
        }
        assertEquals(assessment, versionless.assessRehash(reader))
        assertTrue(versionless.needsRehash(reader))
    }

    @Test
    fun explicitParametersAndMigrationFactories() {
        val source = argon2id {
            memory = 128.KiB
            verificationPolicy = verificationPolicy { versionlessAs = Version.V13 }
        }
        val password = byteArrayOf(1)
        val current = source.hashParsed(password)
        assertEquals(current.parameters(), current.explicitParametersOrNull)
        val old = current.encode().replace($$"$v=19", "").parseArgon2Hash()
        assertNull(old.explicitParametersOrNull)
        assertEquals(current.parameters().algorithm(), old.algorithm)
        assertEquals(128L, old.memory.toKiBExact())
        assertEquals(current.parameters().iterations(), old.iterations)
        assertEquals(current.parameters().parallelism(), old.parallelism)
        assertEquals(current.parameters().associatedData(), old.associatedData)
        assertEquals(current.salt().size, old.saltLength)
        assertEquals(current.tag().size, old.tagLength)
        assertEquals(current.parameters(), old.parameters(Version.V13))
        assertEquals(MigrationStatus.CURRENT, source.migrationWithin().verifyAndMigrate(password, current).status())
        val writer = argon2id {
            memory = 64.KiB
            verificationPolicy = verificationPolicy {
                rehashPolicy = RehashPolicy {
                    assertEquals(setOf(CostReduction.MEMORY), it.reductions)
                    assertTrue(it.wouldDowngrade)
                    false
                }
            }
        }
        val decision = old.planMigration(source.migrationTo(writer))
        assertTrue(decision.wouldDowngrade)
        assertEquals(setOf(CostReduction.MEMORY), decision.reductions)
        assertEquals(MigrationDeferralReason.POLICY_DECLINED, decision.deferralReasonOrNull)
        val result = source.migrationTo(writer).verifyAndMigrate(password, old)
        assertTrue(result.wouldDowngrade)
        assertEquals(decision.reductions, result.reductions)
        val report = MigrationReport(
            result.status(), result.deferralReason(), result.violation(), result.admissionFailure(), result.reductions, result.retainedProfile, result.assessment(),
        )
        assertTrue(report.wouldDowngrade)
        val comparison = assertNotNull(decision.assessmentOrNull)
        assertFalse(comparison.engineChanged)
        assertTrue(comparison.isMigrationRequested)
        assertEquals(MigrationIntent.ENGINE_CHANGE, comparison.migrationIntent)
        assertTrue(comparison.migrationIntent.engineChangeRequested)
        assertFalse(comparison.migrationIntent.routeChangeRequested)
        assertFalse(comparison.isRecommended)
        assertEquals(comparison, result.assessmentOrNull)
        assertEquals(comparison, report.assessmentOrNull)
        assertEquals(result.reductions, report.reductions)
        assertFalse(result.wasDowngraded)
        assertFalse(report.wasDowngraded)
        assertFalse(report.retainedProfile)
        assertTrue(result.appliedReductions.isEmpty())
        assertTrue(report.appliedReductions.isEmpty())
        val approved = passwordMigration(source = source, destination = argon2id { memory = 64.KiB }) {
            policy = migrationPolicy(allowCrossEngineCostReduction = true)
        }.verifyAndMigrate(password, current)
        assertTrue(approved.wasDowngraded)
        assertEquals(setOf(CostReduction.MEMORY), approved.appliedReductions)
        val alias = passwordMigration(source = source, destination = source) {
            routeChanged = true
        }
        assertEquals(MigrationDecision.Status.RECOMMENDED, current.planMigration(alias).status())
    }

    @Test
    fun lifecycleAndAssessmentExtensions() {
        val closed = withRuntime({ workspaceMemoryBudget = 1.MiB }) { runtime ->
            val engine = argon2 { memory = 64.KiB; this.runtime = runtime }
            Secret.copyOf(byteArrayOf(1)).use { secret ->
                engine.withSecret(secret) { view ->
                    val stored = view.hash("test".toCharArray())
                    val result = view.assessRehash(stored)
                    assertFalse(result.isRecommended)
                    assertFalse(result.wouldDowngrade)
                    assertFalse(result.needsKeyRotation)
                }
                assertFalse(secret.isClosed)
            }
            runtime
        }
        assertTrue(closed.isClosed)
    }

    @Test
    fun profilesAndCredentialAwareMigration() {
        val engine = argon2 { memory = 64.KiB; saltLength = 8; outputLength = 24 }
        val password = "test".toCharArray()
        val hash = engine.hashParsed(password)
        assertEquals(24, engine.passwordProfile.tagLength)
        assertEquals(hash.tagLength, hash.passwordProfile.tagLength)
        assertEquals(engine.passwordProfile, hash.passwordProfile)
        assertEquals(engine.passwordProfile, hash.passwordProfile(Version.V13))
        val copy = argon2 { profile(hash.passwordProfile) }
        val assessed = copy.verifyAndAssess(password, hash)
        assertTrue(assessed.isMatch)
        assertNotNull(assessed.assessmentOrNull)
        assertFalse(assessed.requiresRehash)
        assertNull(copy.verifyAndAssess(byteArrayOf(1), hash).assessmentOrNull)
        val encoder = ArgonLanePasswordEncoder.of(copy)
        val router = ArgonLaneEncoders.delegating(encoder)
            .acceptBareArgon2().upgradeLegacyIds(true).build()
        val result = router.verifyAndMigrate("test", hash.encode())
        assertTrue(result.isAuthenticated)
        assertNull(result.deferralReasonOrNull)
        assertTrue(router.matches("test", assertNotNull(result.replacementOrNull)))
    }

    @Test
    fun recommendedAndIndependentPlanWrites() {
        val writer = argon2 { memory = 64.KiB }
        val text = "test".toCharArray()
        val binary = "test".encodeToByteArray()
        val stronger = argon2 { memory = 128.KiB }.hashParsed(text)
        val declined = assertNotNull(stronger.planMigrationOrNull(passwordMigration(source = writer, destination = writer)))
        assertEquals(writer.passwordProfile, declined.replacementProfile)
        assertNull(declined.hashIfRecommendedOrNull(binary))
        assertNull(declined.hashIfRecommendedOrNull(text))
        assertTrue(writer.verify(text, declined.hashAfterApproval(binary)))
        val route = passwordMigration(source = writer, destination = argon2 { memory = 128.KiB })
        val recommended = assertNotNull(writer.hashParsed(text).planMigrationOrNull(route))
        recommended.validateReplacement()
        assertEquals(recommended.replacementProfile, assertNotNull(recommended.hashIfRecommendedOrNull(text)).passwordProfile)
        assertEquals(recommended.replacementProfile, assertNotNull(recommended.hashIfRecommendedOrNull(binary)).passwordProfile)
    }

    @Test
    fun normalizedProfilesAndTypedAdmissionFailures() {
        val engine = argon2 {
            memory = 64.KiB
            verificationPolicy = verificationPolicy {
                rehashPolicy = RehashPolicy { it.sourceProfile != it.targetProfile }
            }
        }
        val bytes = byteArrayOf(1)
        val stored = engine.hashParsed(bytes)
        assertNull(engine.verifyAndRehash(bytes, stored).replacementOrNull)
        withRuntime({ workspaceMemoryBudget = 1.MiB }) { limited ->
            val migration = passwordMigration(
                source = engine,
                destination = engine.toBuilder().runtime(limited).memory(2.MiB).build(),
            )
            val decision = stored.planMigration(migration)
            assertEquals(FailureReason.BUDGET_EXCEEDED, decision.admissionFailureOrNull)
            val result = migration.verifyAndMigrate(bytes, stored)
            assertEquals(decision.admissionFailureOrNull, result.admissionFailureOrNull)
            val report = MigrationReport(
                result.status(), result.deferralReason(), result.violation(), result.admissionFailure(), result.reductions, result.retainedProfile, result.assessment(),
            )
            assertEquals(FailureReason.BUDGET_EXCEEDED, report.admissionFailureOrNull)
            assertNull(report.violationOrNull)
        }
    }
}
