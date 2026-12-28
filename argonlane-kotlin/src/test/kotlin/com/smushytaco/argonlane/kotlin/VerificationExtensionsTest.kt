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

import com.smushytaco.argonlane.Argon2
import com.smushytaco.argonlane.Secret
import com.smushytaco.argonlane.config.*
import com.smushytaco.argonlane.exception.PasswordPolicyException
import com.smushytaco.argonlane.exception.PepperProviderException
import com.smushytaco.argonlane.migration.*
import com.smushytaco.argonlane.password.PasswordEncoding
import com.smushytaco.argonlane.password.PasswordPolicyViolation
import com.smushytaco.argonlane.password.PasswordWriteResult
import com.smushytaco.argonlane.password.VerificationOutcome
import com.smushytaco.argonlane.platform.FailureReason
import com.smushytaco.argonlane.spring.ArgonLaneEncoders
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder
import org.junit.jupiter.api.Test
import java.security.SecureRandom
import java.util.*
import kotlin.test.*

/** Checks verification properties, policy constraints and Spring adapters. */
class VerificationExtensionsTest {
    @Test
    fun optionalSpringVerifierAndMigrationSettings() {
        val engine = argon2 { memory = 64.KiB }
        val verifier = engine.asPasswordVerifier()
        assertTrue(verifier.matches("test", engine.hash("test".toCharArray())))
        assertFalse(verifier.matches(null, null))
        assertEquals(MigrationPolicy.builder().build(), migrationPolicy())
        val policy = migrationPolicy(allowAssociatedDataChange = true)
        assertTrue(policy.allowAssociatedDataChange())
        assertFalse(policy.allowPepperRemoval())
        assertFalse(policy.allowCrossEngineCostReduction())
    }

    @Test
    fun sealedOutcomeExtensionsAndValidatedTextConfiguration() {
        fun classify(outcome: MigrationOutcome): Boolean = when (outcome) {
            is MigrationResult -> false
            is MigrationReport -> true
        }
        val result = MigrationResult.current()
        val outcome: MigrationOutcome = result.toReport()
        assertFalse(classify(result))
        assertTrue(classify(outcome))
        assertFalse(outcome.wouldDowngrade)
        assertFalse(outcome.wasDowngraded)
        assertTrue(outcome.appliedReductions.isEmpty())
        assertNull(outcome.violationOrNull)
        assertNull(outcome.admissionFailureOrNull)
        assertNull(outcome.assessmentOrNull)
        assertNull(outcome.deferralReasonOrNull)
        assertFailsWith<IllegalArgumentException> { MigrationResult.failed().toReport() }
        val engine = argon2id()
        val latin = PasswordEncoding.text(Charsets.ISO_8859_1)
        val plan = passwordMigration(source = engine, destination = engine) {
            sourceEncoding = latin
            destinationCharset = Charsets.UTF_16LE
            assertSame(latin.value(), sourceCharset)
            assertSame(Charsets.UTF_16LE, destinationEncoding.value())
        }
        assertSame(latin.value(), plan.sourceCharset())
        assertSame(Charsets.UTF_16LE, plan.destinationCharset())
    }

    @Test
    fun bareVerifierAndPolicyIntent() {
        var observed = MigrationIntent.NONE
        val policy = VerificationPolicy.builder().rehashPolicy { context ->
            observed = context.migrationIntent
            assertSame(context.reasons(), context.reasons)
            assertSame(context.reductions(), context.reductions)
            assertEquals(context.stored.tagLength(), context.effectiveParameters.outputLength().asLong.toInt())
            assertEquals(context.target, context.targetProfile.parameters())
            assertEquals(context.targetSaltLength, context.targetProfile.saltLength())
            assertEquals(context.requiresKeyRotation(), context.requiresKeyRotation)
            assertEquals(context.sourceEncoding, context.destinationEncoding)
            context.isMigrationRequested && !context.wouldDowngrade()
        }.build()
        val engine = Argon2.builder().memory(64.KiB).verificationPolicy(policy).build()
        val encoder = ArgonLanePasswordEncoder.of(engine)
        Secret.copyOf(byteArrayOf(1)).use { secret ->
            val reader = engine.withSecret(secret)
            val router = ArgonLaneEncoders.delegating(encoder)
                .acceptBareArgon2(reader.asPasswordVerifier()) { allowPepperRemoval(true) }.build()
            val stored = reader.hash("test".toCharArray())
            val result = router.verifyAndMigrate("test", stored)
            assertEquals(MigrationIntent.ENGINE_AND_ROUTE_CHANGE, observed)
            assertTrue(router.matches("test", assertNotNull(result.replacementOrNull)))
        }
        val report = MigrationReport(
            MigrationStatus.DEFERRED, Optional.of(MigrationDeferralReason.DESTINATION_POLICY_REJECTED),
            Optional.of(PasswordPolicyViolation.ENCODED_LENGTH), Optional.empty(), emptySet(), false,
        )
        assertNull(report.admissionFailureOrNull)
        assertNull(report.assessmentOrNull)
        assertEquals(MigrationDeferralReason.DESTINATION_POLICY_REJECTED, report.deferralReasonOrNull)
        assertEquals(PasswordPolicyViolation.ENCODED_LENGTH, report.violationOrNull)
    }

    @Test
    fun saltSourceRunsOnlyAfterValidationAndPropagatesItsOwnFailure() {
        val failure = PepperProviderException()
        val reader = argon2 { memory = 64.KiB }
        val writer = argon2 {
            memory = 64.KiB
            verificationPolicy = verificationPolicy { maxPasswordSize = 1.bytes }
            secureRandom = object : SecureRandom() {
                override fun nextBytes(bytes: ByteArray) { throw failure }
            }
        }
        val rejected = assertFailsWith<PasswordPolicyException> { writer.hash("é".toCharArray()) }
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, rejected.violation)
        val migration = passwordMigration(source = reader, destination = writer)
        val password = byteArrayOf(1)
        val stored = reader.hashParsed(password)
        assertSame(failure, assertFailsWith<PepperProviderException> { migration.verifyAndMigrate(password, stored) })
    }

    @Test
    fun writeResultsExposeOnlyReplacementAndDeferralDetails() {
        withRuntime({ workspaceMemoryBudget = 1.MiB }) { pool ->
            val writer = argon2 { runtime = pool; memory = 64.KiB }
            val password = "verified".toCharArray()
            val result: PasswordWriteResult = writer.writeAfterAuthentication(password)
            assertTrue(result.isWritten)
            assertTrue(writer.verify(password, assertNotNull(result.replacementOrNull)))
            assertNull(result.deferralReasonOrNull)
            assertNull(result.violationOrNull)
            assertNull(result.admissionFailureOrNull)
            val limited = argon2 { runtime = pool; memory = 1.MiB }.writeAfterAuthentication(byteArrayOf(1))
            assertFalse(limited.isWritten)
            assertNull(limited.replacementOrNull)
            assertEquals(MigrationDeferralReason.ADMISSION_REJECTED, limited.deferralReasonOrNull)
            assertEquals(FailureReason.BUDGET_EXCEEDED, limited.admissionFailureOrNull)
            assertNull(limited.violationOrNull)
            val invalid = argon2 { outputLength = 8 }.writeAfterAuthentication(password)
            assertEquals(PasswordPolicyViolation.OUTPUT_LENGTH, invalid.violationOrNull)
        }
    }

    /** Explicit units share one ceiling and preserve exact KiB until a new value is assigned. */
    @Test
    fun verificationMemoryUnitsUseCheckedConversion() {
        val exact = verificationPolicy {
            maxMemory = 1025.KiB
            assertEquals(1L, maxMemory.toMiB())
            assertEquals(1025L, maxMemory.toKiBExact())
            maxMemory = 2.MiB
            assertEquals(2048L, maxMemory.toKiBExact())
            assertFailsWith<ArithmeticException> { maxMemory = Long.MAX_VALUE.MiB }
            assertEquals(2048L, maxMemory.toKiBExact())
            maxMemory = 2050.KiB
        }
        assertEquals(2050L, exact.maxMemory().toKiBExact())
        assertFailsWith<IllegalArgumentException> { verificationPolicy { maxMemory = 0.MiB } }
    }

    /** Mutating an input set inside the DSL must not change a previous assignment. */
    @Test
    fun verificationAllowlistsAreSnapshots() {
        val algorithms = mutableSetOf(Algorithm.ARGON2ID)
        val versions = mutableSetOf(Version.V13)
        val policy = verificationPolicy {
            allowedAlgorithms = algorithms
            allowedVersions = versions
            algorithms.add(Algorithm.ARGON2I)
            versions.add(Version.V10)
            assertEquals(setOf(Algorithm.ARGON2ID), allowedAlgorithms)
            assertEquals(setOf(Version.V13), allowedVersions)
            allowedAlgorithms = algorithms
            allowedVersions = versions
            algorithms.clear()
            versions.clear()
        }
        assertEquals(setOf(Algorithm.ARGON2ID, Algorithm.ARGON2I), policy.allowedAlgorithms())
        assertEquals(setOf(Version.V13, Version.V10), policy.allowedVersions())
    }

    /** The shared receivers expose authentication and destination refusals independently. */
    @Test
    fun sharedOutcomeProperties() {
        val engine = argon2id { memory = 64.KiB }
        val chars = charArrayOf('é')
        val stored = engine.hashParsed(chars)
        val successful: VerificationOutcome = engine.verifyAndRehash(chars, stored)
        assertTrue(successful.isMatch)
        assertFalse(successful.isUnmappable)
        assertNull(successful.violationOrNull)
        for (outcome in listOf<VerificationOutcome>(
            engine.verifyDetailed(chars, Charsets.US_ASCII, stored),
            engine.verifyAndAssess(chars, Charsets.US_ASCII, stored),
            engine.verifyAndRehash(chars, Charsets.US_ASCII, stored),
        )) {
            assertFalse(outcome.isMatch)
            assertTrue(outcome.isUnmappable)
            assertNull(outcome.violationOrNull)
        }
        val limited = engine.toBuilder().verificationPolicy(verificationPolicy { maxPasswordSize = 1.bytes }).build()
        val verification: VerificationOutcome = limited.verifyAndRehash(chars, stored)
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, verification.violationOrNull)
        val write: MigrationDiagnostics = limited.writeAfterAuthentication(chars)
        assertEquals(MigrationDeferralReason.PASSWORD_TOO_LONG, write.deferralReasonOrNull)
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, write.violationOrNull)
        assertNull(write.admissionFailureOrNull)
        val report: MigrationDiagnostics = MigrationResult.admissionRejected(FailureReason.BUDGET_EXCEEDED).toReport()
        assertEquals(MigrationDeferralReason.ADMISSION_REJECTED, report.deferralReasonOrNull)
        assertEquals(FailureReason.BUDGET_EXCEEDED, report.admissionFailureOrNull)
        assertNull(report.violationOrNull)
    }

    /** Check the exact byte boundary and the priority of an oversized PHC record. */
    @Test
    fun verificationLimitsUseSelectedEncoding() {
        val engine = argon2id {
            memory = 64.KiB
            verificationPolicy = verificationPolicy { maxPasswordSize = 1.bytes }
        }
        val chars = charArrayOf('\u00e9')
        val hash = engine.hashParsed(chars, Charsets.ISO_8859_1)
        val atLimit = engine.toBuilder().verificationPolicy(verificationPolicy {
            maxPasswordSize = 1.bytes
            maxEncodedLength = hash.encodedLength
        }).build()
        assertTrue(atLimit.verify(chars, Charsets.ISO_8859_1, hash))
        assertTrue(atLimit.verify(byteArrayOf(0xe9.toByte()), hash.encode()))
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, atLimit.verifyDetailed(chars, hash).violationOrNull)
        val limited = engine.toBuilder().verificationPolicy(verificationPolicy {
            maxPasswordSize = 1.bytes
            maxEncodedLength = hash.encodedLength - 1
        }).build()
        val reason = PasswordPolicyViolation.ENCODED_LENGTH
        assertEquals(reason, limited.verifyDetailed(chars, hash).violationOrNull)
        assertEquals(reason, limited.verifyAndAssess(chars, hash).violationOrNull)
        assertEquals(reason, limited.verifyAndRehash(chars, hash).violationOrNull)
    }

    /** Exercise the three typed diagnostic extensions and both DSL context setters. */
    @Test
    fun typedVerificationAndMetadata() {
        val id = KeyId.of(byteArrayOf(1))
        val context = AssociatedData.of(byteArrayOf(2))
        val source = argon2id {
            memory = 64.KiB
            keyId = id
            associatedData = context
        }
        val password = charArrayOf('a', 'b')
        val hash = source.hashParsed(password)
        assertEquals(id, hash.keyId)
        assertNull(source.verifyDetailed(password, hash).violationOrNull)
        assertNull(source.verifyAndAssess(password, hash).violationOrNull)
        assertNull(source.verifyAndRehash(password, hash).violationOrNull)
        val reader = argon2id {
            profile(source.passwordProfile)
            clearAssociatedData()
        }
        assertEquals(id, reader.parameters().keyId())
        assertTrue(reader.parameters().associatedData().isEmpty)
        val reason = PasswordPolicyViolation.ASSOCIATED_DATA
        assertEquals(reason, reader.verifyDetailed(password, hash).violationOrNull)
        assertEquals(reason, reader.verifyAndAssess(password, hash.encode()).violationOrNull)
        assertEquals(reason, reader.verifyAndRehash(password, hash).violationOrNull)
        val params = argon2Parameters {
            associatedData = context
            clearAssociatedData()
        }
        assertTrue(params.associatedData().isEmpty)
    }
}
