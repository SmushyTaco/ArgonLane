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

import com.smushytaco.argonlane.config.Version
import com.smushytaco.argonlane.migration.*
import com.smushytaco.argonlane.password.PasswordEncoding
import org.junit.jupiter.api.Test
import kotlin.test.*

/** Checks the DSL and extensions against non-ASCII credentials. */
class CharsetMigrationTest {
    @Test
    fun textAndParsedRehashExtensionsRespectSourceVersionsAndEncodings() {
        val engine = argon2id { memory = 64.KiB }
        val latin = Charsets.ISO_8859_1
        val binary = PasswordEncoding.binary()
        val text = engine.hash(byteArrayOf(1))
        val parsed = text.parseArgon2Hash()
        assertEquals(parsed.assessRehash(engine), text.assessRehash(engine))
        assertEquals(parsed.assessRehash(engine, latin), text.assessRehash(engine, latin))
        assertEquals(parsed.assessRehash(engine, binary), text.assessRehash(engine, binary))
        assertFalse(text.needsRehash(engine))
        assertFalse(text.needsRehash(engine, latin))
        assertFalse(text.needsRehash(engine, binary))
        val source = Version.V13
        val legacy = text.replace($$"$v=19", "")
        val stored = legacy.parseArgon2Hash()
        assertFailsWith<IllegalArgumentException> { legacy.needsRehash(engine) }
        assertFailsWith<IllegalArgumentException> { legacy.assessRehash(engine) }
        assertEquals(stored.assessRehash(engine, source), legacy.assessRehash(engine, source))
        assertEquals(stored.assessRehash(engine, source, latin), legacy.assessRehash(engine, source, latin))
        assertEquals(stored.assessRehash(engine, source, binary), legacy.assessRehash(engine, source, binary))
        assertTrue(legacy.needsRehash(engine, source))
        assertTrue(legacy.needsRehash(engine, source, latin))
        assertTrue(legacy.needsRehash(engine, source, binary))
        assertTrue(stored.needsRehash(engine, source))
        assertTrue(stored.needsRehash(engine, source, latin))
        assertTrue(stored.needsRehash(engine, source, binary))
        assertFalse(stored.hasExplicitVersion())
        assertFailsWith<IllegalArgumentException> { text.needsRehash(engine, Version.V10, binary) }
        assertFailsWith<IllegalArgumentException> { parsed.needsRehash(engine, Version.V10, latin) }
        assertFailsWith<IllegalArgumentException> { text.assessRehash(engine, Version.V10) }
    }

    @Test
    fun migrationBuilderIsIndependentAndMatchesNamedFlags() {
        var calls = 0
        val permissions = migrationPolicy {
            calls++
            allowPepperRemoval(true)
            allowAssociatedDataChange(true)
            allowCrossEngineCostReduction(true)
        }
        assertEquals(1, calls)
        assertEquals(migrationPolicy(
            allowPepperRemoval = true,
            allowAssociatedDataChange = true,
            allowCrossEngineCostReduction = true
        ), permissions)
        assertEquals(MigrationPolicy.defaults(), migrationPolicy {})
        assertEquals(migrationPolicy(), migrationPolicy { allowPepperRemoval(false) })
        assertFailsWith<IllegalStateException> { migrationPolicy { error("rejected") } }
    }

    @Test
    fun policyAndPlanExposeTheSameEncodingView() {
        fun verify(view: RehashEncoding): Boolean {
            assertEquals(Charsets.ISO_8859_1, view.sourceCharsetOrNull)
            assertEquals(Charsets.UTF_8, view.destinationCharsetOrNull)
            assertEquals(Charsets.ISO_8859_1.asPasswordEncoding(), view.sourceEncoding)
            assertEquals(PasswordEncoding.UTF_8, view.destinationEncoding)
            assertTrue(view.requiresReencoding)
            return when (view) {
                is RehashContext -> true
                is RehashPlan -> false
            }
        }
        var called = false
        val engine = argon2id { memory = 64.KiB }
        val policy = verificationPolicy {
            rehashPolicy = RehashPolicy {
                called = verify(it)
                true
            }
        }
        val target = engine.toBuilder().verificationPolicy(policy).build()
        val stored = engine.hashParsed("example".toCharArray(), Charsets.ISO_8859_1)
        val route = engine.migrationTo(target, Charsets.ISO_8859_1)
        assertFalse(verify(checkNotNull(stored.planMigrationOrNull(route))))
        assertTrue(called)
        val binary: RehashEncoding = checkNotNull(stored.planMigrationOrNull(engine.migrationWithin(), PasswordEncoding.binary()))
        assertNull(binary.sourceCharsetOrNull)
        assertNull(binary.destinationCharsetOrNull)
        assertFalse(binary.requiresReencoding)
    }

    @Test
    fun migrationFactoriesAndPlannedReplacementsAgree() {
        val engine = argon2id { memory = 64.KiB }
        val legacy = Charsets.ISO_8859_1
        val chars = charArrayOf(0xe9.toChar())
        val stored = engine.hashParsed(chars, legacy)
        val route = passwordMigration(source = engine, destination = engine) {
            sourceCharset = legacy
            destinationCharset = Charsets.UTF_8
        }
        for (migration in listOf(route, engine.migrationWithin(legacy), engine.migrationTo(engine.toBuilder().build(), legacy))) {
            val next = checkNotNull(migration.verifyAndMigrate(chars, stored).replacementOrNull)
            assertTrue(engine.verify(chars, next))
            assertFalse(engine.verify(chars, legacy, next))
            val plan = checkNotNull(stored.planMigrationOrNull(migration))
            assertTrue(engine.verify(chars, checkNotNull(plan.hashIfRecommendedOrNull(chars, Charsets.UTF_8))))
        }
        engine.withDerivedSecret(chars, legacy, stored.salt(), 16) { assertEquals(16L, it.length()) }
    }

    @Test
    fun springExtensionsKeepTheExplicitEncoding() {
        val engine = argon2id { memory = 64.KiB }
        val input = 0xe9.toChar().toString()
        val encoder = engine.asPasswordEncoder(Charsets.ISO_8859_1)
        val stored = checkNotNull(encoder.encode(input))
        val verifier = encoder.verifier
        assertSame(encoder.verifier(), verifier)
        assertSame(verifier, encoder.verifier)
        assertSame(encoder.passwordEncoding, verifier.passwordEncoding)
        assertTrue(verifier.matches(input, stored))
        assertTrue(engine.asPasswordVerifier(Charsets.ISO_8859_1).matches(input, stored))
        assertFalse(engine.asPasswordVerifier().matches(input, stored))
    }

    @Test
    fun metadataAndCopiedRoutesRetainTheSelectedEncoding() {
        val engine = argon2id { memory = 64.KiB }
        val legacy = Charsets.ISO_8859_1
        val input = charArrayOf(0xe9.toChar())
        val stored = engine.hashParsed(input, legacy)
        assertFalse(stored.needsRehash(engine, legacy))
        assertFalse(stored.assessRehash(engine, legacy).isRecommended)
        assertFalse(stored.assessRehash(engine, engine.parameters().version(), legacy).isRecommended)
        val route = engine.migrationWithin(Charsets.UTF_8)
        val copied = route.copy { sourceCharset(legacy) }
        assertEquals(copied.planRehash(stored).status(), stored.planMigration(route, legacy).status())
        assertEquals(Charsets.UTF_8, checkNotNull(stored.planMigrationOrNull(route, legacy)).destinationCharsetOrNull)
        val writer = engine.asPasswordEncoder(legacy)
        val spring = writer.withSpringArgon2Aliases { writeId("current") }
        val record = "{argon2}" + engine.hash(input)
        assertTrue(spring.matches(input.concatToString(), record))
        assertFalse(writer.withSpringArgon2Aliases(legacy).matches(input.concatToString(), record))
    }

    /** The DSL and extension methods must use the same metadata as the actual login. */
    @Test
    fun encodingDescriptorsAndPlanGuardsAgree() {
        val binary = PasswordEncoding.binary()
        val latin = Charsets.ISO_8859_1
        val trusted = latin.asPasswordEncoding()
        val engine = argon2id {
            memory = 64.KiB
            verificationPolicy = verificationPolicy {
                rehashPolicy = RehashPolicy { context ->
                    if (context.sourceEncoding().isBinary) {
                        assertNull(context.sourceCharsetOrNull)
                        assertNull(context.destinationCharsetOrNull)
                    }
                    context.sourceEncoding().isBinary || context.charsetChanged()
                }
            }
        }
        val bytes = byteArrayOf(0xe9.toByte())
        val stored = engine.hashParsed(bytes)
        val route = engine.migrationWithin(Charsets.UTF_8)
        assertTrue(stored.needsRehash(engine, binary))
        assertTrue(stored.assessRehash(engine, binary).isRecommended)
        assertFalse(stored.assessRehash(engine, engine.parameters().version(), trusted).isRecommended)
        assertFalse(stored.canUpgradeAutomatically(route))
        assertFalse(stored.canUpgradeAutomatically(route, latin))
        assertFalse(stored.canUpgradeAutomatically(route, trusted))
        assertTrue(stored.canUpgradeAutomatically(route, binary))
        val binaryPlan = checkNotNull(stored.planMigrationOrNull(route, binary))
        assertNull(binaryPlan.sourceCharsetOrNull)
        assertNull(binaryPlan.destinationCharsetOrNull)
        assertFalse(binaryPlan.requiresReencoding)
        assertTrue(engine.verify(bytes, checkNotNull(binaryPlan.hashIfRecommendedOrNull(bytes))))
        val plan = checkNotNull(stored.planMigration(route, trusted).planOrNull)
        assertTrue(plan.requiresReencoding)
        assertEquals(latin, plan.sourceCharsetOrNull)
        assertEquals(Charsets.UTF_8, plan.destinationCharsetOrNull)
        assertFailsWith<IllegalStateException> { plan.hashIfRecommendedOrNull(bytes) }
        val chars = charArrayOf(0xe9.toChar())
        assertFailsWith<IllegalArgumentException> { plan.hashIfRecommendedOrNull(chars, latin) }
        assertTrue(engine.verify(chars, checkNotNull(plan.hashIfRecommendedOrNull(chars))))
        assertEquals(trusted, engine.asPasswordEncoder(latin).passwordEncoding)
        assertEquals(trusted, engine.asPasswordVerifier(latin).passwordEncoding)
    }

    @Test
    fun unmappableResultsAreDistinctFromOrdinaryMismatches() {
        val engine = argon2id { memory = 64.KiB }
        val ascii = Charsets.US_ASCII
        val original = charArrayOf('a')
        val stored = engine.hashParsed(original, ascii)
        val input = charArrayOf('\u00e9')
        assertTrue(engine.verifyDetailed(input, ascii, stored).isUnmappable)
        assertTrue(engine.verifyAndAssess(input, ascii, stored).isUnmappable)
        val upgrade = engine.verifyAndRehash(input, ascii, stored)
        assertTrue(upgrade.isUnmappable)
        assertNull(upgrade.replacementOrNull)
        assertFalse(engine.verifyDetailed(original, ascii, stored).isUnmappable)
        assertFalse(engine.verifyAndAssess(charArrayOf('b'), ascii, stored).isUnmappable)
    }
}
