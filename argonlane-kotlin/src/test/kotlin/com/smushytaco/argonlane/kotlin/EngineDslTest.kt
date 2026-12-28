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
import com.smushytaco.argonlane.migration.RehashPolicy
import com.smushytaco.argonlane.password.PasswordEncoding
import com.smushytaco.argonlane.password.PasswordPolicyViolation
import com.smushytaco.argonlane.password.PepperKeyring
import org.junit.jupiter.api.Test
import java.util.*
import kotlin.test.*

/** Checks variant factories, parameter copies and nullable configuration properties. */
class EngineDslTest {
    /** Java's sealed metadata hierarchy remains exhaustive from Kotlin. */
    @Test
    fun metadataRetainsItsConcreteType() {
        fun roundTrip(value: PhcMetadata): PhcMetadata = when (value) {
            is KeyId -> KeyId.fromBase64(value.base64())
            is AssociatedData -> AssociatedData.fromBase64(value.base64())
        }
        val key: PhcMetadata = KeyId.of(byteArrayOf(1))
        val data: PhcMetadata = AssociatedData.of(byteArrayOf(1))
        assertEquals(key, roundTrip(key))
        assertEquals(data, roundTrip(data))
        assertNotEquals(key, data)
        assertContentEquals(key.bytes(), data.bytes())
    }

    @Test
    fun namedFactoriesExposeAndEnforceTheVariantDuringConfiguration() {
        val factories: Map<Algorithm, (Argon2Config.() -> Unit) -> Argon2> = mapOf(
            Algorithm.ARGON2ID to ::argon2id,
            Algorithm.ARGON2I to ::argon2i,
            Algorithm.ARGON2D to ::argon2d,
        )
        for ([expected, factory] in factories) {
            val same = argon2 { algorithm = expected; memory = 64.KiB; saltLength = 12 }.passwordProfile
            val engine = factory {
                assertEquals(expected, algorithm)
                algorithm = expected
                profile(same)
            }
            assertEquals(same, engine.passwordProfile)
            for (other in factories.keys - expected) {
                val different = argon2 { algorithm = other; memory = 128.KiB }.passwordProfile
                assertFailsWith<IllegalArgumentException> { factory { algorithm = other } }
                assertFailsWith<IllegalArgumentException> { factory { profile(different) } }
                val preserved = factory {
                    profile(same)
                    assertFailsWith<IllegalArgumentException> { profile(different) }
                    assertEquals(expected, algorithm)
                    assertEquals(64L, memory.toKiBExact())
                    assertEquals(12, saltLength)
                }
                assertEquals(same, preserved.passwordProfile)
                assertEquals(different, argon2 { profile(different) }.passwordProfile)
                assertEquals(other, argon2Parameters { algorithm = other }.algorithm())
            }
        }
    }

    @Test
    fun copiedKeyIdsMustBeClearedBeforeBuildingWithAKeyring() {
        var selections = 0
        val id = KeyId.of(byteArrayOf(7))
        val keys = object : PepperKeyring {
            override fun currentKeyId(): KeyId {
                selections++
                return id
            }
            override fun open(id: KeyId): Optional<Secret> =
                Optional.of(Secret.copyOf(id.bytes()))
        }
        val copied = argon2id { memory = 64.KiB; keyId = id }.passwordProfile
        assertFailsWith<IllegalArgumentException> { argon2 { keyId = id; keyring = keys } }
        assertFailsWith<IllegalArgumentException> { argon2id { keyring = keys; profile(copied) } }
        val writer = argon2id { profile(copied); clearKeyId(); keyring = keys }
        assertEquals(0, selections)
        assertTrue(writer.parameters().keyId().isEmpty)
        val password = byteArrayOf(9)
        val hash = writer.hashParsed(password)
        assertEquals(id, hash.keyId())
        assertTrue(writer.verify(password, hash))
        assertEquals(1, selections)
    }

    @Test
    fun standaloneParameterFieldsAndSourceViolations() {
        val source = argon2i { memory = 128.KiB; version = Version.V10; outputLength = 24 }
        val hash = source.hashParsed(byteArrayOf(1))
        val fields = hash.fields.encode().parseArgon2ParameterFields()
        assertEquals(source.parameters().fields, fields)
        assertEquals(source.parameters(), fields.resolve(hash.algorithm, Version.V10, 24L))
        assertTrue(fields.resolve(hash.algorithm, Version.V10, null).outputLength().isEmpty)
        val old = hash.encode().replace($$"$v=16", "").parseArgon2Hash()
        assertEquals(fields, old.fields)
        val denied = old.planMigration(source.migrationWithin())
        assertEquals(PasswordPolicyViolation.MISSING_VERSION, denied.sourceViolationOrNull)
        assertNull(denied.violationOrNull)
        assertNull(hash.planMigration(source.migrationWithin()).sourceViolationOrNull)
    }

    /** Preserve absent settings, full-width output lengths and the original callback identity. */
    @Test
    fun nullableConfigurationProperties() {
        assertNull(argon2Parameters().outputLengthOrNull)
        val fixed = argon2Parameters { outputLength = 0xffff_ffffL }
        assertEquals(0xffff_ffffL, fixed.outputLengthOrNull)

        val defaults = verificationPolicy()
        assertNull(defaults.versionlessAsOrNull)
        assertNull(defaults.rehashPolicyOrNull)
        val custom = RehashPolicy { false }
        val policy = verificationPolicy {
            versionlessAs = Version.V10
            rehashPolicy = custom
        }
        assertEquals(Version.V10, policy.versionlessAsOrNull)
        assertSame(custom, policy.rehashPolicyOrNull)
        assertNull(PasswordEncoding.binary().charsetOrNull)
        assertEquals(Charsets.UTF_8, PasswordEncoding.UTF_8.charsetOrNull)
        assertEquals(Charsets.ISO_8859_1, Charsets.ISO_8859_1.asPasswordEncoding().charsetOrNull)
    }
}
