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
import com.smushytaco.argonlane.Argon2Runtime
import com.smushytaco.argonlane.Secret
import com.smushytaco.argonlane.config.*
import com.smushytaco.argonlane.exception.PepperProviderException
import com.smushytaco.argonlane.memory.MemorySize
import com.smushytaco.argonlane.password.PasswordProfile
import com.smushytaco.argonlane.password.PepperKeyring
import java.security.SecureRandom
import java.util.*

/** Kotlin configuration for [Argon2Parameters]. */
@ArgonLaneDsl
public open class Argon2ParametersConfig internal constructor(private val fixedAlgorithm: Algorithm? = null) {
    /**
     * Variant used by the engine. The named factories preset this value before configuration
     * and reject conflicting assignments. Use [argon2] for a freely selectable variant.
     */
    public var algorithm: Algorithm = fixedAlgorithm ?: Algorithm.ARGON2ID
        set(value) {
            require(fixedAlgorithm == null || value == fixedAlgorithm) {
                "This factory requires $fixedAlgorithm but received $value. Use argon2 { } to choose the variant."
            }
            field = value
        }
    /** Argon2 revision. */
    public var version: Version = Version.V13
    /** Requested cost across lanes. Assignments must be an exact number of KiB. */
    public var memory: MemorySize = Argon2Parameters.DEFAULT_MEMORY
        set(value) {
            value.toKiBExact()
            field = value
        }
    /** Number of passes. */
    public var iterations: Long = Argon2Parameters.DEFAULT_ITERATIONS
    /** Logical lanes. */
    public var parallelism: Int = Argon2Parameters.DEFAULT_PARALLELISM
    /** Optional fixed output size. */
    public var outputLength: Long? = null
    /** Static public key selector. Leave empty when the engine uses a rotating keyring. */
    public var keyId: KeyId = KeyId.empty()

    /** Clears a copied static key ID without changing the key source or any other setting. */
    public fun clearKeyId() {
        keyId = KeyId.empty()
    }

    /** Public context bytes. */
    public var associatedData: AssociatedData = AssociatedData.empty()

    /** Clears the public context without changing the key ID or other parameters. */
    public fun clearAssociatedData() {
        associatedData = AssociatedData.empty()
    }

    internal fun createArgon2Parameters(): Argon2Parameters = Argon2Parameters.builder().apply {
        algorithm(this@Argon2ParametersConfig.algorithm)
        version(this@Argon2ParametersConfig.version)
        memory(this@Argon2ParametersConfig.memory)
        iterations(this@Argon2ParametersConfig.iterations)
        parallelism(this@Argon2ParametersConfig.parallelism)
        this@Argon2ParametersConfig.outputLength?.let { outputLength(it) }
        keyId(this@Argon2ParametersConfig.keyId)
        associatedData(this@Argon2ParametersConfig.associatedData)
    }.build()
}

/** Kotlin configuration for [Argon2]. */
@ArgonLaneDsl
public class Argon2Config internal constructor(fixedAlgorithm: Algorithm? = null) : Argon2ParametersConfig(fixedAlgorithm) {
    /** Generated salt bytes. */
    public var saltLength: Int = Argon2Limits.RECOMMENDED_SALT_LENGTH
    /** Optional borrowed execution pool. */
    public var runtime: Argon2Runtime? = null
    /** Verification rules. */
    public var verificationPolicy: VerificationPolicy? = null
    /** Borrowed secret for raw or PHC operations. Assigning a secret clears [keyring]. */
    public var secret: Secret? = null
        set(value) {
            field = value
            if (value != null) keyring = null
        }
    /**
     * Rotating PHC pepper source. Assigning a keyring clears [secret].
     * A nonempty static [keyId] is rejected at build time. Use [clearKeyId] after copying a profile.
     * Each lookup must return a fresh, open secret or an empty result for an unknown ID.
     * A closed copy raises [PepperProviderException] on reads and ordinary writes.
     * Authenticated migrations defer the replacement if the write key arrives closed.
     */
    public var keyring: PepperKeyring? = null
        set(value) {
            field = value
            if (value != null) secret = null
        }
    /** Salt source for validated PHC writes. Its exceptions propagate unchanged during migration. */
    public var secureRandom: SecureRandom? = null

    /**
     * Copies [profile] into this DSL while retaining the runtime, key source and policy.
     *
     * @throws IllegalArgumentException before copying any setting if the variant conflicts with the named factory
     */
    public fun profile(profile: PasswordProfile) {
        val parameters = profile.parameters()
        algorithm = parameters.algorithm()
        version = parameters.version()
        memory = parameters.memory
        iterations = parameters.iterations()
        parallelism = parameters.parallelism()
        outputLength = parameters.outputLengthOrNull
        keyId = parameters.keyId()
        associatedData = parameters.associatedData()
        saltLength = profile.saltLength()
    }

    internal fun createArgon2(): Argon2 = Argon2.builder().apply {
        parameters(createArgon2Parameters())
        saltLength(this@Argon2Config.saltLength)
        this@Argon2Config.secret?.let { secret(it) }
        this@Argon2Config.keyring?.let { keyring(it) }
        this@Argon2Config.runtime?.let { runtime(it) }
        this@Argon2Config.verificationPolicy?.let { verificationPolicy(it) }
        this@Argon2Config.secureRandom?.let { secureRandom(it) }
    }.build()
}

/** Public PHC parameter fields, without an algorithm, revision or output length. */
public val Argon2Parameters.fields: Argon2ParameterFields
    get() = fields()

/** Fixed output length in bytes, or null when raw derivations can select the length. */
public val Argon2Parameters.outputLengthOrNull: Long?
    get() = outputLength().let { if (it.isPresent) it.asLong else null }

/** Parses the comma-separated parameter portion of a PHC string without assuming a revision. */
public fun String.parseArgon2ParameterFields(): Argon2ParameterFields = Argon2ParameterFields.parse(this)

/**
 * Resolves these fields using [algorithm], [version] and the explicit [outputLength] in bytes.
 * Pass null to select variable output length.
 */
public fun Argon2ParameterFields.resolve(
    algorithm: Algorithm,
    version: Version,
    outputLength: Long?,
): Argon2Parameters = resolve(algorithm, version, outputLength?.let(OptionalLong::of) ?: OptionalLong.empty())
