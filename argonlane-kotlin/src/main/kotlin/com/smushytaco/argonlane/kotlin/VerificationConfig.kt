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

import com.smushytaco.argonlane.config.Algorithm
import com.smushytaco.argonlane.config.Argon2Limits
import com.smushytaco.argonlane.config.VerificationPolicy
import com.smushytaco.argonlane.config.Version
import com.smushytaco.argonlane.memory.MemorySize
import com.smushytaco.argonlane.migration.RehashPolicy

/** Kotlin configuration for [VerificationPolicy]. */
@ArgonLaneDsl
public class VerificationPolicyConfig internal constructor() {
    /** Snapshots the permitted algorithms on assignment. An empty set inherits the engine's algorithm. */
    public var allowedAlgorithms: Set<Algorithm> = emptySet()
        set(value) { field = java.util.Set.copyOf(value) }
    /** Snapshots the permitted versions on assignment. An empty set inherits the engine's version. */
    public var allowedVersions: Set<Version> = emptySet()
        set(value) { field = java.util.Set.copyOf(value) }
    /** Inclusive PHC length limit checked before processing the password for both text and parsed hashes. */
    public var maxEncodedLength: Int = Argon2Limits.MAX_PHC_LENGTH
    /** Inclusive memory ceiling. Assignments must be an exact number of KiB. */
    public var maxMemory: MemorySize = Argon2Limits.DEFAULT_MAX_MEMORY
        set(value) {
            value.toKiBExact()
            field = value
        }
    /** Maximum passes. */
    public var maxIterations: Long = Argon2Limits.DEFAULT_MAX_ITERATIONS.toLong()
    /** Maximum lanes. */
    public var maxParallelism: Int = Argon2Limits.DEFAULT_MAX_PARALLELISM
    /** Maximum salt length. */
    public var maxSaltLength: Int = Argon2Limits.MAX_PHC_SALT_LENGTH
    /** Maximum tag length. */
    public var maxTagLength: Int = Argon2Limits.MAX_PHC_OUTPUT_LENGTH
    /**
     * Inclusive password byte limit for PHC writes and verification. Characters use the selected charset
     * (UTF-8 by default), including during migration. Compact encodings can fit more characters
     * than this byte count. Byte arrays count directly. Raw key derivation has separate limits.
     */
    public var maxPasswordSize: MemorySize = Argon2Limits.DEFAULT_MAX_PASSWORD_SIZE
    /**
     * Known revision of hashes that omit it, or null to reject them. This leaves [allowedVersions]
     * unchanged. To migrate versionless v1.0 hashes on a v1.3 engine, set this to [Version.V10]
     * and allow both [Version.V10] and [Version.V13].
     */
    public var versionlessAs: Version? = null
    /** A veto preserves source settings during key rotation. Callback exceptions propagate unchanged. */
    public var rehashPolicy: RehashPolicy? = null
    /** Accept legacy records with no key during rotation. */
    public var acceptUnpeppered: Boolean = false

    internal fun createVerificationPolicy(): VerificationPolicy = VerificationPolicy.builder().apply {
        allowedAlgorithms(this@VerificationPolicyConfig.allowedAlgorithms)
        allowedVersions(this@VerificationPolicyConfig.allowedVersions)
        maxEncodedLength(this@VerificationPolicyConfig.maxEncodedLength)
        maxMemory(this@VerificationPolicyConfig.maxMemory)
        maxIterations(this@VerificationPolicyConfig.maxIterations)
        maxParallelism(this@VerificationPolicyConfig.maxParallelism)
        maxSaltLength(this@VerificationPolicyConfig.maxSaltLength)
        maxTagLength(this@VerificationPolicyConfig.maxTagLength)
        maxPasswordSize(this@VerificationPolicyConfig.maxPasswordSize)
        this@VerificationPolicyConfig.versionlessAs?.let { versionlessAs(it) }
        this@VerificationPolicyConfig.rehashPolicy?.let { rehashPolicy(it) }
        acceptUnpeppered(this@VerificationPolicyConfig.acceptUnpeppered)
    }.build()
}

/** Revision assumed for versionless PHC records, or null when those records are rejected. */
public val VerificationPolicy.versionlessAsOrNull: Version?
    get() = versionlessAs().orElse(null)

/** Custom rehash callback, or null when the engine uses its default rules. */
public val VerificationPolicy.rehashPolicyOrNull: RehashPolicy?
    get() = rehashPolicy().orElse(null)
