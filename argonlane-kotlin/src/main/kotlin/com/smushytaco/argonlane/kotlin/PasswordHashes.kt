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

import com.smushytaco.argonlane.config.*
import com.smushytaco.argonlane.password.PasswordEncoding
import com.smushytaco.argonlane.password.PasswordHash
import com.smushytaco.argonlane.password.PasswordProfile
import java.nio.charset.Charset

/** Parses a complete PHC value. */
public fun String.parseArgon2Hash(): PasswordHash = PasswordHash.parse(this)

/** Canonical PHC character count without allocating the encoded hash. */
public val PasswordHash.encodedLength: Int
    get() = encodedLength()

/** Stored public fields, also available for versionless hashes. */
public val PasswordHash.fields: Argon2ParameterFields
    get() = fields()

/** Returns null for malformed PHC text. */
public fun String.parseArgon2HashOrNull(): PasswordHash? = PasswordHash.tryParse(this).orElse(null)

/** Stored algorithm, also available when the revision was omitted. */
public val PasswordHash.algorithm: Algorithm
    get() = algorithm()

/** Stored number of passes over memory. */
public val PasswordHash.iterations: Long
    get() = iterations()

/** Logical lanes in the stored profile. */
public val PasswordHash.parallelism: Int
    get() = parallelism()

/** Stored public context, empty when absent. */
public val PasswordHash.associatedData: AssociatedData
    get() = associatedData()

/** Public key selector from this record, empty when the record has no key ID. */
public val PasswordHash.keyId: KeyId
    get() = keyId()

/** Salt size in bytes without allocating a salt copy. */
public val PasswordHash.saltLength: Int
    get() = saltLength()

/** Tag size in bytes without allocating a tag copy. */
public val PasswordHash.tagLength: Int
    get() = tagLength()

/** The revision recorded in PHC text, or null for a versionless record. */
public val PasswordHash.explicitVersionOrNull: Version?
    get() = explicitVersion().orElse(null)

/** Parameters with the original revision, or null if the source requires an explicit interpretation. */
public val PasswordHash.explicitParametersOrNull: Argon2Parameters?
    get() = if (hasExplicitVersion()) parameters() else null

/** Effective PHC output length in bytes, including the default for variable raw settings. */
public val PasswordProfile.tagLength: Int
    get() = tagLength()

/** Describes a password with this trusted charset for metadata-only policy checks. */
public fun Charset.asPasswordEncoding(): PasswordEncoding.Text = PasswordEncoding.text(this)

/** Charset for text passwords, or null for opaque bytes. */
public val PasswordEncoding.charsetOrNull: Charset?
    get() = charset().orElse(null)
