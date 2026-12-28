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
import com.smushytaco.argonlane.config.Argon2Parameters
import com.smushytaco.argonlane.config.Version
import com.smushytaco.argonlane.exception.PasswordPolicyException
import com.smushytaco.argonlane.migration.*
import com.smushytaco.argonlane.password.PasswordEncoding
import com.smushytaco.argonlane.password.PasswordHash
import com.smushytaco.argonlane.password.PasswordProfile
import java.nio.charset.Charset

/** Original record, preserving an omitted version. */
public val RehashContext.stored: PasswordHash
    get() = stored()

/** Source parameters with an effective revision. */
public val RehashContext.effectiveParameters: Argon2Parameters
    get() = effectiveParameters()

/** Proposed write parameters with the effective tag length. */
public val RehashContext.target: Argon2Parameters
    get() = target()

/** Proposed salt size in bytes. */
public val RehashContext.targetSaltLength: Int
    get() = targetSaltLength()

/** Whether the selected key requires rotation. */
public val RehashContext.requiresKeyRotation: Boolean
    get() = requiresKeyRotation()

/** Requested engine and route changes. */
public val RehashContext.migrationIntent: MigrationIntent
    get() = migrationIntent()

/** Original password representation. */
public val RehashEncoding.sourceEncoding: PasswordEncoding
    get() = sourceEncoding()

/** Proposed password representation. */
public val RehashEncoding.destinationEncoding: PasswordEncoding
    get() = destinationEncoding()

/** Immutable observations before policy approval. */
public val RehashContext.reasons: Set<RehashReason>
    get() = reasons()

/** Stored PHC profile with the source revision resolved for verification. */
public val RehashContext.sourceProfile: PasswordProfile
    get() = sourceProfile()

/**
 * Proposed PHC profile including the resolved output length and selected key ID.
 * @throws PasswordPolicyException if the target output length is outside PHC bounds.
 */
public val RehashContext.targetProfile: PasswordProfile
    get() = targetProfile()

/** Whether an engine, route or charset change requests a rewrite independently of profile differences. */
public val RehashContext.isMigrationRequested: Boolean
    get() = migrationRequested()

/** Whether the configured migration policy recommends replacement. */
public val RehashAssessment.isRecommended: Boolean
    get() = recommended()

/** True when an approved migration switches to another engine, even at equal cost. */
public val RehashAssessment.engineChanged: Boolean
    get() = engineChanged()

/** True when an approved migration rewrites the credential route. */
public val RehashAssessment.routeChanged: Boolean
    get() = routeChanged()

/** True when the planned password encoding changes independently of engine and route. */
public val RehashAssessment.charsetChanged: Boolean
    get() = charsetChanged()

/** Includes requested engine, route and charset changes even after a veto. See [isRecommended] for approval. */
public val RehashAssessment.isMigrationRequested: Boolean
    get() = migrationRequested()

/** Whether the stored pepper identifier differs from the selected write key. */
public val RehashAssessment.needsKeyRotation: Boolean
    get() = requiresKeyRotation()

/** Whether rotation preserves source settings for cost protection or a custom policy veto. */
public val RehashPlan.preservesSourceProfile: Boolean
    get() = retainsProfile()

/** The exact PHC profile selected by the plan, including any retained costs and public key ID. */
public val RehashPlan.replacementProfile: PasswordProfile
    get() = replacementProfile()

/** Hashes verified bytes if recommended, returning null otherwise. Charset changes require the original characters. */
public fun RehashPlan.hashIfRecommendedOrNull(password: ByteArray): PasswordHash? =
    hashIfRecommended(password).orElse(null)

/** Hashes verified characters in the planned destination charset when recommended. Binary plans reject characters. */
public fun RehashPlan.hashIfRecommendedOrNull(password: CharArray): PasswordHash? =
    hashIfRecommended(password).orElse(null)

/**
 * Assesses this PHC string using UTF-8 without authentication.
 * @throws IllegalArgumentException for malformed PHC text or an unresolved revision
 */
public fun String.assessRehash(engine: Argon2): RehashAssessment =
    engine.assessRehash(this)

/**
 * Assesses this PHC string using UTF-8 without authentication.
 * The trusted [sourceVersion] supplies a missing revision and must match an explicit one.
 * @throws IllegalArgumentException for malformed PHC text or a conflicting revision
 */
public fun String.assessRehash(engine: Argon2, sourceVersion: Version): RehashAssessment =
    engine.assessRehash(this, sourceVersion)

/**
 * Assesses this PHC string using [charset] without authentication.
 * @throws IllegalArgumentException for malformed PHC text or an unresolved revision or a decode-only charset
 */
public fun String.assessRehash(engine: Argon2, charset: Charset): RehashAssessment =
    engine.assessRehash(this, charset)

/**
 * Assesses this PHC string using [charset] without authentication.
 * The trusted [sourceVersion] supplies a missing revision and must match an explicit one.
 * @throws IllegalArgumentException for malformed PHC text or a conflicting revision or a decode-only charset
 */
public fun String.assessRehash(engine: Argon2, sourceVersion: Version, charset: Charset): RehashAssessment =
    engine.assessRehash(this, sourceVersion, charset)

/**
 * Assesses this PHC string using [encoding] without authentication.
 * @throws IllegalArgumentException for malformed PHC text or an unresolved revision
 */
public fun String.assessRehash(engine: Argon2, encoding: PasswordEncoding): RehashAssessment =
    engine.assessRehash(this, encoding)

/**
 * Assesses this PHC string using [encoding] without authentication.
 * The trusted [sourceVersion] supplies a missing revision and must match an explicit one.
 * @throws IllegalArgumentException for malformed PHC text or a conflicting revision
 */
public fun String.assessRehash(engine: Argon2, sourceVersion: Version, encoding: PasswordEncoding): RehashAssessment =
    engine.assessRehash(this, sourceVersion, encoding)

/**
 * Checks whether [engine] recommends replacing this PHC string using UTF-8 without authentication.
 * @throws IllegalArgumentException for malformed PHC text or an unresolved revision
 */
public fun String.needsRehash(engine: Argon2): Boolean =
    engine.needsRehash(this)

/**
 * Checks whether [engine] recommends replacing this PHC string using UTF-8 without authentication.
 * The trusted [sourceVersion] supplies a missing revision and must match an explicit one.
 * @throws IllegalArgumentException for malformed PHC text or a conflicting revision
 */
public fun String.needsRehash(engine: Argon2, sourceVersion: Version): Boolean =
    engine.needsRehash(this, sourceVersion)

/**
 * Checks whether [engine] recommends replacing this PHC string using [charset] without authentication.
 * @throws IllegalArgumentException for malformed PHC text or an unresolved revision or a decode-only charset
 */
public fun String.needsRehash(engine: Argon2, charset: Charset): Boolean =
    engine.needsRehash(this, charset)

/**
 * Checks whether [engine] recommends replacing this PHC string using [charset] without authentication.
 * The trusted [sourceVersion] supplies a missing revision and must match an explicit one.
 * @throws IllegalArgumentException for malformed PHC text or a conflicting revision or a decode-only charset
 */
public fun String.needsRehash(engine: Argon2, sourceVersion: Version, charset: Charset): Boolean =
    engine.needsRehash(this, sourceVersion, charset)

/**
 * Checks whether [engine] recommends replacing this PHC string using [encoding] without authentication.
 * @throws IllegalArgumentException for malformed PHC text or an unresolved revision
 */
public fun String.needsRehash(engine: Argon2, encoding: PasswordEncoding): Boolean =
    engine.needsRehash(this, encoding)

/**
 * Checks whether [engine] recommends replacing this PHC string using [encoding] without authentication.
 * The trusted [sourceVersion] supplies a missing revision and must match an explicit one.
 * @throws IllegalArgumentException for malformed PHC text or a conflicting revision
 */
public fun String.needsRehash(engine: Argon2, sourceVersion: Version, encoding: PasswordEncoding): Boolean =
    engine.needsRehash(this, sourceVersion, encoding)

/**
 * Evaluates this record's metadata using [engine]'s policy and UTF-8 for both encodings.
 * This does not authenticate a password.
 * @throws IllegalArgumentException if the record omits its revision and the policy has no fallback
 */
public fun PasswordHash.assessRehash(engine: Argon2): RehashAssessment =
    engine.assessRehash(this)

/**
 * Evaluates this record using [sourceVersion] established by a trusted verifier.
 * [engine] applies its policy with UTF-8 for both encodings, without authenticating a password.
 * @throws IllegalArgumentException if [sourceVersion] conflicts with the record's explicit revision
 */
public fun PasswordHash.assessRehash(engine: Argon2, sourceVersion: Version): RehashAssessment =
    engine.assessRehash(this, sourceVersion)

/** Evaluates this record with [charset] for both sides of [engine]'s policy, without authentication. */
public fun PasswordHash.assessRehash(engine: Argon2, charset: Charset): RehashAssessment =
    engine.assessRehash(this, charset)

/** Uses [sourceVersion] established by a trusted verifier and [charset] for both policy encodings. */
public fun PasswordHash.assessRehash(engine: Argon2, sourceVersion: Version, charset: Charset): RehashAssessment =
    engine.assessRehash(this, sourceVersion, charset)

/**
 * Whether [engine] recommends replacing this record using its default UTF-8 policy context.
 * This does not authenticate a password.
 * @throws IllegalArgumentException if the record omits its revision and the policy has no fallback
 */
public fun PasswordHash.needsRehash(engine: Argon2): Boolean =
    engine.needsRehash(this)

/**
 * Checks whether [engine] recommends replacing this parsed record using UTF-8 without authentication.
 * The trusted [sourceVersion] supplies a missing revision and must match an explicit one.
 * @throws IllegalArgumentException for a conflicting revision
 */
public fun PasswordHash.needsRehash(engine: Argon2, sourceVersion: Version): Boolean =
    engine.needsRehash(this, sourceVersion)

/** Whether [engine] recommends replacing this record under the specified [charset]. */
public fun PasswordHash.needsRehash(engine: Argon2, charset: Charset): Boolean =
    engine.needsRehash(this, charset)

/**
 * Checks whether [engine] recommends replacing this parsed record using [charset] without authentication.
 * The trusted [sourceVersion] supplies a missing revision and must match an explicit one.
 * @throws IllegalArgumentException for a conflicting revision or a decode-only charset
 */
public fun PasswordHash.needsRehash(engine: Argon2, sourceVersion: Version, charset: Charset): Boolean =
    engine.needsRehash(this, sourceVersion, charset)

/** The original encoding, or null when the caller supplied opaque bytes. */
public val RehashEncoding.sourceCharsetOrNull: Charset?
    get() = sourceCharset().orElse(null)

/** The replacement encoding, or null for opaque bytes. */
public val RehashEncoding.destinationCharsetOrNull: Charset?
    get() = destinationCharset().orElse(null)

/** Whether a rewrite requires character input because the charsets differ. */
public val RehashEncoding.requiresReencoding: Boolean
    get() = charsetChanged()

/** Checks policy for [encoding] without authentication. Use [PasswordEncoding.binary] for bytes. */
public fun PasswordHash.assessRehash(engine: Argon2, encoding: PasswordEncoding): RehashAssessment =
    engine.assessRehash(this, encoding)

/** Evaluates [encoding] with [sourceVersion] supplied by a trusted verifier. */
public fun PasswordHash.assessRehash(
    engine: Argon2, sourceVersion: Version, encoding: PasswordEncoding,
): RehashAssessment = engine.assessRehash(this, sourceVersion, encoding)

/** Whether [engine] recommends replacement for the trusted [encoding]. */
public fun PasswordHash.needsRehash(engine: Argon2, encoding: PasswordEncoding): Boolean =
    engine.needsRehash(this, encoding)

/**
 * Checks whether [engine] recommends replacing this parsed record using [encoding] without authentication.
 * The trusted [sourceVersion] supplies a missing revision and must match an explicit one.
 * @throws IllegalArgumentException for a conflicting revision
 */
public fun PasswordHash.needsRehash(engine: Argon2, sourceVersion: Version, encoding: PasswordEncoding): Boolean =
    engine.needsRehash(this, sourceVersion, encoding)
