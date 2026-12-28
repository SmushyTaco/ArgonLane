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
import com.smushytaco.argonlane.migration.PasswordMigration
import com.smushytaco.argonlane.migration.RehashPlan
import com.smushytaco.argonlane.password.PasswordBuffers
import com.smushytaco.argonlane.password.PasswordHash
import com.smushytaco.argonlane.report.IterationCalibration
import java.lang.foreign.MemorySegment
import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.Charset
import kotlin.time.Duration
import kotlin.time.toJavaDuration

/**
 * Measures synthetic derivations without changing this engine or consulting a keyring.
 * [target] must be finite and positive. [maximum] optionally tightens the policy ceiling.
 * The current iteration count is the floor. Inspect [IterationCalibration.limit] for the stopping reason.
 */
public fun Argon2.calibrateIterations(target: Duration, maximum: Long? = null): IterationCalibration {
    require(target.isFinite()) { "Calibration requires a finite target" }
    val duration = target.toJavaDuration()
    return if (maximum == null) calibrateIterations(duration) else calibrateIterations(duration, maximum)
}

/** Checks this trusted raw tag against [password] and [salt] with the parameters of [engine]. */
public fun ByteArray.matchesRaw(engine: Argon2, password: ByteArray, salt: ByteArray): Boolean =
    engine.verifyRaw(password, salt, this)

/** Checks this trusted raw tag using strict [charset] conversion and the original [salt]. */
public fun ByteArray.matchesRaw(
    engine: Argon2, password: CharArray, salt: ByteArray, charset: Charset = Charsets.UTF_8
): Boolean = engine.verifyRaw(password, charset, salt, this)

/**
 * Encodes these characters strictly for a single synchronous [block]. Temporary bytes
 * are erased on return or failure. Do not retain them. The caller owns the characters.
 */
public fun <T : Any> CharArray.withEncodedPassword(charset: Charset, block: (ByteArray) -> T): T =
    PasswordBuffers.withEncoded(this, charset, block)

/** Derives a key using the original [charset] and wipes it on scope exit. Do not retain the key. */
public inline fun <T> Argon2.withDerivedKey(
    password: CharArray, charset: Charset, salt: ByteArray, length: Int, block: (ByteArray) -> T
): T {
    val key = deriveKey(password, charset, salt, length)
    return try { block(key) } finally { key.wipe() }
}

/** Overwrites the whole array. Other copies may still exist. */
public fun ByteArray.wipe(): Unit = PasswordBuffers.wipe(this)

/** Overwrites the whole character array. Other copies may still exist. */
public fun CharArray.wipe(): Unit = PasswordBuffers.wipe(this)

/**
 * Wipes the current remaining range without moving the cursor. Unmapped direct storage
 * uses the verified native function when available. Temporary view allocation depends on the JVM.
 * For repeated use, [MemorySegment.ofBuffer] captures the remaining range once.
 * With a full view captured at position zero and limit equal to capacity, use
 * `view.asSlice(position().toLong(), remaining().toLong()).wipe()` for changing ranges.
 */
public fun ByteBuffer.wipe(): Unit = PasswordBuffers.wipe(this)

/**
 * Wipes the current remaining range without moving the cursor. Unmapped direct storage
 * uses the verified native function when available. Temporary view allocation depends on the JVM.
 */
public fun CharBuffer.wipe(): Unit = PasswordBuffers.wipe(this)

/**
 * Wipes this writable range without closing its arena. Ordinary native segments use Rust
 * zeroization when available. Heap, mapped and fallback erasure use Java writes.
 * A reusable view can keep the backing buffer alive. Keep it within the storage owner's
 * lifetime and ensure exclusive access to the bytes during each wipe.
 */
public fun MemorySegment.wipe(): Unit = PasswordBuffers.wipe(this)

/** Derives with [charset] and closes the temporary secret even if [block] fails. */
public inline fun <T> Argon2.withDerivedSecret(
    password: CharArray, charset: Charset, salt: ByteArray, length: Int, block: (Secret) -> T
): T = deriveSecret(password, charset, salt, length).use(block)

/** Writes only when recommended. The supplied [charset] must match the planned destination even if declined. */
public fun RehashPlan.hashIfRecommendedOrNull(password: CharArray, charset: Charset): PasswordHash? =
    hashIfRecommended(password, charset).orElse(null)

/** Reads with [sourceCharset] and rewrites using [destinationCharset] on the same engine. */
public fun Argon2.migrationWithin(
    sourceCharset: Charset, destinationCharset: Charset = Charsets.UTF_8
): PasswordMigration = PasswordMigration.within(this, sourceCharset, destinationCharset)

/** Reads with [sourceCharset] and routes replacements to a distinct [destination] using [destinationCharset]. */
public fun Argon2.migrationTo(
    destination: Argon2, sourceCharset: Charset, destinationCharset: Charset = Charsets.UTF_8
): PasswordMigration = PasswordMigration.between(this, sourceCharset, destination, destinationCharset)
