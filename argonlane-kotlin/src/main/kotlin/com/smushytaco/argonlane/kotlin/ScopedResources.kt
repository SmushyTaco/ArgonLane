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
import com.smushytaco.argonlane.config.Argon2Parameters
import com.smushytaco.argonlane.exception.MemoryAllocationException
import com.smushytaco.argonlane.lowlevel.Argon2Blocks
import com.smushytaco.argonlane.lowlevel.Argon2Workspace
import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment

/** Native alignment in bytes, in the Long form used by the Java foreign memory API. */
@Suppress("UnusedReceiverParameter")
public val Argon2Parameters.workspaceAlignment: Long
    get() = Argon2Blocks.BLOCK_ALIGNMENT.toLong()

/**
 * Allocates exactly the aligned working memory required by [parameters] in this arena.
 * Wrap the segment with [Argon2Workspace.wrap] or [Argon2Blocks.wrap] and close that
 * view before closing the arena. The caller owns the memory and its lifetime.
 * Keep this workspace disjoint from password, salt and output ranges.
 * The two inputs may overlap each other.
 * This allocation does not reserve runtime capacity or lock pages.
 */
public fun Arena.allocateArgon2Memory(parameters: Argon2Parameters): MemorySegment =
    allocate(parameters.workspaceSize.toBytes(), parameters.workspaceAlignment)

/**
 * Borrows an exact-sized prefix for [parameters] and clears it on exit, including failure.
 * The parent remains exclusively leased during [block] and retains its full reservation.
 */
public inline fun <T> Argon2Workspace.withView(parameters: Argon2Parameters, block: (Argon2Workspace) -> T): T =
    view(parameters).use(block)

/** Borrows and clears the exact prefix of [workspace] required by this engine. */
public inline fun <T> Argon2.withWorkspace(workspace: Argon2Workspace, block: (Argon2Workspace) -> T): T =
    workspace.withView(parameters(), block)

/**
 * Reserves memory before allocating the workspace, leaving spare capacity available to other calls.
 * Releases the reservation if allocation fails or when [block] exits.
 * @throws MemoryAllocationException if native workspace storage cannot be allocated
 */
public inline fun <T> Argon2.withWorkspace(block: (Argon2Workspace) -> T): T =
    runtime().allocateWorkspace(parameters()).use(block)

/**
 * Runs [block] with an engine borrowing a private copy of [pepper] under this runtime's
 * pepper lock policy and memory budgets. The copy is wiped and closed on every exit.
 * Do not retain the scoped engine. The caller remains responsible for clearing the array.
 * @return the result of [block]
 * @throws MemoryAllocationException if native secret storage cannot be allocated
 */
public inline fun <T> Argon2.withPepper(pepper: ByteArray, block: (Argon2) -> T): T =
    runtime().withSecret(pepper) { block(withSecret(it)) }

/**
 * Runs [block] with an engine borrowing a private copy of the bytes in [pepper].
 * The segment must be nonempty, alive and accessible to this thread when copied.
 * The runtime applies its pepper lock policy and memory budgets to the copy and
 * wipes and closes it on every exit. Do not retain the scoped engine.
 * The caller retains ownership of the original segment and its contents.
 * @return the result of [block]
 * @throws MemoryAllocationException if native secret storage cannot be allocated
 */
public inline fun <T> Argon2.withPepper(pepper: MemorySegment, block: (Argon2) -> T): T =
    runtime().withSecret(pepper) { block(withSecret(it)) }

/** Copies [bytes] under this runtime's pepper policy and closes the copy when [block] exits. */
public inline fun <T> Argon2Runtime.withSecret(bytes: ByteArray, block: (Secret) -> T): T =
    copySecret(bytes).use(block)

/** Copies the accessible [source] segment under this runtime's pepper policy for the duration of [block]. */
public inline fun <T> Argon2Runtime.withSecret(source: MemorySegment, block: (Secret) -> T): T =
    copySecret(source).use(block)

/** Encodes [password] as UTF-8 and wipes the derived key on every exit from [block]. Do not retain the key. */
public inline fun <T> Argon2.withDerivedKey(
    password: CharArray, salt: ByteArray, length: Int, block: (ByteArray) -> T
): T = withDerivedKey(password, Charsets.UTF_8, salt, length, block)

/** Uses a temporary derived key, wiping it even when [block] throws. Do not retain it. */
public inline fun <T> Argon2.withDerivedKey(password: ByteArray, salt: ByteArray, length: Int, block: (ByteArray) -> T): T {
    val key = deriveKey(password, salt, length)
    return try { block(key) } finally { key.wipe() }
}

/**
 * Reserves storage before allocation using the runtime's budget and lock policy.
 * Wipes the blocks after [block] and releases the reservation even on failure.
 * @throws MemoryAllocationException if native block storage cannot be allocated
 */
public inline fun <T> Argon2.withBlocks(block: (Argon2Blocks) -> T): T =
    runtime().allocateBlocks(parameters()).use(block)

/**
 * Derives a native secret under the derived-key policy from UTF-8 characters and closes it after [block], including on failure.
 * @throws MemoryAllocationException if native storage cannot be allocated
 */
public inline fun <T> Argon2.withDerivedSecret(
    password: CharArray, salt: ByteArray, length: Int, block: (Secret) -> T
): T = deriveSecret(password, salt, length).use(block)

/**
 * Derives a native secret under the derived-key policy from exact bytes and closes it after [block], including on failure.
 * @throws MemoryAllocationException if native storage cannot be allocated
 */
public inline fun <T> Argon2.withDerivedSecret(
    password: ByteArray, salt: ByteArray, length: Int, block: (Secret) -> T
): T = deriveSecret(password, salt, length).use(block)

/** Creates a runtime using [configure] and closes it even if [block] throws. */
public inline fun <T> withRuntime(
    noinline configure: Argon2RuntimeConfig.() -> Unit = {},
    block: (Argon2Runtime) -> T,
): T = argon2Runtime(configure).use(block)

/** Runs [block] with an engine borrowing [secret]. The caller retains ownership of the secret. */
public inline fun <T> Argon2.withSecret(secret: Secret, block: (Argon2) -> T): T =
    block(withSecret(secret))
