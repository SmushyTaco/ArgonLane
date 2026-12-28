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

import com.smushytaco.argonlane.Argon2Runtime
import com.smushytaco.argonlane.Secret
import com.smushytaco.argonlane.config.KeyId
import com.smushytaco.argonlane.config.Version
import com.smushytaco.argonlane.lowlevel.Argon2Blocks
import com.smushytaco.argonlane.lowlevel.Argon2Workspace
import com.smushytaco.argonlane.migration.MigrationDeferralReason
import com.smushytaco.argonlane.password.PepperKeyring
import org.junit.jupiter.api.Test
import java.lang.foreign.Arena
import java.lang.foreign.ValueLayout
import java.util.*
import kotlin.test.*

/** Checks lifetime and cleanup of borrowed workspaces, blocks and keys. */
class ScopedResourcesTest {
    @Test
    fun scopedViewsReturnTheParentEvenOnFailureAndSharedShutdownIsRepeatable() {
        val engine = argon2 { memory = 64.KiB }
        val owner = argon2 { memory = 128.KiB }
        owner.withWorkspace { storage ->
            val profile = engine.parameters()
            val view = engine.withWorkspace(storage) {
                assertEquals(profile.workspaceSize, it.size)
                assertFailsWith<IllegalStateException> { storage.clear() }
                it
            }
            assertTrue(view.isClosed)
            assertFailsWith<IllegalStateException> { storage.withView(profile) { error("stop") } }
            storage.clear()
        }
        shutdownSharedRuntime()
        shutdownSharedRuntime()
        assertTrue(engine.runtime().isClosed)
        assertNotSame(engine.runtime(), Argon2Runtime.shared())
    }

    @Test
    @Suppress("AssignedValueIsNeverRead")
    fun scopesAndParsing() {
        val engine = argon2id { memory = 1.MiB }
        val password = "hello".toCharArray()
        lateinit var held: ByteArray
        assertFailsWith<IllegalStateException> {
            engine.withDerivedKey(password, engine.generateSalt(), 32) {
                held = it
                error("expected")
            }
        }
        assertContentEquals(ByteArray(32), held)
        assertTrue(engine.verify(password, engine.hash(password).parseArgon2Hash()))
        assertTrue(engine.verifyDetailed(password, engine.hash(password)).isMatch)
        assertNull(engine.verifyAndRehash(password, engine.hash(password)).replacementOrNull)
        assertEquals(64L, argon2Parameters { memory = 64.KiB }.memory().toKiBExact())
        engine.withWorkspace { assertFalse(it.isClosed) }
        assertNull("garbage".parseArgon2HashOrNull())
    }

    @Test
    @Suppress("AssignedValueIsNeverRead")
    fun blocksAndDerivedSecretsAreClosed() {
        val engine = argon2id { memory = 64.KiB }
        lateinit var blocks: Argon2Blocks
        lateinit var held: Secret
        val pwd = byteArrayOf(1)
        val salt = ByteArray(16)
        assertFailsWith<IllegalStateException> {
            engine.withBlocks {
                assertEquals(engine.parameters().workspaceSize, it.size)
                assertTrue(it.allocationSize.toBytes() >= it.size.toBytes())
                blocks = it
                engine.lowLevel().fillMemory(pwd, salt, it)
                engine.withDerivedSecret(pwd, salt, 16) { key ->
                    held = key
                    error("expected")
                }
            }
        }
        assertTrue(blocks.isClosed)
        assertTrue(held.isClosed)
        engine.withDerivedSecret(charArrayOf('a'), salt, 16) { assertEquals(16L, it.length()) }
        assertNull(Argon2Runtime.diagnostics().failureReasonOrNull)
    }

    @Test
    fun scopedSecretAndRotatingKeys() {
        val keys = object : PepperKeyring {
            override fun currentKeyId(): KeyId = KeyId.of(byteArrayOf(1))
            override fun open(id: KeyId): Optional<Secret> =
                Optional.of(Secret.copyOf(id.bytes()))
        }
        val pwd = byteArrayOf(2)
        Secret.copyOf(byteArrayOf(3)).use { fixed ->
            val rotating = argon2 { memory = 64.KiB; secret = fixed; keyring = keys }
            val hashed = rotating.hashParsed(pwd)
            assertEquals(Version.V13, hashed.explicitVersionOrNull)
            assertEquals(keys.currentKeyId(), hashed.parameters().keyId())
            assertTrue(rotating.verify(pwd, hashed))
            val direct = argon2 { memory = 64.KiB; keyring = keys; secret = fixed }
            assertFalse(direct.verify(pwd, hashed))
            assertFalse(fixed.isClosed)
        }
    }

    @Test
    fun keyringLifecycleAndDeferredMigration() {
        var selections = 0
        val keys = object : PepperKeyring {
            override fun currentKeyId(): KeyId {
                selections++
                return KeyId.of(byteArrayOf(1))
            }
            override fun open(id: KeyId): Optional<Secret> =
                Optional.of(Secret.copyOf(id.bytes()).apply { close() })
        }
        val reader = argon2 { memory = 64.KiB }
        val password = charArrayOf('x')
        val stored = reader.hashParsed(password)
        val migration = withRuntime { pool ->
            val writer = argon2 { memory = 64.KiB; runtime = pool; keyring = keys }
            val route = passwordMigration(source = reader, destination = writer)
            val result = route.verifyAndMigrate(password, stored)
            assertTrue(result.isAuthenticated)
            assertNull(result.replacementOrNull)
            assertEquals(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE, result.deferralReasonOrNull)
            route
        }
        assertFailsWith<IllegalStateException> { stored.planMigration(migration) }
        assertEquals(1, selections)
    }

    @Test
    fun arenaAllocationUsesTheRoundedWorkspaceAndNativeAlignment() {
        val parameters = argon2 { memory = 67.KiB; parallelism = 2 }.parameters()
        Arena.ofConfined().use { arena ->
            val memory = arena.allocateArgon2Memory(parameters)
            assertEquals(Argon2Blocks.BLOCK_ALIGNMENT.toLong(), parameters.workspaceAlignment)
            assertEquals(0L, memory.address() % parameters.workspaceAlignment)
            assertEquals(parameters.workspaceSize.toBytes(), memory.byteSize())
            Argon2Workspace.wrap(memory).use { assertEquals(parameters.blockCount(), it.blockCount()) }
            Argon2Blocks.wrap(memory).use { it.setWord(0, 0, 1L) }
            assertEquals(0L, memory.get(ValueLayout.JAVA_LONG, 0L))
        }
    }
}
