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

import com.smushytaco.argonlane.exception.ResourceLimitException
import com.smushytaco.argonlane.memory.*
import com.smushytaco.argonlane.platform.MemoryLockLimits
import com.smushytaco.argonlane.platform.MemoryLockResult
import com.smushytaco.argonlane.platform.MemoryLockStatus
import org.junit.jupiter.api.Test
import java.lang.foreign.Arena
import java.lang.foreign.MemorySegment
import kotlin.test.*

/** Checks scoped memory policies, limits and diagnostics from Kotlin. */
class MemoryLockingExtensionsTest {
    @Test
    fun automaticAndUnlimitedSettingsRemainDistinctAcrossTheDslAndCopies() {
        fun limit(setting: MemoryBudgetSetting): String = when (setting) {
            is Automatic -> "preset"
            is MemorySize -> setting.toString()
            is MemoryBudget.Unlimited -> "unbounded"
        }
        fun cap(setting: MemoryLockAllowance): String = when (setting) {
            is Automatic -> "calculated"
            is MemorySize -> setting.toString()
        }
        argon2Runtime {
            sustainedLoad()
            workspaceMemoryBudget = "unlimited".toMemoryBudgetSetting()
            maxCachedMemory = 128.MiB
            maxCachedMemory = "automatic".toMemoryBudgetSetting()
            memoryLockAllowance = "1 MiB + 1 MiB".toMemoryLockAllowance()
        }.use { runtime ->
            assertEquals("unbounded", limit(runtime.workspaceMemoryBudgetSetting))
            assertEquals("preset", limit(runtime.maxCachedMemorySetting))
            assertTrue(runtime.maxCachedMemory.isUnlimited)
            assertEquals(2.MiB, runtime.memoryLockAllowance)
            runtime.toBuilder().workspaceMemoryBudget(MemorySize.AUTOMATIC)
                .memoryLockAllowance(MemorySize.AUTOMATIC).build().use { copy ->
                    assertEquals(256.MiB + 252.bytes, copy.workspaceMemoryBudget)
                    assertEquals(copy.workspaceMemoryBudget, copy.maxCachedMemory)
                    assertEquals("calculated", cap(copy.memoryLockAllowance))
                }
        }
        assertFailsWith<IllegalArgumentException> { "unlimited".toMemoryLockAllowance() }
        assertFailsWith<IllegalArgumentException> { "automatic".toMemoryBudget() }
    }

    @Test
    fun hybridBudgetsRetainFiniteAndUnlimitedValues() {
        fun describe(limit: MemoryBudget): String = when (limit) {
            is MemorySize -> limit.toString()
            is MemoryBudget.Unlimited -> "unlimited"
        }
        argon2Runtime {
            sensitiveMemoryBudget = "unlimited".toMemoryBudget()
            temporaryMemoryBudget = "1 MiB + 4 KiB".toMemoryBudget()
            pepperMemoryBudget = 32.KiB
            derivedKeyMemoryBudget = MemorySize.UNLIMITED
            memoryLockAllowance = 2.MiB
        }.use { pool ->
            assertTrue(pool.sensitiveMemoryBudget.isUnlimited)
            assertEquals("unlimited", describe(pool.derivedKeyMemoryBudget))
            assertNull(pool.sensitiveMemoryBudget.finiteSizeOrNull)
            assertEquals(1028.KiB, pool.temporaryMemoryBudget.finiteSizeOrNull)
            assertEquals(32.KiB, pool.pepperMemoryBudget)
            assertEquals(2.MiB, pool.memoryLockAllowance)
        }
        argon2Runtime {}.use { pool ->
            assertSame(MemorySize.AUTOMATIC, pool.memoryLockAllowance)
            assertTrue(pool.temporaryMemoryBudget.isUnlimited)
        }
    }

    @Test
    fun sensitivePagesFollowTheDslAndScopedHelpers() {
        argon2Runtime {
            pepperMemoryLock = MemoryLock.BEST_EFFORT
            derivedKeyMemoryLock = MemoryLock.BEST_EFFORT
            sensitiveMemoryBudget = 2.MiB
        }.use { pool ->
            assertEquals(2.MiB, pool.sensitiveMemoryBudget)
            assertEquals(MemoryLock.OFF, pool.workspaceMemoryLock)
            assertEquals(MemoryLock.OFF, pool.temporaryMemoryLock)
            assertEquals(MemoryLock.BEST_EFFORT, pool.pepperMemoryLock)
            assertEquals(MemoryLock.BEST_EFFORT, pool.derivedKeyMemoryLock)
            val bytes = ByteArray(16)
            pool.withSecret(MemorySegment.ofArray(bytes)) {
                assertNotEquals(MemoryLockResult.NOT_REQUESTED, it.memoryLockResult)
            }
            pool.withSecret(bytes) { assertTrue(pool.pepperMemoryStats.reservedMemory().toBytes() > 0) }
            argon2 { runtime = pool; memory = 64.KiB }.withPepper(bytes) { engine ->
                engine.withDerivedSecret(bytes, bytes, 32) {
                    assertNotEquals(MemoryLockResult.NOT_REQUESTED, it.memoryLockResult)
                    assertTrue(pool.derivedKeyMemoryStats.reservedMemory().toBytes() > 0)
                    assertEquals(pool.pepperMemoryStats.reservedMemory().toBytes() + pool.derivedKeyMemoryStats.reservedMemory().toBytes(),
                        pool.sensitiveMemoryStats.reservedMemory().toBytes())
                    assertEquals(0L, pool.temporaryMemoryStats.successfulLocks() + pool.temporaryMemoryStats.failedLocks())
                }
            }
            assertEquals(0L, pool.sensitiveMemoryStats.reservedMemory().toBytes())
        }
    }

    @Test
    fun segmentPepperCopiesOnlyTheSliceAndReleasesItsReservationOnEveryExit() {
        withRuntime({ pepperMemoryLock = MemoryLock.BEST_EFFORT }) { pool ->
            val engine = argon2id { runtime = pool; memory = 64.KiB }
            val bytes = ByteArray(16) { (it + 1).toByte() }
            val password = "example".toCharArray()
            Arena.ofConfined().use { arena ->
                val slice = arena.allocate(32).asSlice(8, 16)
                slice.copyFrom(MemorySegment.ofArray(bytes))
                val hash = engine.withPepper(slice.asReadOnly()) { scoped ->
                    val reserved = pool.pepperMemoryStats.reservedMemory()
                    assertTrue(reserved.toBytes() > 0)
                    assertEquals(reserved, pool.sensitiveMemoryStats.reservedMemory())
                    slice.fill(0)
                    scoped.hash(password)
                }
                assertEquals(MemorySize.ZERO, pool.pepperMemoryStats.reservedMemory())
                assertTrue(engine.withPepper(bytes) { it.verify(password, hash) })
                assertFalse(engine.verify(password, hash))

                slice.copyFrom(MemorySegment.ofArray(bytes))
                val failure = IllegalStateException("callback failed")
                val thrown = assertFailsWith<IllegalStateException> {
                    engine.withPepper(slice) { throw failure }
                }
                assertSame(failure, thrown)
                assertEquals(-1L, slice.mismatch(MemorySegment.ofArray(bytes)))
                assertEquals(MemorySize.ZERO, pool.pepperMemoryStats.reservedMemory())
                assertEquals(MemorySize.ZERO, pool.sensitiveMemoryStats.reservedMemory())
            }
        }
    }

    @Test
    fun segmentPepperValidatesInputAndHonorsTheRuntimeBudgetBeforeCallingTheBlock() {
        withRuntime({
            pepperMemoryLock = MemoryLock.BEST_EFFORT
            pepperMemoryBudget = 1.bytes
        }) { pool ->
            val engine = argon2id { runtime = pool; memory = 64.KiB }
            val closed = Arena.ofConfined().use { it.allocate(16) }
            for (invalid in listOf(closed, MemorySegment.NULL)) {
                assertFailsWith<IllegalArgumentException> {
                    engine.withPepper(invalid) { fail("Invalid pepper reached the callback") }
                }
            }
            assertFailsWith<ResourceLimitException> {
                engine.withPepper(MemorySegment.ofArray(ByteArray(16))) { fail("Budget was ignored") }
            }
            assertEquals(1L, pool.pepperMemoryStats.categoryBudgetRejections())
            assertEquals(MemorySize.ZERO, pool.sensitiveMemoryStats.reservedMemory())
        }
    }

    @Test
    fun temporaryPolicyIsIndependentOfProtectedSecrets() {
        argon2Runtime { temporaryMemoryLock = MemoryLock.BEST_EFFORT }.use { pool ->
            assertEquals(MemoryLock.BEST_EFFORT, pool.temporaryMemoryLock)
            assertEquals(MemoryLock.OFF, pool.pepperMemoryLock)
            assertEquals(MemoryLock.OFF, pool.derivedKeyMemoryLock)
            argon2 { runtime = pool; memory = 64.KiB }.withDerivedSecret(charArrayOf('x'), ByteArray(16), 32) {
                assertEquals(MemoryLockResult.NOT_REQUESTED, it.memoryLockResult)
            }
            assertEquals(pool.temporaryMemoryStats, pool.sensitiveMemoryStats)
            assertEquals(2L, pool.temporaryMemoryStats.successfulLocks() + pool.temporaryMemoryStats.failedLocks())
        }
    }

    @Test
    fun lockLimitAdjustmentAndDiagnosticsFollowTheRuntime() {
        argon2Runtime {
            workspaceMemoryLock = MemoryLock.BEST_EFFORT
            adjustMemoryLockLimits = true
            workspaceMemoryBudget = 2.MiB
        }.use { pool ->
            assertTrue(pool.adjustMemoryLockLimits)
            val diagnostic = pool.memoryLockDiagnostics
            assertEquals(2.MiB, diagnostic.requestedAllowance)
            assertNotNull(diagnostic.limitsOrNull)
            assertEquals(pool.memoryLockAdjustment, diagnostic.adjustment)
            assertNotEquals(MemoryLockStatus.NOT_REQUESTED, pool.memoryLockAdjustment.status)
            val engine = argon2 { runtime = pool; memory = 64.KiB }
            assertNotEquals(MemoryLockStatus.NOT_REQUESTED, engine.probeMemoryLock().status)
            pool.allocateWorkspace(engine.parameters()).use {
                assertEquals(it.isLocked, it.memoryLockResult.succeeded())
            }
            pool.allocateBlocks(engine.parameters()).use {
                assertEquals(it.isLocked, it.memoryLockResult.succeeded())
            }
            pool.copy { adjustMemoryLockLimits(false) }.use {
                assertFalse(it.adjustMemoryLockLimits)
                assertNull(it.memoryLockAdjustment.osErrorOrNull)
            }
        }
        val bounds = MemoryLockLimits.Unix(0.bytes, MemorySize.UNLIMITED)
        val soft: MemoryBudget = bounds.softLimit
        assertEquals(0.bytes, soft)
        assertSame(MemorySize.UNLIMITED, bounds.hardLimit)
        assertEquals(1453, MemoryLockResult(MemoryLockStatus.QUOTA_EXCEEDED, 1453).osErrorOrNull)
    }
}
