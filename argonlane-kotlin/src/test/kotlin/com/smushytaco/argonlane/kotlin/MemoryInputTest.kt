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

import com.smushytaco.argonlane.memory.*
import org.junit.jupiter.api.Test
import kotlin.test.*

/** Verifies Kotlin views, exhaustive branches and typed snapshots of consumer inputs. */
class MemoryInputTest {
    /** Finite settings can be edited independently, while tokens retain their identity. */
    @Test
    @Suppress("KotlinMisorderedAssertEqualsArguments")
    fun mutableStringConversions() {
        val budget: MutableMemoryBudget = "1 MiB / 2".toMutableMemoryBudget()
        val setting: MutableMemoryBudgetSetting = "512 KiB".toMutableMemoryBudgetSetting()
        val allowance: MutableMemoryLockAllowance = "512 KiB".toMutableMemoryLockAllowance()
        val snapshot = budget.toImmutable()
        checkNotNull(budget.finiteAmountOrNull).add(1.KiB)
        assertEquals(513.KiB, budget.finiteSizeOrNull)
        assertEquals(512.KiB, snapshot)
        assertEquals(snapshot, setting.toImmutable())
        assertEquals(512.KiB, allowance.toImmutable())
        assertSame(MutableMemorySize.AUTOMATIC, " Automatic ".toMutableMemoryLockAllowance())
        assertSame(MutableMemorySize.AUTOMATIC, "AUTOMATIC".toMutableMemoryBudgetSetting())
        assertSame(MutableMemorySize.UNLIMITED, " unlimited ".toMutableMemoryBudget())
        assertSame(MutableMemorySize.UNLIMITED, "Unlimited".toMutableMemoryBudgetSetting())
        assertFailsWith<IllegalArgumentException> { "automatic".toMutableMemoryBudget() }
        assertFailsWith<IllegalArgumentException> { "unlimited".toMutableMemoryLockAllowance() }
        assertFailsWith<IllegalArgumentException> { "8 EiB".toMutableMemoryBudgetSetting() }
    }

    /** Java's covariant conversions expose writable copies directly to Kotlin callers. */
    @Test
    fun typedMutableCopiesAndTokens() {
        val setting: MemoryBudgetSetting = 4.MiB
        val budget: MemoryBudget = 8.MiB
        val allowance: MemoryLockAllowance = 16.MiB
        val workspace: MutableMemoryBudgetSetting = setting.toMutable()
        val sensitive: MutableMemoryBudget = budget.toMutable()
        val cap: MutableMemoryLockAllowance = allowance.toMutable()
        val another: MutableMemoryBudget = sensitive.toMutable()
        checkNotNull(workspace.finiteAmountOrNull).add(1.MiB)
        checkNotNull(sensitive.finiteAmountOrNull).multiply(2)
        checkNotNull(cap.finiteAmountOrNull).clear()
        assertEquals(5.MiB, workspace.toImmutable())
        assertEquals(16.MiB, sensitive.toImmutable())
        assertEquals(0.bytes, cap.toImmutable())
        assertEquals(4.MiB, setting)
        assertEquals(8.MiB, budget)
        assertEquals(16.MiB, allowance)
        assertEquals(budget, another.toImmutable())
        assertSame(MemorySize.UNLIMITED, "unlimited".toMemoryBudget().toMutable())
        assertSame(MemorySize.AUTOMATIC, "automatic".toMemoryLockAllowance().toMutable())
        assertSame(MemorySize.AUTOMATIC, "automatic".toMemoryBudgetSetting().toMutable())
    }

    /** The amount is borrowed and the size is a snapshot, even through the broadest receiver. */
    @Test
    fun liveAndFrozenProperties() {
        val mutable = 12.KiB.toMutable()
        val setting: MemoryBudgetSettingInput = mutable
        val live = setting.finiteAmountOrNull
        val frozen = setting.finiteSizeOrNull
        mutable += 4.KiB
        assertSame(mutable, live)
        assertEquals(16.KiB, live?.toImmutable())
        assertEquals(12.KiB, frozen)
        assertSame(frozen, frozen?.finiteSizeOrNull)
        for (token in listOf<MemoryBudgetSettingInput>(MemorySize.AUTOMATIC, MemorySize.UNLIMITED)) {
            assertNull(token.finiteSizeOrNull)
            assertNull(token.finiteAmountOrNull)
            assertSame(token, token.toImmutable())
        }
    }

    /** Narrow views expose the original accumulator for updates while snapshots remain independent. */
    @Test
    fun mutableInputsPreserveTheirFiniteType() {
        fun increase(input: MutableMemoryBudgetSetting) {
            val amount: MutableMemorySize? = input.finiteAmountOrNull
            amount?.add(1.MiB)
        }
        val total = 1.MiB.toMutable()
        val budget: MutableMemoryBudget = total
        val allowance: MutableMemoryLockAllowance = total
        val saved = budget.finiteSizeOrNull
        val live: MutableMemorySize = checkNotNull(allowance.finiteAmountOrNull)
        increase(budget)
        live += 2.MiB
        assertSame(total, budget.finiteAmountOrNull)
        assertEquals(1.MiB, saved)
        assertEquals(4.MiB, allowance.finiteSizeOrNull)
        assertEquals(4.MiB, budget.finiteSize().orElseThrow())
        for (token in listOf<MutableMemoryBudgetSetting>(MemorySize.UNLIMITED, MemorySize.AUTOMATIC)) {
            increase(token)
            assertNull(token.finiteAmountOrNull)
            assertNull(token.finiteSizeOrNull)
        }
    }

    /** Mutable-only branches cover their complete domains without casts or fallback branches. */
    @Test
    fun exhaustiveMutableInputs() {
        fun setting(value: MutableMemoryBudgetSetting): MemoryBudgetSetting = when (value) {
            is MutableMemorySize -> value.toImmutable()
            is Automatic -> value
            is MemoryBudget.Unlimited -> value
        }
        fun budget(value: MutableMemoryBudget): MemoryBudget = when (value) {
            is MutableMemorySize -> value.toImmutable()
            is MemoryBudget.Unlimited -> value
        }
        fun allowance(value: MutableMemoryLockAllowance): MemoryLockAllowance = when (value) {
            is MutableMemorySize -> value.toImmutable()
            is Automatic -> value
        }
        val size = 1.MiB.toMutable()
        assertEquals(1.MiB, setting(size))
        assertEquals(1.MiB, budget(size))
        assertEquals(1.MiB, allowance(size))
        assertSame(MemorySize.UNLIMITED, setting(MemorySize.UNLIMITED))
        assertSame(MemorySize.AUTOMATIC, setting(MemorySize.AUTOMATIC))
        assertSame(MemorySize.UNLIMITED, budget(MemorySize.UNLIMITED))
        assertSame(MemorySize.AUTOMATIC, allowance(MemorySize.AUTOMATIC))
    }

    /** Each input has a total when expression and returns an immutable type accepted by its DSL. */
    @Test
    fun exhaustiveInputsAndDslSnapshots() {
        fun setting(value: MemoryBudgetSettingInput): MemoryBudgetSetting = when (value) {
            is MemorySize -> value
            is MutableMemorySize -> value.toImmutable()
            is Automatic -> value
            is MemoryBudget.Unlimited -> value
        }
        fun budget(value: MemoryBudgetInput): MemoryBudget = when (value) {
            is MemoryAmount -> value.toImmutable()
            is MemoryBudget.Unlimited -> value
        }
        fun allowance(value: MemoryLockAllowanceInput): MemoryLockAllowance = when (value) {
            is MemoryAmount -> value.toImmutable()
            is Automatic -> value
        }
        val total = 256.MiB.toMutable()
        val workspace: MemoryBudgetSettingInput = total
        val sensitive: MemoryBudgetInput = total
        val lock: MemoryLockAllowanceInput = total
        assertEquals(setting(workspace), workspace.toImmutable())
        assertEquals(budget(sensitive), sensitive.toImmutable())
        assertEquals(allowance(lock), lock.toImmutable())
        assertTrue(setting(1.MiB).isFinite)
        assertTrue(setting(MemorySize.AUTOMATIC).isAutomatic)
        assertTrue(setting(MemorySize.UNLIMITED).isUnlimited)
        assertTrue(budget(MemorySize.UNLIMITED).isUnlimited)
        assertTrue(allowance(MemorySize.AUTOMATIC).isAutomatic)
        argon2Runtime {
            workspaceMemoryBudget = workspace.toImmutable()
            sensitiveMemoryBudget = sensitive.toImmutable()
            memoryLockAllowance = lock.toImmutable()
            total.clear()
        }.use { runtime ->
            assertEquals(256.MiB, runtime.workspaceMemoryBudget)
            assertEquals(256.MiB, runtime.sensitiveMemoryBudget)
            assertEquals(256.MiB, runtime.memoryLockAllowance)
        }
    }
}
