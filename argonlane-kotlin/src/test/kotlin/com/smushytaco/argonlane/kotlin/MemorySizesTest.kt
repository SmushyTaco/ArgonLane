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

import com.smushytaco.argonlane.memory.MemorySize
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Exercises size literals, checked operators and the configuration DSL. */
class MemorySizesTest {
    /** Every immutable string conversion should have a corresponding mutable result. */
    @Test
    fun stringConversionPairsStayInSync() {
        val conversions = Class.forName("com.smushytaco.argonlane.kotlin.MemorySizesKt").declaredMethods
            .filter { it.parameterTypes.singleOrNull() == String::class.java }
            .associate { it.name to it.returnType.simpleName }
        val expected = conversions.filterKeys { it.startsWith("toMemory") }
            .mapKeys { [name, _] -> name.replaceFirst("toMemory", "toMutableMemory") }
            .mapValues { [_, type] -> "Mutable$type" }
        assertTrue(expected.isNotEmpty())
        assertEquals(expected, conversions.filterKeys { it.startsWith("toMutableMemory") })
    }

    /** Both factor widths use the same checked arithmetic in either operand order. */
    @Test
    fun immutableMultiplicationAcceptsLeftHandFactors() {
        val size = 64.MiB + 63.bytes
        assertEquals(size * 4, 4 * size)
        assertEquals(size * 4L, 4L * size)
        assertEquals(256.MiB, 4 * 64.MiB)
        assertEquals(MemorySize.ZERO, 0 * MemorySize.MAX)
        assertEquals(MemorySize.MAX, Long.MAX_VALUE * 1.bytes)
        assertFailsWith<IllegalArgumentException> { (-1) * size }
        assertFailsWith<IllegalArgumentException> { Long.MIN_VALUE * size }
        assertFailsWith<ArithmeticException> { 2 * MemorySize.MAX }
        assertFailsWith<ArithmeticException> { 8L * 1.EiB }
    }

    @Test
    @Suppress("KotlinMisorderedAssertEqualsArguments")
    fun stringConversionsReturnIndependentAccumulatorsAndImmutableSettings() {
        val expression = "(64 MiB + 63 B) * 4"
        val size = expression.toMemorySize()
        val mutable = expression.toMutableMemorySize()
        val snapshot = mutable.toImmutable()
        mutable += 1.KiB
        assertEquals(256.MiB + 252.bytes, size)
        assertEquals(size, snapshot)
        assertEquals(size + 1.KiB, mutable.toImmutable())
        assertEquals(size, expression.toMutableMemorySize().toImmutable())
        assertEquals(1.MB, "1MB".toMemorySize())
        for (invalid in listOf("automatic", "unlimited", "3B / 2", "8EiB")) {
            val error = assertFailsWith<IllegalArgumentException> { invalid.toMemorySize() }
            val mutableError = assertFailsWith<IllegalArgumentException> { invalid.toMutableMemorySize() }
            assertEquals(error.message, mutableError.message)
        }
    }

    @Test
    fun sizeOperators() {
        assertEquals(1.MiB, 1024L.KiB)
        assertTrue(1.MB < 1L.MiB)
        assertEquals(1L.GB, 1000.MB)
        assertEquals(64.MiB * 4 + 252.bytes, (64L.MiB + 63L.bytes) * 4L)
        assertEquals(4.KiB, (9.KiB - 1.KiB) / 2)
        assertEquals(1.bytes, 3.bytes / 2L)
        assertFailsWith<ArithmeticException> { MemorySize.MAX + 1.bytes }
        assertFailsWith<ArithmeticException> { 8L.EiB }
        assertFailsWith<ArithmeticException> { argon2Parameters { memory = 1.KB } }
        assertFailsWith<ArithmeticException> { verificationPolicy { maxMemory = 1.MB } }
    }

    @Test
    @Suppress("KotlinMisorderedAssertEqualsArguments")
    fun compoundBudgetMatchesDslAndRequiresExactDivision() {
        val budget = MemorySize.parse("(64 MiB + 63 B) * 4")
        assertEquals((64.MiB + 63.bytes) * 4, budget)
        argon2Runtime {
            workspaceMemoryBudget = budget
            maxCachedMemory = MemorySize.parse("2 * (64MiB + 63B)")
        }.use { runtime ->
            assertEquals(budget, runtime.workspaceMemoryBudget)
            assertEquals(budget / 2, runtime.maxCachedMemory)
        }
        assertFailsWith<IllegalArgumentException> { MemorySize.parse("3B / 2") }
        assertEquals(1.bytes, 3.bytes / 2)
    }

    @Test
    fun bytePreciseRuntimeAndPolicy() {
        val params = argon2Parameters { memory = 65.KiB }
        assertEquals(65.KiB, params.memory)
        assertEquals(params.memory, params.fields.memory)
        assertEquals(64.KiB, params.workspaceSize)
        val policy = verificationPolicy {
            maxMemory = 2.MiB
            maxPasswordSize = 3.KB
        }
        assertEquals(2048.KiB, policy.maxMemory)
        assertEquals(3000.bytes, policy.maxPasswordSize)
        val charge = params.workspaceSize + 63.bytes
        argon2Runtime {
            workspaceMemoryBudget = charge * 2
            maxCachedMemory = charge
            workspacePooling = true
        }.use { rt ->
            assertEquals(charge * 2, rt.workspaceMemoryBudget)
            assertEquals(charge, rt.maxCachedMemory)
            val engine = argon2id {
                memory = params.memory
                runtime = rt
            }
            assertEquals(charge, engine.workspaceCharge)
            engine.withWorkspace {
                assertEquals(params.workspaceSize, it.size)
                assertEquals(charge, it.allocationSize)
                assertEquals(63.bytes, rt.statistics().workspaceOverhead)
            }
        }
    }
}
