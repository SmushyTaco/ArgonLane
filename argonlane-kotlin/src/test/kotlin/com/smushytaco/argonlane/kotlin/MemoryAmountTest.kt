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

import com.smushytaco.argonlane.memory.MemoryAmount
import com.smushytaco.argonlane.memory.MemorySize
import com.smushytaco.argonlane.memory.MutableMemorySize
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Checks mutable operators, immutable DSL values and Java record access from Kotlin. */
class MemoryAmountTest {
    /** All assignment operators mutate the same accumulator, preserving previous snapshots. */
    @Test
    @Suppress("KotlinMisorderedAssertEqualsArguments")
    fun operatorsAndSnapshots() {
        val total = MutableMemorySize.zero()
        val other: MemoryAmount = 1.KiB.toMutable()
        total += 1.KiB
        total += other
        total *= 4
        total /= 2L
        val snapshot = total.toImmutable()
        total -= other
        total *= 2L
        total /= 3
        assertEquals(4.KiB, snapshot)
        assertEquals(2.KiB, total.toImmutable())
        assertTrue(other < total)
        assertTrue(snapshot > total)
        assertTrue(total < snapshot)
        assertEquals(3.KiB, 1.KiB + total)
        assertEquals(2.KiB, snapshot - total)
        assertFailsWith<ArithmeticException> { total -= snapshot }
        assertEquals(2.KiB, total.toImmutable())
    }

    /** Changing the source of an immutable snapshot cannot alter a configured profile or budget. */
    @Test
    fun configurationsUseIndependentValues() {
        val size = 64.MiB.toMutable()
        val parameters = argon2Parameters { memory = size.toImmutable() }
        size += 63.bytes
        argon2Runtime { workspaceMemoryBudget = size.toImmutable() }.use { runtime ->
            size.clear()
            assertEquals(64.MiB, parameters.memory)
            assertEquals(64.MiB, parameters.fields().memory)
            assertEquals(64.MiB + 63.bytes, runtime.workspaceMemoryBudget)
            assertEquals(MemorySize.ZERO, runtime.statistics().workspaceSize)
            assertTrue(runtime.sensitiveMemoryStats().reservedMemory.isZero)
        }
    }
}
