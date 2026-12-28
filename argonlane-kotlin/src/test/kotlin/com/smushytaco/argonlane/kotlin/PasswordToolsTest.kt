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

import com.smushytaco.argonlane.report.CalibrationLimit
import org.junit.jupiter.api.Test
import java.lang.foreign.MemorySegment
import java.nio.ByteBuffer
import java.nio.CharBuffer
import kotlin.test.*
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/** Verifies Kotlin duration, tag, charset and scoped erasure conveniences. */
class PasswordToolsTest {
    @Test
    fun durationAndMaximumAreForwarded() {
        val engine = argon2id { memory = 64.KiB; iterations = 1 }
        val result = engine.calibrateIterations(1.seconds, maximum = 1)
        assertEquals(1L, result.iterations())
        assertEquals(CalibrationLimit.ITERATION_CEILING, result.limit())
        assertEquals(java.time.Duration.ofSeconds(1), result.target())
        assertFailsWith<IllegalArgumentException> { engine.calibrateIterations(Duration.INFINITE) }
        assertFailsWith<IllegalArgumentException> { engine.calibrateIterations(Duration.ZERO) }
    }

    /** Checks the inline UTF-8 and binary paths on normal return, non-local return and failure. */
    @Test
    @Suppress("AssignedValueIsNeverRead")
    fun scopedKeysWipeOnEveryExit() {
        val engine = argon2id { memory = 64.KiB; iterations = 1 }
        val chars = charArrayOf('a', '\u00e9')
        val bytes = chars.concatToString().encodeToByteArray()
        val salt = ByteArray(16)
        val erased = ByteArray(24)
        lateinit var held: ByteArray

        val copy = engine.withDerivedKey(chars, salt, 24) {
            held = it
            it.copyOf()
        }
        try {
            assertContentEquals(erased, held)
            fun leaveScope(): Boolean {
                engine.withDerivedKey(bytes, salt, 24) {
                    held = it
                    return it.contentEquals(copy)
                }
            }
            assertTrue(leaveScope())
            assertContentEquals(erased, held)
            assertFailsWith<IllegalStateException> {
                engine.withDerivedKey(bytes, salt, 24) {
                    held = it
                    assertContentEquals(copy, it)
                    error("stop")
                }
            }
            assertContentEquals(erased, held)
        } finally {
            copy.wipe()
        }
    }

    @Test
    @Suppress("AssignedValueIsNeverRead")
    fun rawTagsAndScopedKeysUseTheRequestedEncoding() {
        val engine = argon2id { memory = 64.KiB }
        val chars = charArrayOf(0xe9.toChar())
        val salt = ByteArray(16)
        val charset = Charsets.ISO_8859_1
        var saved = ByteArray(0)
        assertFailsWith<IllegalStateException> {
            engine.withDerivedKey(chars, charset, salt, 24) { tag ->
                saved = tag
                assertTrue(tag.matchesRaw(engine, chars, salt, charset))
                assertFalse(tag.matchesRaw(engine, chars, salt))
                chars.withEncodedPassword(charset) { assertTrue(tag.matchesRaw(engine, it, salt)) }
                error("stop")
            }
        }
        assertContentEquals(ByteArray(24), saved)
    }

    @Test
    fun erasureExtensionsRespectTheRemainingRange() {
        val bytes = byteArrayOf(1, 2, 3)
        ByteBuffer.wrap(bytes, 0, 1).wipe()
        MemorySegment.ofArray(bytes).asSlice(2, 1).wipe()
        assertContentEquals(byteArrayOf(0, 2, 0), bytes)
        bytes.wipe()
        assertContentEquals(ByteArray(3), bytes)
        val chars = charArrayOf('a', 'b')
        CharBuffer.wrap(chars, 0, 1).wipe()
        assertEquals('b', chars[1])
        chars.wipe()
        assertContentEquals(CharArray(2), chars)
    }
}
