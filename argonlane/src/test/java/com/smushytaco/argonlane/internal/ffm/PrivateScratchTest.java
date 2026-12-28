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

package com.smushytaco.argonlane.internal.ffm;

import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.*;

/** Checks confinement and lifetime for native scratch storage. */
@NullMarked
class PrivateScratchTest {
    /** The Rust allocation has a single owner and is never resized or handed out twice. */
    @Test
    void singleUseNativeArena() throws Exception {
        var arena = Native.scratchArena();
        long alignment = Argon2Blocks.BLOCK_ALIGNMENT;
        try (arena; var executor = Executors.newSingleThreadExecutor()) {
            assertThrows(IllegalArgumentException.class, () -> arena.allocate(1024, 1));
            executor.submit(() -> assertThrows(IllegalStateException.class,
                    () -> arena.allocate(1024, alignment))).get();
            var memory = arena.allocate(1024, alignment);
            assertThrows(IllegalStateException.class, () -> arena.allocate(1024, alignment));
            assertTrue(memory.scope().isAlive());
        }
        assertThrows(IllegalStateException.class, arena::close);
        assertThrows(IllegalStateException.class, () -> arena.allocate(1024, alignment));
    }

    /** Revocation and zero initialization hold on every target. */
    @Test
    void alignedZeroedAndRevokedOnClose() throws Exception {
        int size = 65536 + 128;
        MemorySegment memory;
        try (var arena = Native.scratchArena(); var executor = Executors.newSingleThreadExecutor()) {
            memory = arena.allocate(size, Argon2Blocks.BLOCK_ALIGNMENT);
            assertEquals(0, memory.address() % Argon2Blocks.BLOCK_ALIGNMENT);
            assertEquals(-1L, memory.mismatch(MemorySegment.ofArray(new byte[size])));
            assertFalse(executor.submit(() -> memory.isAccessibleBy(Thread.currentThread())).get());
            memory.fill((byte) 0x41);
            memory.fill((byte) 0);
        }
        assertFalse(memory.scope().isAlive());
        assertThrows(IllegalStateException.class, () -> memory.get(ValueLayout.JAVA_BYTE, 0));
    }
}
