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

package com.smushytaco.argonlane.lowlevel;

import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Verifies whole-block operations and atomic validation of both indices. */
@NullMarked
class BlockXorTest {
    @Test
    void xorPreservesSourceAndNeighborsAndRejectsInvalidCallsBeforeWriting() {
        try (var arena = Arena.ofConfined()) {
            var blocks = Argon2Blocks.wrap(arena.allocate(3072, Argon2Blocks.BLOCK_ALIGNMENT));
            try (blocks) {
                assertEquals(3072, blocks.size().toBytes());
                assertEquals(0, blocks.allocationSize().toBytes());
                for (int i = 0; i < Argon2Blocks.WORDS_PER_BLOCK; i++) {
                    blocks.setWord(0, i, 7);
                    blocks.setWord(1, i, Long.MIN_VALUE + i);
                    blocks.setWord(2, i, 19L - i);
                }
                assertThrows(IndexOutOfBoundsException.class, () -> blocks.xorBlock(1, 3));
                assertThrows(IndexOutOfBoundsException.class, () -> blocks.xorBlock(-1, 2));
                blocks.xorBlock(1, 2);
                for (int i = 0; i < Argon2Blocks.WORDS_PER_BLOCK; i++) {
                    assertEquals(7, blocks.getWord(0, i));
                    assertEquals((Long.MIN_VALUE + i) ^ (19L - i), blocks.getWord(1, i));
                    assertEquals(19L - i, blocks.getWord(2, i));
                }
                blocks.xorBlock(1, 1);
                for (int i = 0; i < Argon2Blocks.WORDS_PER_BLOCK; i++)
                    assertEquals(0, blocks.getWord(1, i));
            }
            assertThrows(IllegalStateException.class, () -> blocks.xorBlock(1, 2));
        }
    }
}
