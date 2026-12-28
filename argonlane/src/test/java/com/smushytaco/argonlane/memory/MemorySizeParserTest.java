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

package com.smushytaco.argonlane.memory;

import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** Covers expression grammar, byte precision, range checks and bounded parsing. */
@NullMarked
class MemorySizeParserTest {
    @Test
    void bothFactoriesShareTheGrammarButOnlyImmutableResultsAreCached() {
        for (String text : new String[]{"0 B", " 1KiB ", "(64MiB + 63 B) * 4", "2 * (1GB - 4KiB) / 8",
                "9223372036854775807 B", "9223372036854775806B + 1B"}) {
            var expected = MemorySize.parse(text);
            var first = MutableMemorySize.parse(text);
            var second = MutableMemorySize.parse(text);
            assertEquals(expected, first.toImmutable());
            assertNotSame(first, second);
            first.setBytes(7);
            assertEquals(expected, second.toImmutable());
        }
        assertSame(MemorySize.ZERO, MemorySize.parse("1B - 1B"));
        assertSame(MemorySize.MAX, MemorySize.parse("9223372036854775807B"));
        assertThrows(IllegalArgumentException.class, () -> MutableMemorySize.parse("automatic"));
        assertThrows(IllegalArgumentException.class, () -> MutableMemorySize.parse("unlimited"));
    }

    @Test
    void evaluatesAlignedBudgetsAndFormatsOnlyTheResult() {
        var budget = MemorySize.parse("(64MiB + 63B) * 4");
        assertEquals(268_435_708L, budget.toBytes());
        assertEquals(budget, MemorySize.parse("256 MiB + 252 B"));
        assertEquals(budget, MemorySize.parse("  4*( 64 MiB\t+63B )\n"));
        assertEquals("268435708 B", budget.toString());
        assertEquals(budget, MemorySize.parse(budget.toString()));
        assertEquals("1 MiB", MemorySize.parse("512KiB + 512 KiB").toString());
        assertEquals(MemorySize.ZERO, MemorySize.parse("(2GB - 2GB) * 3"));
    }

    @Test
    void honorsPrecedenceAssociativityAndUnits() {
        assertEquals(13, MemorySize.parse("1B + 2 * 8B - 12B / 3").toBytes());
        assertEquals(2, MemorySize.parse("16B / 4 / 2").toBytes());
        assertEquals(8, MemorySize.parse("16B / (4 / 2)").toBytes());
        assertEquals(6, MemorySize.parse("10B - 3B - 1B").toBytes());
        assertEquals(8, MemorySize.parse("10B - (3B - 1B)").toBytes());
        assertEquals(MemorySize.ofMiB(896), MemorySize.parse("1GiB - 128MiB"));
        assertEquals(MemorySize.ofMiB(256), MemorySize.parse("1 GiB / 4"));
        assertEquals(MemorySize.ofBytes(1_067_108_864), MemorySize.parse("1GB+64MiB"));
        assertEquals(500, MemorySize.parse("1KB / 2").toBytes());
        assertEquals(1024, MemorySize.parse("2 * (3 - 1) * (1 KiB / 4)").toBytes());
        assertEquals(MemorySize.MAX, MemorySize.parse("9223372036854775806B + 1B"));
        assertEquals(MemorySize.ZERO, MemorySize.parse("9223372036854775807B * 0"));
        assertEquals(MemorySize.ZERO, MemorySize.parse("0 * 1EiB"));
    }

    @Test
    void rejectsInvalidDimensionsAndNonIntegralIntermediateValues() {
        for (String text : new String[]{"2+3", "(2)", "1KiB+1", "1-0B", "1B*1B", "1B/1B", "4/2B",
                "0B*0B", "0B+0", "1B/(1B-1B)", "3B/2", "3B/2*2", "(3/2)*2B", "8KiB/0",
                "1B/(2-2)", "1B-2B+2B", "1.5GiB", "-1B", "+1B", "2^20 B", "50%",
                "1B 2B", "1B + -1B", "2(3B)", "(1+1)B", "2*3*", "1B**2", "1B + ()", "2B) + 1B"}) {
            assertThrows(IllegalArgumentException.class, () -> MemorySize.parse(text), text);
        }
    }

    @Test
    void preservesTheOriginalPositionAndChecksEveryOperation() {
        invalidAt("   ", 3, "Expected");
        invalidAt("  1XB", 3, "Unknown memory unit");
        invalidAt(" 1B +  2xb", 8, "Unknown memory unit");
        invalidAt("  4B + ", 7, "Expected");
        invalidAt(" (1B + 2B", 9, "closing parenthesis");
        invalidAt("1B + 2B)", 7, "operator");
        invalidAt(" 3B / 2", 4, "exact");
        invalidAt(" 1B / 0", 4, "zero");
        invalidAt("0B - 1B", 3, "Negative");
        invalidAt("9223372036854775807B+1B-1B", 20, "overflow");
        invalidAt("4EiB * 2", 5, "overflow");
        invalidAt("1B * (9223372036854775807 * 2)", 26, "overflow");
        invalidAt("1B + 8EiB", 6, "overflow");
        invalidAt("1B + 9223372036854775808B", 5, "Integer");
    }

    @Test
    void enforcesBoundsEvenForWhitespaceAndSimpleSizes() {
        String limit = "  " + "1B+".repeat(340) + "1B";
        assertEquals(1024, limit.length());
        assertEquals(341, MemorySize.parse(limit).toBytes());
        invalidAt(limit + " ", 1024, "exceeds");
        invalidAt(" ".repeat(1023) + "1B", 1024, "exceeds");
        String nested = "(".repeat(16) + "1B" + ")".repeat(16);
        assertEquals(1, MemorySize.parse(nested).toBytes());
        invalidAt("(" + nested + ")", 16, "nested");
    }

    private static void invalidAt(String text, int position, String reason) {
        var error = assertThrows(IllegalArgumentException.class, () -> MemorySize.parse(text), text);
        var mutableError = assertThrows(IllegalArgumentException.class, () -> MutableMemorySize.parse(text), text);
        assertEquals(error.getMessage(), mutableError.getMessage());
        assertTrue(String.valueOf(error.getMessage()).contains(reason), error::getMessage);
        assertTrue(String.valueOf(error.getMessage()).endsWith("position " + position), error::getMessage);
    }
}
