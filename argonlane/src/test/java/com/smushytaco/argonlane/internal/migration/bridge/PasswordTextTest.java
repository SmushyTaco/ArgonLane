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

package com.smushytaco.argonlane.internal.migration.bridge;

import com.smushytaco.argonlane.exception.MalformedPasswordException;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Confirms that both entry points agree on UTF-16 boundaries. */
@NullMarked
class PasswordTextTest {
    /** Counts the full UTF-8 range and rejects isolated high and low surrogates. */
    @Test
    @SuppressWarnings("UnnecessaryUnicodeEscape")
    void sizesAndValidatesTheSameText() {
        for (var text : List.of("", "\0\u007f\u0080\u07ff\u0800", "\ud7ff\ue000\uffff",
                "\ud800\udc00\udbff\udfff", "a\ud83c\udf31b")) {
            var chars = text.toCharArray();
            assertTrue(PasswordText.wellFormed(chars));
            assertEquals(text.getBytes(StandardCharsets.UTF_8).length, PasswordText.utf8Length(chars));
        }
        for (var text : List.of("a\ud800", "\ud800a", "\udc00", "\udc00\ud800", "\ud800\udc00\udc00")) {
            var chars = text.toCharArray();
            assertFalse(PasswordText.wellFormed(chars));
            assertThrows(MalformedPasswordException.class, () -> PasswordText.utf8Length(chars));
        }
    }
}
