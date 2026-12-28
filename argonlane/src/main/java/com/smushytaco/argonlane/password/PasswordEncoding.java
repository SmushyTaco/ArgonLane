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

package com.smushytaco.argonlane.password;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Describes the input available to a password policy. A PHC record carries no encoding
 * information. Bytes remain opaque even when their contents happen to be valid UTF-8.
 * Character input uses a trusted, strictly applied charset.
 */
public sealed interface PasswordEncoding {
    /** The default encoding of character overloads without an explicit charset. */
    Text UTF_8 = new Text(StandardCharsets.UTF_8);

    /**
     * Describes opaque bytes. No decoding or character conversion is implied.
     * @return the binary input marker
     */
    static Binary binary() { return Binary.INSTANCE; }

    /**
     * Describes input encoded from characters.
     * @param charset trusted password encoding
     * @return a validated text encoding
     * @throws IllegalArgumentException if the charset is decode-only
     */
    static Text text(Charset charset) {
        return charset == StandardCharsets.UTF_8 ? UTF_8 : new Text(charset);
    }

    /**
     * Indicates whether the caller supplied opaque bytes.
     * @return true for binary input
     */
    default boolean isBinary() { return this instanceof Binary; }

    /**
     * Returns the character encoding when known.
     * @return empty for binary input
     */
    default Optional<Charset> charset() {
        return this instanceof Text(Charset charset) ? Optional.of(charset) : Optional.empty();
    }

    /** Input supplied as opaque bytes without charset metadata. */
    enum Binary implements PasswordEncoding {
        /** The only binary marker. */
        INSTANCE
    }

    /**
     * A known password character encoding.
     * @param value trusted charset capable of encoding text
     */
    record Text(Charset value) implements PasswordEncoding {
        /**
         * Validates the charset independently of any actual password.
         * @throws IllegalArgumentException for a decode-only charset
         */
        public Text { PasswordBuffers.requireEncodable(value); }
    }
}
