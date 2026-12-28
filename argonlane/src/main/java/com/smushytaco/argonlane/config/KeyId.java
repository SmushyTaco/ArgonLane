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

package com.smushytaco.argonlane.config;

import com.smushytaco.argonlane.internal.Phc;

/** Public identifier used for key selection, independent of the tag. */
public final class KeyId extends PhcMetadata {
    /** Maximum encoded input in bytes before base64 conversion. */
    public static final int MAX_LENGTH = Argon2Limits.MAX_KEY_ID_LENGTH;

    private static final KeyId EMPTY = new KeyId(new byte[0]);

    /** Takes ownership of a validated copy or a freshly decoded array. */
    private KeyId(byte[] owned) {
        super(owned);
    }

    /**
     * Returns the shared immutable value for absent metadata.
     *
     * @return an absent value
     */
    public static KeyId empty() {
        return EMPTY;
    }

    /**
     * Copies the supplied bytes.
     *
     * @param value input value
     * @return a new instance with the supplied data
     * @throws IllegalArgumentException if the input exceeds {@link #MAX_LENGTH} bytes
     */
    public static KeyId of(byte[] value) {
        return new KeyId(Phc.copyMetadata(value, MAX_LENGTH, "KeyId"));
    }

    /**
     * Decodes a canonical unpadded value.
     *
     * @param value text to decode
     * @return a new instance with the supplied data
     * @throws IllegalArgumentException if the encoding is invalid or the decoded value exceeds {@link #MAX_LENGTH} bytes
     */
    public static KeyId fromBase64(String value) {
        return new KeyId(Phc.decode(value, MAX_LENGTH));
    }
}
