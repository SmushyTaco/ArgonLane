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
import org.jspecify.annotations.Nullable;

import java.util.Arrays;

/**
 * Immutable public binary metadata carried by an Argon2 PHC record.
 * A {@link KeyId} identifies a key and {@link AssociatedData} contributes to derivation.
 * These types are never equal to each other, even when their bytes are identical.
 * Use the concrete factories to enforce the appropriate length limit.
 */
public abstract sealed class PhcMetadata permits AssociatedData, KeyId {
    private final byte[] value;

    /**
     * Takes ownership of a validated copy or a freshly decoded array.
     *
     * @param owned bytes owned exclusively by this instance
     */
    PhcMetadata(byte[] owned) {
        value = owned;
    }

    /**
     * Returns a defensive copy.
     *
     * @return a defensive copy
     */
    public final byte[] bytes() {
        return value.clone();
    }

    /**
     * Returns unpadded standard base64.
     *
     * @return unpadded standard base64
     */
    public final String base64() {
        return Phc.encode(value);
    }

    /**
     * Returns the byte count.
     *
     * @return the byte count
     */
    public final int length() {
        return value.length;
    }

    /**
     * Tests for the empty value.
     *
     * @return whether this value contains zero bytes
     */
    public final boolean isEmpty() {
        return length() == 0;
    }

    /**
     * Compares both the metadata type and its contents.
     *
     * @param other value to compare
     * @return whether both the type and the bytes match
     */
    @Override
    public final boolean equals(@Nullable Object other) {
        return other instanceof PhcMetadata metadata && getClass() == metadata.getClass()
                && Arrays.equals(value, metadata.value);
    }

    /**
     * Computes a content hash of the stored bytes.
     *
     * @return the array content hash
     */
    @Override
    public final int hashCode() {
        return Arrays.hashCode(value);
    }
}
