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

import com.smushytaco.argonlane.password.PasswordHash;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** Checks the immutable metadata contract and canonical algorithm names. */
@NullMarked
class PhcMetadataTest {
    /** Both factories own their input and never expose their backing arrays. */
    @Test
    void metadataKeepsItsTypeAndOwnsItsBytes() {
        byte[] input = {1, 2, 3};
        var key = KeyId.of(input);
        var data = AssociatedData.of(input);
        Arrays.fill(input, (byte) 0);
        for (PhcMetadata value : List.of(key, data)) {
            assertFalse(value.isEmpty());
            assertEquals(3, value.length());
            Arrays.fill(value.bytes(), (byte) 0);
            assertArrayEquals(new byte[]{1, 2, 3}, value.bytes());
            assertEquals("AQID", value.base64());
            assertEquals(Arrays.hashCode(value.bytes()), value.hashCode());
        }
        assertEquals(key, KeyId.fromBase64(data.base64()));
        assertEquals(data, AssociatedData.fromBase64(key.base64()));
        assertTypeSensitiveEquality(key, data);
        assertTypeSensitiveEquality(KeyId.empty(), AssociatedData.empty());
        assertEquals(KeyId.empty(), KeyId.fromBase64(""));
        assertEquals(AssociatedData.empty(), AssociatedData.of(new byte[0]));
    }

    /** Identical bytes in different metadata types must compare unequal in both directions. */
    private static void assertTypeSensitiveEquality(PhcMetadata key, PhcMetadata data) {
        assertArrayEquals(key.bytes(), data.bytes());
        assertNotEquals(key, data);
        assertNotEquals(data, key);
    }

    /** The two public fields retain their separate byte limits and reject noncanonical base64. */
    @Test
    void concreteFactoriesEnforceTheirOwnLimits() {
        var key = KeyId.of(new byte[8]);
        var data = AssociatedData.of(new byte[32]);
        assertEquals(key, KeyId.fromBase64(key.base64()));
        assertEquals(data, AssociatedData.fromBase64(data.base64()));
        var tooLongForKey = new byte[9];
        var tooLongForData = new byte[33];
        var validData = AssociatedData.of(tooLongForKey).base64();
        var oversized = "A".repeat(44);
        assertThrows(IllegalArgumentException.class, () -> KeyId.of(tooLongForKey));
        assertThrows(IllegalArgumentException.class, () -> AssociatedData.of(tooLongForData));
        assertThrows(IllegalArgumentException.class, () -> KeyId.fromBase64(validData));
        assertThrows(IllegalArgumentException.class, () -> AssociatedData.fromBase64(oversized));
        for (var invalid : List.of("AQ==", "AB", "!", "A")) {
            assertThrows(IllegalArgumentException.class, () -> KeyId.fromBase64(invalid));
            assertThrows(IllegalArgumentException.class, () -> AssociatedData.fromBase64(invalid));
        }
    }

    /** Each variant reuses its lowercase identifier without relaxing the PHC parser. */
    @Test
    void algorithmNamesAreStableAndCanonical() {
        var names = Map.of(Algorithm.ARGON2D, "argon2d", Algorithm.ARGON2I, "argon2i", Algorithm.ARGON2ID, "argon2id");
        for (var algorithm : Algorithm.values()) {
            var name = algorithm.phcName();
            assertEquals(names.get(algorithm), name);
            assertSame(name, algorithm.phcName());
            var parameters = Argon2Parameters.builder().algorithm(algorithm)
                    .keyId(KeyId.of(new byte[]{1})).associatedData(AssociatedData.of(new byte[]{2})).build();
            var passwordHash = PasswordHash.of(parameters, new byte[16], new byte[32]);
            var encoded = passwordHash.encode();
            assertTrue(encoded.startsWith("$" + name + "$"));
            assertEquals(encoded, PasswordHash.parse(encoded).encode());
            var uppercase = encoded.replace(name, algorithm.name());
            assertThrows(IllegalArgumentException.class, () -> PasswordHash.parse(uppercase));
        }
    }
}
