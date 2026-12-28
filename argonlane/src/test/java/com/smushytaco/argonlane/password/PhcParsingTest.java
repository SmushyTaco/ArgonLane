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

import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.internal.Phc;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

/** Checks field boundaries, ownership and equivalence to the canonical Base64 round trip. */
@NullMarked
class PhcParsingTest {
    private static final String COSTS = "m=64,t=1,p=1";
    private static final String METADATA = COSTS + ",keyid=AQ,data=Ag";
    private static final String PAYLOAD = "$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA";

    @Test
    void absentMetadataIsSharedWithoutExposingMutableArrays() {
        var first = PasswordHash.parse("$argon2id$v=19$" + COSTS + PAYLOAD);
        var second = PasswordHash.parse("$argon2i$" + COSTS + PAYLOAD);
        assertSame(KeyId.empty(), first.keyId());
        assertSame(AssociatedData.empty(), first.associatedData());
        assertSame(first.keyId(), second.keyId());
        assertSame(first.associatedData(), second.associatedData());
        assertNotSame(first.keyId().bytes(), second.keyId().bytes());
        assertNotSame(first.associatedData().bytes(), second.associatedData().bytes());

        var keyed = PasswordHash.parse("$argon2id$v=16$" + COSTS + ",keyid=AQ" + PAYLOAD);
        var contextual = PasswordHash.parse("$argon2id$v=19$" + COSTS + ",data=Ag" + PAYLOAD);
        assertSame(first.keyId(), contextual.keyId());
        assertSame(first.associatedData(), keyed.associatedData());
        keyed.keyId().bytes()[0] = 0;
        contextual.associatedData().bytes()[0] = 0;
        assertArrayEquals(new byte[]{1}, keyed.keyId().bytes());
        assertArrayEquals(new byte[]{2}, contextual.associatedData().bytes());
        assertTrue(first.keyId().isEmpty());
        assertTrue(first.associatedData().isEmpty());
    }

    /** Both metadata factories isolate caller arrays and accept their exact field limits. */
    @Test
    void metadataOwnershipAndLimitsAgreeAcrossConstructionPaths() {
        var id = new byte[KeyId.MAX_LENGTH];
        var data = new byte[AssociatedData.MAX_LENGTH];
        Arrays.fill(id, (byte) 0xff);
        Arrays.fill(data, (byte) 0x55);
        var idText = Phc.encode(id);
        var dataText = Phc.encode(data);
        var key = KeyId.of(id);
        var context = AssociatedData.of(data);
        Arrays.fill(id, (byte) 0);
        Arrays.fill(data, (byte) 0);
        var encoded = "$argon2id$v=19$" + COSTS + ",keyid=" + idText + ",data=" + dataText + PAYLOAD;
        var parsed = PasswordHash.parse(encoded);
        for (var value : List.of(key, KeyId.fromBase64(idText), parsed.keyId())) {
            value.bytes()[0] = 0;
            assertEquals(idText, value.base64());
            assertEquals(key, value);
        }
        for (var value : List.of(context, AssociatedData.fromBase64(dataText), parsed.associatedData())) {
            value.bytes()[0] = 0;
            assertEquals(dataText, value.base64());
            assertEquals(context, value);
        }
        assertEquals(encoded, parsed.encode());
    }

    /** Direct Base64 factories must enforce the same caps as the copying factories. */
    @Test
    void metadataRejectsOversizedOrNoncanonicalInput() {
        var id = new byte[KeyId.MAX_LENGTH + 1];
        var data = new byte[AssociatedData.MAX_LENGTH + 1];
        assertThrows(IllegalArgumentException.class, () -> KeyId.of(id));
        assertThrows(IllegalArgumentException.class, () -> AssociatedData.of(data));
        for (var invalid : List.of(Phc.encode(id), "AQ==", "AB"))
            assertThrows(IllegalArgumentException.class, () -> KeyId.fromBase64(invalid));
        for (var invalid : List.of(Phc.encode(data), "AQ==", "AB"))
            assertThrows(IllegalArgumentException.class, () -> AssociatedData.fromBase64(invalid));
        assertEquals(KeyId.empty(), KeyId.fromBase64(""));
        assertEquals(AssociatedData.empty(), AssociatedData.fromBase64(""));
    }

    /** Switching between records must preserve each explicit wire revision and the omitted form. */
    @Test
    void alternatingVersionsKeepTheirExactCanonicalText() {
        var fields = Argon2ParameterFields.parse(METADATA);
        var legacy = PasswordHash.of(fields.resolve(Algorithm.ARGON2ID, Version.V10, OptionalLong.of(16)),
                new byte[8], new byte[16]);
        var current = PasswordHash.of(fields.resolve(Algorithm.ARGON2ID, Version.V13, OptionalLong.of(16)),
                new byte[8], new byte[16]);
        var omitted = PasswordHash.parse("$argon2id$" + METADATA + PAYLOAD);
        String body = METADATA + PAYLOAD;
        assertCanonical(current, "$argon2id$v=19$" + body);
        assertCanonical(omitted, "$argon2id$" + body);
        assertCanonical(legacy, "$argon2id$v=16$" + body);
        assertCanonical(current, "$argon2id$v=19$" + body);
        assertCanonical(omitted, "$argon2id$" + body);
    }

    /** Compares the exact wire form, precomputed size and round-trip identity. */
    private static void assertCanonical(PasswordHash passwordHash, String expected) {
        assertEquals(expected, passwordHash.encode());
        assertEquals(expected.length(), passwordHash.encodedLength());
        assertEquals(passwordHash, PasswordHash.parse(expected));
    }

    /** Sharing a revision must never share record-specific salt or tag text. */
    @Test
    void recordsWithTheSameRevisionKeepIndependentPayloads() {
        String prefix = "$argon2id$v=19$" + COSTS;
        String first = prefix + PAYLOAD;
        String second = prefix + "$AQIDBAUGBwg$AQIDBAUGBwgJCgsMDQ4PEA";
        var a = PasswordHash.parse(first);
        var b = PasswordHash.parse(second);
        assertEquals(first, a.encode());
        assertEquals(second, b.encode());
        assertEquals(first, a.encode());
    }

    @Test
    void versionParsingPreservesExplicitAndOmittedRevisions() {
        for (String algorithm : List.of("argon2id", "argon2d", "argon2i")) {
            String prefix = "$" + algorithm + "$";
            String body = COSTS + PAYLOAD;
            var omitted = PasswordHash.parse(prefix + body);
            assertTrue(omitted.explicitVersion().isEmpty());
            assertEquals(prefix + body, omitted.encode());
            for (var version : Version.values()) {
                String encoded = prefix + "v=" + version.number() + "$" + body;
                var parsed = PasswordHash.parse(encoded);
                assertEquals(version, parsed.explicitVersion().orElseThrow());
                assertEquals(omitted.parameters(version), parsed.parameters());
                assertEquals(encoded, parsed.encode());
                assertEquals(encoded.length(), parsed.encodedLength());
            }
        }
    }

    @Test
    void malformedVersionsNeverConsumeAdjacentFields() {
        for (String revision : List.of("", "0", "019", "-16", "+19", "19 ", " 16", "1a", "19x", "１９",
                "17", "19,foo", "19$v=16", "2147483648", "4294967296", "10000000000")) {
            String invalid = "$argon2id$v=" + revision + "$" + COSTS + PAYLOAD;
            assertThrows(IllegalArgumentException.class, () -> PasswordHash.parse(invalid));
            assertTrue(PasswordHash.tryParse(invalid).isEmpty());
        }
    }

    @Test
    void decimalRangesRespectBothBoundsAndSignedLimit() {
        assertEquals(19, Phc.integer("x19y", 1, 3));
        assertEquals(Integer.MAX_VALUE, Phc.integer("x2147483647y", 1, 11));
        assertThrows(IllegalArgumentException.class, () -> Phc.integer("19", -1, 2));
        assertThrows(IllegalArgumentException.class, () -> Phc.integer("19", 0, 3));
        assertThrows(IllegalArgumentException.class, () -> Phc.integer("19", 2, 2));
        assertThrows(IllegalArgumentException.class, () -> Phc.integer("19", 2, 1));
        assertThrows(IllegalArgumentException.class, () -> Phc.integer("x2147483648y", 1, 11));
    }

    @Test
    void everyFieldOrderRetainsTheSameMetadataAndVersion() {
        permute(new ArrayList<>(List.of(METADATA.split(","))), 0);
    }

    private static void permute(List<String> fields, int index) {
        if (index < fields.size()) {
            for (int i = index; i < fields.size(); i++) {
                Collections.swap(fields, index, i);
                permute(fields, index + 1);
                Collections.swap(fields, index, i);
            }
            return;
        }
        var costs = String.join(",", fields);
        assertEquals(Argon2ParameterFields.parse(METADATA), Argon2ParameterFields.parse(costs));
        for (String algorithm : List.of("argon2id", "argon2i", "argon2d")) {
            for (String version : List.of("", "v=16$", "v=19$")) {
                String prefix = "$" + algorithm + "$" + version;
                assertEquals(PasswordHash.parse(prefix + METADATA + PAYLOAD),
                        PasswordHash.parse(prefix + costs + PAYLOAD));
            }
        }
    }

    @Test
    void rejectsDuplicatesMissingCostsAndExtraDelimiters() {
        for (String field : METADATA.split(",")) {
            var duplicate = METADATA + "," + field;
            assertThrows(IllegalArgumentException.class, () -> Argon2ParameterFields.parse(duplicate));
        }
        for (String costs : List.of("", ",", COSTS + ",", "," + COSTS, "m=64,t=1", "p=1,t=1", "m=64,p=1",
                "m=064,t=1,p=1", "m=64,,p=1,t=1", "m=64,t=1,p=2147483648", "m=4294967296,t=1,p=1",
                COSTS + ",data=", COSTS + ",keyix=AA", COSTS + ",datx=AA", COSTS + ",other=AA")) {
            assertTrue(PasswordHash.tryParse("$argon2id$v=19$" + costs + PAYLOAD).isEmpty());
        }
        String encodedHash = "$argon2id$v=19$" + COSTS + PAYLOAD;
        for (String invalid : List.of(encodedHash + "$", encodedHash + "$x", encodedHash.substring(1), "$argon2id$v=",
                "$argon2i$v=19", "$argon2i$v=19$", "$argon2d$", "$argon2", "$argon2x$" + COSTS + PAYLOAD,
                "$ARGON2ID$" + COSTS + PAYLOAD, "$argon2id$v=019$" + COSTS + PAYLOAD))
            assertTrue(PasswordHash.tryParse(invalid).isEmpty());
    }

    @Test
    void canonicalDecoderAgreesWithRoundTripForEveryTailAndLength() {
        var random = new Random(42);
        var encoder = Base64.getEncoder().withoutPadding();
        for (int length = 0; length <= 64; length++) {
            byte[] bytes = new byte[length];
            random.nextBytes(bytes);
            String canonical = encoder.encodeToString(bytes);
            assertArrayEquals(bytes, Phc.decode(canonical, 64));
            for (char tail : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/= -_é".toCharArray()) {
                String value = canonical + tail;
                boolean accepted;
                try {
                    var decoded = Base64.getDecoder().decode(value);
                    accepted = decoded.length <= 64 && encoder.encodeToString(decoded).equals(value);
                } catch (IllegalArgumentException _) {
                    accepted = false;
                }
                if (accepted) assertEquals(value, Phc.encode(Phc.decode(value, 64)));
                else assertThrows(IllegalArgumentException.class, () -> Phc.decode(value, 64));
            }
        }
    }

    @Test
    void publicArraysRemainDefensiveOnBothConstructionPaths() {
        byte[] salt = new byte[16], tag = new byte[32];
        var passwordHash = PasswordHash.of(Argon2Parameters.builder().build(), salt, tag);
        String encoded = passwordHash.encode();
        salt[0] = tag[0] = 1;
        for (var hash : List.of(passwordHash, PasswordHash.parse(encoded))) {
            hash.salt()[0] = 2;
            hash.tag()[0] = 2;
            assertEquals(encoded, hash.encode());
        }
    }
}
