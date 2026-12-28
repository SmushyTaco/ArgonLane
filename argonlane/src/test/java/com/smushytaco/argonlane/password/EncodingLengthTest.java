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

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.internal.Buffers;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.PasswordMigration;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/** Checks the allocation-saving paths against the canonical encoders. */
@NullMarked
class EncodingLengthTest {
    @Test
    @SuppressWarnings("UnnecessaryUnicodeEscape")
    void strictUtf8WipesItsSingleOutputOnBothExitPaths() {
        for (var text : new String[]{"", "\0abc\u007f", "\u0080\u07ff\u0800\uffff", "e\u0301\ud83d\ude03",
                "x".repeat(4096)}) {
            var input = text.toCharArray();
            var expected = text.getBytes(StandardCharsets.UTF_8);
            var erased = Buffers.utf8(input, encoded -> {
                assertArrayEquals(expected, encoded);
                return encoded;
            });
            assertArrayEquals(new byte[expected.length], erased);
            var captured = new AtomicReference<byte[]>();
            assertThrows(IllegalStateException.class, () -> Buffers.utf8(input, encoded -> {
                captured.set(encoded);
                throw new IllegalStateException("Callback failed");
            }));
            assertArrayEquals(new byte[expected.length], captured.get());
            assertArrayEquals(text.toCharArray(), input);
        }
        for (var text : new String[]{"x\ud800", "\ud800x", "\udc00", "\udc00\ud800"}) {
            var malformed = text.toCharArray();
            assertThrows(IllegalArgumentException.class, () -> Buffers.utf8(malformed, _ -> fail()));
        }
    }

    /** Binary entry points agree on the inclusive limit and reject before native admission. */
    @Test
    void binaryLimitPreservesOutcomesAndRecordErrorPrecedence() {
        var exact = new byte[] {1, 2, 3, 4};
        var over = new byte[] {1, 2, 3, 4, 5};
        var policy = VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(exact.length)).build();
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64))
                    .verificationPolicy(policy).build();
            var stored = engine.hashParsed(exact);
            var encoded = stored.encode();
            var migration = PasswordMigration.within(engine);
            assertTrue(engine.verifyAndRehash(exact, stored).verification().matches());
            assertTrue(engine.writeAfterAuthentication(exact).written());
            assertTrue(migration.verifyAndMigrate(exact, stored).authenticated());
            assertTrue(migration.verifyAndMigrate(exact, encoded).authenticated());

            var before = runtime.statistics().completedOperations();
            var reason = PasswordPolicyViolation.PASSWORD_LENGTH;
            assertEquals(reason, engine.verifyDetailed(over, stored).violation().orElseThrow());
            assertEquals(reason, engine.verifyAndRehash(over, encoded).violation().orElseThrow());
            assertEquals(reason, engine.writeAfterAuthentication(over).violation().orElseThrow());
            assertFalse(migration.verifyAndMigrate(over, encoded).authenticated());
            assertFalse(migration.verifyAndMigrate(over, stored).authenticated());
            assertEquals(VerificationStatus.MALFORMED, engine.verifyDetailed(over, "invalid").status());
            var stricter = engine.toBuilder().verificationPolicy(policy.toBuilder()
                    .maxEncodedLength(encoded.length() - 1).build()).build();
            assertEquals(PasswordPolicyViolation.ENCODED_LENGTH,
                    stricter.verifyAndRehash(over, stored).violation().orElseThrow());
            assertEquals(before, runtime.statistics().completedOperations());
        }
    }

    @Test
    @SuppressWarnings("UnnecessaryUnicodeEscape")
    void byteLimitAppliesToEncodedLengthAndPreservesEachPolicyOutcome() {
        var exact = "\ud83d\ude03".toCharArray();
        var large = "\u0800\u0800".toCharArray();
        var policy = VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(4)).build();
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).verificationPolicy(policy).build();
        var stored = engine.hashParsed(exact);
        assertTrue(engine.verify(exact, stored));
        assertFalse(Buffers.<Boolean>utf8(large, 4, _ -> fail("Unexpected downstream call"), () -> false));
        var rejected = assertThrows(PasswordPolicyException.class,
                () -> engine.hashParsed(large));
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, rejected.violation());
        assertFalse(engine.verify(large, stored));
        assertFalse(engine.verifyAndRehash(large, stored).verification().matches());
        assertFalse(PasswordMigration.within(engine).verifyAndMigrate(large, stored).authenticated());
        assertEquals(rejected.violation(), engine.writeAfterAuthentication(large).violation().orElseThrow());
        var malformed = "\u0800\u0800\ud800".toCharArray();
        assertThrows(MalformedPasswordException.class,
                () -> engine.verify(malformed, stored));
        var salt = new byte[16];
        assertEquals(32, engine.deriveKey(large, salt, 32).length);
    }

    @Test
    void canonicalLengthCoversDecimalAndBase64BoundariesAndOmittedVersions() {
        for (var algorithm : Algorithm.values()) {
            for (var version : Version.values()) {
                for (int size : new int[]{8, 9, 10, 11, 16, 47, 48}) {
                    var builder = Argon2Parameters.builder().algorithm(algorithm).version(version)
                            .memory(MemorySize.ofKiB(size * 10L)).iterations(size).parallelism(1);
                    if (size != 8) builder.keyId(KeyId.of(new byte[size % 3 + 1]));
                    if (size != 9) builder.associatedData(AssociatedData.of(new byte[size % 5 + 1]));
                    var profile = builder.build();
                    for (int tag : new int[]{10, 11, 12, 32, 64}) {
                        var passwordHash = PasswordHash.of(profile, new byte[size], new byte[tag]);
                        var encoded = passwordHash.encode();
                        assertEquals(encoded.length(), passwordHash.encodedLength());
                        var bare = encoded.replaceFirst("\\$v=\\d+", "");
                        assertEquals(bare.length(), PasswordHash.parse(bare).encodedLength());
                    }
                }
            }
        }
    }
}
