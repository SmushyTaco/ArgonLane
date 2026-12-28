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
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.ReadOnlyBufferException;
import java.nio.charset.Charset;
import java.util.concurrent.atomic.AtomicReference;

import static java.nio.charset.StandardCharsets.*;
import static org.junit.jupiter.api.Assertions.*;

/** Covers raw tags, strict legacy encodings and scoped cleanup. */
@NullMarked
class PasswordToolsTest {
    private final Argon2 engine = Argon2.builder().memory(MemorySize.ofKiB(64)).iterations(1).build();
    private final byte[] salt = new byte[16];

    @Test
    void verifiesTheEntireTagWithoutChangingInputs() {
        byte[] password = {1, 0, 2};
        byte[] tag = engine.deriveKey(password, salt, 24);
        byte[] original = tag.clone();
        assertTrue(engine.verifyRaw(password, salt, tag));
        assertTrue(engine.verifyRaw(new char[]{1, 0, 2}, salt, tag));
        assertArrayEquals(original, tag);
        tag[23] ^= 1;
        assertFalse(engine.verifyRaw(password, salt, tag));
        assertArrayEquals(new byte[]{1, 0, 2}, password);
        var fixed = engine.toBuilder().outputLength(32).build();
        assertThrows(IllegalArgumentException.class, () -> fixed.verifyRaw(password, salt, tag));
        assertThrows(IllegalArgumentException.class, () -> engine.verifyRaw(password, salt, new byte[3]));
        try (var key = Secret.copyOf(new byte[]{4, 5})) {
            var peppered = engine.withSecret(key);
            assertFalse(peppered.verifyRaw(password, salt, original));
            assertTrue(peppered.verifyRaw(password, salt, peppered.deriveKey(password, salt, 24)));
        }
    }

    @Test
    void legacyEncodingMatchesTheOriginalBytesAndLeavesUtf8Unchanged() {
        char[] chars = {0x00e9, 0, 'a'};
        byte[] bytes = {(byte) 0xe9, 0, 'a'};
        var passwordHash = engine.hash(chars, ISO_8859_1, salt);
        assertEquals(engine.hash(bytes, salt), passwordHash);
        assertTrue(engine.verify(chars, ISO_8859_1, passwordHash));
        assertTrue(engine.verify(chars, ISO_8859_1, PasswordHash.parse(passwordHash)));
        assertFalse(engine.verify(chars, passwordHash));
        assertEquals(engine.hash(chars, salt), engine.hash(chars, UTF_8, salt));
        assertTrue(engine.verify(bytes, engine.hash(chars, ISO_8859_1)));
        var tag = engine.deriveKey(chars, ISO_8859_1, salt, 32);
        assertArrayEquals(engine.deriveKey(bytes, salt, 32), tag);
        assertTrue(engine.verifyRaw(chars, ISO_8859_1, salt, tag));
        assertFalse(engine.verifyRaw(chars, salt, tag));
        assertArrayEquals(new char[]{0x00e9, 0, 'a'}, chars);
    }

    @Test
    void countsEncodedBytesAndRejectsUnmappableOrMalformedInput() {
        var engineWithLimit = engine.toBuilder().verificationPolicy(
                VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(2)).build()).build();
        char[] one = {0xe9};
        char[] two = {'a', 'b'};
        char[] malformed = {(char) 0xd800};
        var exact = engineWithLimit.hash(one, UTF_16BE, salt);
        assertTrue(engineWithLimit.verify(one, UTF_16BE, exact));
        var longer = engine.hash(two, UTF_16BE, salt);
        assertFalse(engineWithLimit.verify(two, UTF_16BE, longer));
        var ex = assertThrows(PasswordPolicyException.class, () -> engineWithLimit.hash(two, UTF_16BE, salt));
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, ex.violation());
        assertThrows(MalformedPasswordException.class, () -> engine.hash(one, US_ASCII));
        assertThrows(MalformedPasswordException.class, () -> engine.verify(malformed, UTF_16BE, exact));
    }

    @Test
    void scopedEncodingFlushesStateAndClearsTemporaryBytesEvenOnFailure() {
        var stateful = Charset.forName("ISO-2022-JP");
        String sample = "あ";
        var saved = new AtomicReference<byte[]>();
        PasswordBuffers.withEncoded(sample.toCharArray(), stateful, bytes -> {
            assertArrayEquals(sample.getBytes(stateful), bytes);
            saved.set(bytes);
            return true;
        });
        assertArrayEquals(new byte[saved.get().length], saved.get());
        char[] chars = {'a', 'b'};
        assertThrows(IllegalStateException.class, () -> PasswordBuffers.withEncoded(chars, ISO_8859_1, bytes -> {
            saved.set(bytes);
            throw new IllegalStateException();
        }));
        assertArrayEquals(new byte[2], saved.get());
    }

    @Test
    void wipingHonorsBufferBoundsAndOwnership() {
        byte[] bytes = {1, 2, 3, 4};
        var buffer = ByteBuffer.wrap(bytes).position(1).mark().limit(3);
        PasswordBuffers.wipe(buffer);
        assertEquals(1, buffer.reset().position());
        assertEquals(3, buffer.limit());
        assertArrayEquals(new byte[]{1, 0, 0, 4}, bytes);
        var readOnly = buffer.asReadOnlyBuffer();
        assertThrows(ReadOnlyBufferException.class, () -> PasswordBuffers.wipe(readOnly));
        PasswordBuffers.wipe(bytes);
        assertArrayEquals(new byte[4], bytes);
        char[] chars = {'a', 'b', 'c'};
        var text = CharBuffer.wrap(chars, 1, 1);
        PasswordBuffers.wipe(text);
        assertArrayEquals(new char[]{'a', 0, 'c'}, chars);
        PasswordBuffers.wipe(chars);
        assertArrayEquals(new char[3], chars);
        try (var arena = Arena.ofConfined()) {
            MemorySegment nativeBytes = arena.allocate(4).fill((byte) 7);
            PasswordBuffers.wipe(nativeBytes.asSlice(1, 2));
            assertArrayEquals(new byte[]{7, 0, 0, 7}, nativeBytes.toArray(ValueLayout.JAVA_BYTE));
            PasswordBuffers.wipe(nativeBytes.asByteBuffer());
            assertArrayEquals(new byte[4], nativeBytes.toArray(ValueLayout.JAVA_BYTE));
        }
    }
}
