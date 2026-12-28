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

package com.smushytaco.argonlane.interop;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.Algorithm;
import com.smushytaco.argonlane.config.AssociatedData;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.VerificationStatus;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.*;

/** Cross-checks raw derivation and retained workspace behavior across the supported bindings. */
@NullMarked
class InteropTest {
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void alternatingSecretAndPlainDerivationsKeepSeparateKeyInputs(boolean pooling) {
        var password = new byte[0];
        var salt = repeated(16, 2);
        var key = repeated(8, 3);
        var context = repeated(12, 4);
        try (var runtime = Argon2Runtime.builder().workspacePooling(pooling).build()) {
            var plain = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64))
                    .associatedData(AssociatedData.of(context)).build();
            var expected = new byte[32];
            var reference = new Argon2BytesGenerator();
            var parameters = new Argon2Parameters.Builder(Algorithm.ARGON2ID.id())
                    .withSalt(salt).withAdditional(context).withMemoryAsKB(64).withIterations(3).withParallelism(4);
            reference.init(parameters.build());
            reference.generateBytes(password, expected);
            assertArrayEquals(expected, plain.deriveKey(password, salt, 32));
            var protectedTag = new byte[32];
            reference.init(parameters.withSecret(key).build());
            reference.generateBytes(password, protectedTag);
            Argon2 protectedEngine;
            try (var pepper = Secret.copyOf(key)) {
                protectedEngine = plain.withSecret(pepper);
                assertArrayEquals(protectedTag, protectedEngine.deriveKey(password, salt, 32));
                assertArrayEquals(expected, plain.deriveKey(password, salt, 32));
            }
            var untouched = repeated(32, 9);
            assertThrows(IllegalStateException.class, () -> protectedEngine.deriveKeyInto(password, salt, untouched));
            assertArrayEquals(repeated(32, 9), untouched);
            assertArrayEquals(expected, plain.deriveKey(password, salt, 32));
        }
    }

    private static byte[] repeated(int n, int v) {
        var bytes = new byte[n];
        Arrays.fill(bytes, (byte) v);
        return bytes;
    }

    @ParameterizedTest
    @EnumSource
    void rfc9106(Algorithm variant) {
        String expected =
                switch (variant) {
                    case ARGON2D ->
                            "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb";
                    case ARGON2I ->
                            "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8";
                    case ARGON2ID ->
                            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659";
                };
        try (var secret = Secret.copyOf(repeated(8, 3))) {
            var engine =
                    Argon2.builder()
                            .algorithm(variant)
                            .memory(MemorySize.ofKiB(32))
                            .associatedData(AssociatedData.of(repeated(12, 4)))
                            .build()
                            .withSecret(secret);
            assertEquals(
                    expected,
                    HexFormat.of()
                            .formatHex(engine.deriveKey(repeated(32, 1), repeated(16, 2), 32)));
        }
    }

    @ParameterizedTest
    @EnumSource
    void interop(Algorithm variant) {
        for (var v : Version.values())
            for (int lanes : new int[] {1, 2, 4}) {
                byte[] pwd = {0, 1, -1, 0, 2}, salt = repeated(16, 9), out = new byte[24];
                var bc = new Argon2BytesGenerator();
                bc.init(
                        new Argon2Parameters.Builder(variant.id())
                                .withSalt(salt)
                                .withMemoryAsKB(259)
                                .withIterations(2)
                                .withParallelism(lanes)
                                .withVersion(v.number())
                                .build());
                bc.generateBytes(pwd, out);
                var engine =
                        Argon2.builder()
                                .memory(MemorySize.ofKiB(259))
                                .iterations(2)
                                .algorithm(variant)
                                .version(v)
                                .parallelism(lanes)
                                .outputLength(24)
                                .build();
                var hash = engine.hashParsed(pwd, salt);
                assertArrayEquals(out, hash.tag());
                assertTrue(engine.verify(pwd, hash.encode()));
                assertFalse(engine.verify(new byte[] {3}, hash));
            }
    }

    @Test
    void buffersAndBlocks() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        byte[] pwd = {1, 2}, salt = repeated(8, 3), output = repeated(40, 5);
        var expected = engine.deriveKey(pwd, salt, 32);
        try (var a = Arena.ofShared()) {
            var memory = a.allocate(65536, Argon2Blocks.BLOCK_ALIGNMENT);
            try (var workspace = Argon2Workspace.wrap(memory)) {
                engine.deriveKeyInto(pwd, salt, output, 4, 32, workspace);
                assertArrayEquals(expected, Arrays.copyOfRange(output, 4, 36));
                assertEquals(5, output[3]);
                assertEquals(5, output[36]);
                assertArrayEquals(new byte[65536], memory.toArray(ValueLayout.JAVA_BYTE));
                var dest = ByteBuffer.allocateDirect(33).position(1);
                engine.deriveKeyInto(ByteBuffer.wrap(pwd), ByteBuffer.wrap(salt), dest, workspace);
                assertEquals(1, dest.position());
                assertEquals(ByteBuffer.wrap(expected), dest);
            }
            try (var blocks = Argon2Blocks.wrap(memory)) {
                engine.lowLevel().fillMemory(pwd, salt, blocks);
                long first = blocks.getWord(0, 0);
                assertNotEquals(0, first);
                blocks.xorBlock(0, 0);
                assertEquals(0, blocks.getWord(0, 0));
                engine.lowLevel().fillMemory(pwd, salt, blocks);
                assertEquals(first, blocks.getWord(0, 0));
            }
            assertArrayEquals(new byte[65536], memory.toArray(ValueLayout.JAVA_BYTE));
        }
    }

    @Test
    void rustCryptoPhcAndKdf() {
        String vector =
                "$argon2d$v=16$m=32,t=2,p=3,keyid=8PDw8A,data=Dw8PDw8P$AAAAAAAAAAA$KnH4gniiaFnDvlA1xev3yovC4cnrrI6tnHOYtmja90o";
        var parsed = PasswordHash.parse(vector);
        var engine = Argon2.of(parsed.parameters());
        var password = "password".toCharArray();
        assertTrue(engine.verify(password, vector));
        assertEquals(vector, engine.hash(password, new byte[8]));
        assertArrayEquals(parsed.tag(), engine.deriveKey(password, new byte[8], 32));
    }

    @Test
    void textAndLimits() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(128)).build();
        char[] input = "λ\0漢🚀".toCharArray();
        var encoded = engine.hash(input);
        assertTrue(engine.verify(input, encoded));
        assertFalse(engine.needsRehash(encoded));
        assertEquals(encoded, PasswordHash.parse(encoded).encode());
        assertEquals(
                VerificationStatus.DISALLOWED,
                engine.verifyDetailed(input, encoded.replace("m=128", "m=4000000000")).status());
        assertFalse(engine.verify(input, encoded.replace("t=3", "t=3,t=3")));
        assertFalse(engine.verify(input, encoded.replace("v=19$", "")));
        assertTrue(
                engine.toBuilder()
                        .memory(MemorySize.ofKiB(256))
                        .build()
                        .verifyAndRehash(input, encoded)
                        .replacement()
                        .isPresent());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void readOnlyInputsMayOverlapButOutputMustBeDisjoint(boolean direct) {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).iterations(1).build();
        var buffer = direct ? ByteBuffer.allocateDirect(64) : ByteBuffer.allocate(64);
        for (int i = 0; i < buffer.capacity(); i++) buffer.put(i, (byte) i);
        var password = buffer.slice(0, 16).asReadOnlyBuffer();
        var salt = buffer.slice(8, 16).asReadOnlyBuffer();
        var all = MemorySegment.ofBuffer(buffer);
        var p = MemorySegment.ofBuffer(password);
        var s = MemorySegment.ofBuffer(salt);
        var expected = engine.deriveKey(p.toArray(ValueLayout.JAVA_BYTE), s.toArray(ValueLayout.JAVA_BYTE), 32);
        var destination = buffer.slice(24, 32);
        engine.deriveKeyInto(password, salt, destination);
        assertEquals(ByteBuffer.wrap(expected), destination);
        try (var workspace = Argon2Workspace.allocate(engine.parameters())) {
            var out = all.asSlice(24, 32);
            out.fill((byte) 0);
            engine.deriveKeyInto(p, s, out, workspace);
            assertArrayEquals(expected, out.toArray(ValueLayout.JAVA_BYTE));
            var before = all.toArray(ValueLayout.JAVA_BYTE);
            for (int offset : new int[] {1, 20}) {
                var alias = buffer.slice(offset, 6);
                var segment = MemorySegment.ofBuffer(alias);
                assertThrows(IllegalArgumentException.class, () -> engine.deriveKeyInto(password, salt, alias));
                assertThrows(IllegalArgumentException.class, () -> engine.deriveKeyInto(p, s, segment, workspace));
                assertArrayEquals(before, all.toArray(ValueLayout.JAVA_BYTE));
            }
        }
    }

    @Test
    void writableWorkspaceMustBeDisjointFromInputsAndOutput() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).iterations(1).build();
        var bytes = engine.parameters().workspaceSize().toBytes();
        try (var arena = Arena.ofConfined()) {
            var all = arena.allocate(bytes + 32, Argon2Blocks.BLOCK_ALIGNMENT);
            var edge = all.asSlice(bytes - 8, 16);
            var input = MemorySegment.ofArray(new byte[16]);
            var out = MemorySegment.ofArray(new byte[32]);
            try (var workspace = Argon2Workspace.wrap(all.asSlice(0, bytes))) {
                edge.fill((byte) 7);
                assertThrows(IllegalArgumentException.class, () -> engine.deriveKeyInto(edge, input, out, workspace));
                assertThrows(IllegalArgumentException.class, () -> engine.deriveKeyInto(input, edge, out, workspace));
                assertThrows(IllegalArgumentException.class, () -> engine.deriveKeyInto(input, input, edge, workspace));
                assertArrayEquals(repeated(16, 7), edge.toArray(ValueLayout.JAVA_BYTE));
            }
        }
    }

    @Test
    @SuppressWarnings("resource")
    void blocksAndWorkspacesEnforceTheSameNativeAlignment() {
        assertEquals(64, Argon2Blocks.BLOCK_ALIGNMENT);
        var parameters = Argon2.builder().memory(MemorySize.ofKiB(64)).build().parameters();
        long size = parameters.workspaceSize().toBytes();
        try (var arena = Arena.ofConfined()) {
            var allocation = arena.allocate(size + Argon2Blocks.BLOCK_ALIGNMENT, Argon2Blocks.BLOCK_ALIGNMENT);
            var memory = allocation.asSlice(0, size);
            try (var workspace = Argon2Workspace.wrap(memory)) {
                assertEquals(parameters.blockCount(), workspace.blockCount());
            }
            try (var blocks = Argon2Blocks.wrap(memory)) {
                assertEquals(parameters.blockCount(), blocks.blockCount());
                blocks.setWord(0, 0, 1);
            }
            assertEquals(0L, memory.get(ValueLayout.JAVA_LONG, 0));
            var misaligned = allocation.asSlice(Long.BYTES, size);
            assertThrows(IllegalArgumentException.class, () -> Argon2Workspace.wrap(misaligned));
            assertThrows(IllegalArgumentException.class, () -> Argon2Blocks.wrap(misaligned));
        }
    }
}
