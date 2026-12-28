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

package com.smushytaco.argonlane.internal;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.AssociatedData;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** Exercises native staging with empty, borrowed and owned inputs. */
@NullMarked
@Timeout(30)
class BufferStagingTest {
    /** Exercise the same bounded allocation and sentinel used by ordinary heap destinations. */
    private static Buffers staging(int capacity) {
        return new Buffers(null, MemorySegment.NULL, MemorySegment.NULL, AssociatedData.empty(),
                MemorySegment.ofArray(new byte[capacity - 1]));
    }

    /** All three validators reject an otherwise valid block after its arena closes. */
    @Test
    void closedSegmentsFailEachAccessCheck() {
        MemorySegment block;
        try (var arena = Arena.ofConfined()) {
            block = arena.allocate(Argon2Blocks.BLOCK_BYTES, Argon2Blocks.BLOCK_ALIGNMENT);
            assertAccessibleBlock(block);
        }
        assertInaccessibleBlock(block);
    }

    /** A worker can borrow shared storage while confined storage remains usable by its owner. */
    @Test
    void segmentAccessFollowsTheCallingThread() throws Exception {
        try (var confined = Arena.ofConfined(); var shared = Arena.ofShared();
                var worker = Executors.newSingleThreadExecutor()) {
            var local = confined.allocate(Argon2Blocks.BLOCK_BYTES, Argon2Blocks.BLOCK_ALIGNMENT);
            var common = shared.allocate(Argon2Blocks.BLOCK_BYTES, Argon2Blocks.BLOCK_ALIGNMENT);
            worker.submit(() -> {
                assertInaccessibleBlock(local);
                assertAccessibleBlock(common);
            }).get(5, TimeUnit.SECONDS);
            assertAccessibleBlock(local);
        }
    }

    /** Read-only storage is valid input but cannot serve as a destination or workspace. */
    @Test
    void accessibilityIsIndependentOfWritability() {
        try (var arena = Arena.ofConfined()) {
            var input = arena.allocate(Argon2Blocks.BLOCK_BYTES, Argon2Blocks.BLOCK_ALIGNMENT).asReadOnly();
            assertTrue(Buffers.isAccessible(input));
            Buffers.checkInput(input);
            assertUnwritableBlock(input);
        }
    }

    /** Checks a live block through each independent entry point. */
    private static void assertAccessibleBlock(MemorySegment block) {
        assertTrue(Buffers.isAccessible(block));
        Buffers.checkInput(block);
        Buffers.distinct(block, MemorySegment.NULL, MemorySegment.NULL);
        try (var workspace = Argon2Workspace.wrap(block)) {
            assertEquals(block.byteSize(), workspace.size().toBytes());
        }
    }

    /** Checks that the caller-specific input error survives the shared predicate. */
    private static void assertInaccessibleBlock(MemorySegment block) {
        assertFalse(Buffers.isAccessible(block));
        assertEquals("Invalid buffer", assertThrows(IllegalArgumentException.class,
                () -> Buffers.checkInput(block)).getMessage());
        assertUnwritableBlock(block);
    }

    /** Checks the distinct diagnostics for unusable output and workspace storage. */
    @SuppressWarnings("resource")
    private static void assertUnwritableBlock(MemorySegment block) {
        assertEquals("Destination must be live and writable", assertThrows(IllegalArgumentException.class,
                () -> Buffers.distinct(block, MemorySegment.NULL, MemorySegment.NULL)).getMessage());
        assertEquals("Expected writable aligned native blocks", assertThrows(IllegalArgumentException.class,
                () -> Argon2Workspace.wrap(block)).getMessage());
    }

    @Test
    void emptyInputsShareStorageOnlyWithinTheirCall() {
        var input = MemorySegment.ofArray(new byte[0]);
        MemorySegment address;
        try (var first = staging(128); var second = staging(128)) {
            address = first.stage(input);
            assertNotEquals(0, address.address());
            assertEquals(0, address.byteSize());
            assertSame(address, first.stage(MemorySegment.NULL));
            assertNotEquals(address.address(), first.destination(input).address());
            assertNotEquals(address.address(), second.stage(input).address());
        }
        assertFalse(address.scope().isAlive());
    }

    @Test
    void emptyReuseStillChecksSourceLivenessAndThreadAccess() throws Exception {
        try (var buffers = staging(128); var executor = Executors.newSingleThreadExecutor()) {
            buffers.stage(MemorySegment.NULL);
            MemorySegment scoped;
            try (var arena = Arena.ofConfined()) {
                scoped = arena.allocate(1).asSlice(0, 0);
                assertNotNull(executor.submit(() -> assertThrows(IllegalArgumentException.class,
                        () -> buffers.stage(scoped))).get(5, TimeUnit.SECONDS));
            }
            assertThrows(IllegalArgumentException.class, () -> buffers.stage(scoped));
        }
    }

    /** Cross the small staging block boundary and keep all live copies independent. */
    @ParameterizedTest
    @CsvSource({"0,127", "1,126", "63,64", "64,64", "129,257"})
    void stagingPreservesInputsAndDisjointOutputAcrossSizes(int firstSize, int secondSize) {
        byte[] first = new byte[firstSize];
        byte[] second = new byte[secondSize];
        Arrays.fill(first, (byte) 11);
        Arrays.fill(second, (byte) 22);
        MemorySegment a;
        MemorySegment b;
        MemorySegment dest;
        try (var buffers = staging(firstSize + secondSize + 545)) {
            a = buffers.stage(MemorySegment.ofArray(first));
            var sentinel = buffers.stage(MemorySegment.NULL);
            b = buffers.stage(MemorySegment.ofArray(second));
            dest = buffers.destination(MemorySegment.ofArray(new byte[32]));
            var large = buffers.destination(MemorySegment.ofArray(new byte[512]));
            large.fill((byte) 9);
            dest.fill((byte) 7);
            assertSame(sentinel, buffers.stageData(AssociatedData.empty()));
            assertArrayEquals(first, a.toArray(ValueLayout.JAVA_BYTE));
            assertArrayEquals(second, b.toArray(ValueLayout.JAVA_BYTE));
            assertEquals(9, large.get(ValueLayout.JAVA_BYTE, 0));
            assertEquals(7, dest.get(ValueLayout.JAVA_BYTE, 31));
            assertTrue(dest.asOverlappingSlice(large).isEmpty());
        }
        assertFalse(a.scope().isAlive());
        assertFalse(b.scope().isAlive());
        assertFalse(dest.scope().isAlive());
    }

    /** Neither a small slice nor a large allocation can outlive the owning arena. */
    @Test
    void closedStagingAreaRejectsFurtherWrites() {
        var source = MemorySegment.ofArray(new byte[12]);
        var large = MemorySegment.ofArray(new byte[2048]);
        var buffers = staging(128);
        try (buffers) {
            buffers.stage(source);
        }
        assertThrows(IllegalArgumentException.class, () -> buffers.stage(source));
        assertThrows(IllegalArgumentException.class, () -> buffers.stage(large));
    }

    @Test
    void copiesKeepExactLengthsAndLeaveBorrowedStorageAlone() {
        try (var arena = Arena.ofConfined()) {
            var nativeBytes = arena.allocate(7);
            nativeBytes.fill((byte) 13);
            byte[] bytes = {1, 2, 3, 4};
            MemorySegment copy;
            try (var buffers = staging(128)) {
                var source = MemorySegment.ofArray(bytes).asSlice(1, 2).asReadOnly();
                copy = buffers.stage(source);
                assertArrayEquals(new byte[]{2, 3}, copy.toArray(ValueLayout.JAVA_BYTE));
                assertSame(nativeBytes, buffers.stage(nativeBytes));
                for (int i = 1; i <= 8; i++)
                    assertEquals(i, buffers.destination(MemorySegment.ofArray(new byte[i])).byteSize());
            }
            assertFalse(copy.scope().isAlive());
            assertEquals(13, nativeBytes.get(ValueLayout.JAVA_BYTE, 0));
            assertArrayEquals(new byte[]{1, 2, 3, 4}, bytes);
        }
    }

    /**
     * Checks the pre-optimization tag and boundary words of the explicit fill operation.
     * Only the last byte of nonempty associated data is set, so truncation changes both results.
     */
    @ParameterizedTest
    @CsvSource({
        "false, 0, 2d76c44c668e82f6c7adf75f7a6c4e5c963ec3d742d763d2b44ac666647257d3, fe77f18c39c849af, 3470389499062e83",
        "false,32, 15ed282af917c1d0a6233370e760110f140109a7e038d3ee465009635ea76ca2, 222e7d791375f32e, 4d14be0e6d8dfdcf",
        "true,  0, 55b557d3f4cc90b6ca578c361a811958b33cbab3ff7a80d1edf24fb54337506f, 9c03bb57624bbe0d, 3e37b2e948d215f2",
        "true, 32, dc32c0dac205faf4685f1d46f8c33c49d84398c11840afb893aaaf5d8d1475c4, bee5e88d1923e47b, fe287bad14403cbf"
    })
    void associatedDataPreservesDerivationVerificationAndBlockFill(
            boolean keyed, int length, String tag, String first, String last) {
        byte[] data = new byte[length];
        if (length > 0) data[length - 1] = (byte) 0xff;
        byte[] password = {1, 2, 3};
        byte[] salt = new byte[16];
        try (var runtime = Argon2Runtime.builder().workerThreads(1).workspacePooling(true).build();
             var secret = Secret.copyOf(new byte[]{7, 8, 9})) {
            var builder = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).parallelism(1).iterations(1)
                    .associatedData(AssociatedData.of(data));
            if (keyed) builder.secret(secret);
            var engine = builder.build();
            byte[] expected = HexFormat.of().parseHex(tag);
            assertArrayEquals(expected, engine.deriveKey(password, salt, 32));
            var hash = engine.hashParsed(password, salt);
            assertArrayEquals(expected, hash.tag());
            assertTrue(engine.verify(password, hash.encode()));
            var withoutData = engine.toBuilder().associatedData(AssociatedData.empty()).build();
            assertEquals(length == 0, withoutData.verify(password, hash));
            try (var blocks = Argon2Blocks.allocate(engine.parameters())) {
                engine.lowLevel().fillMemory(password, salt, blocks);
                assertEquals(HexFormat.fromHexDigitsToLong(first), blocks.getWord(0, 0));
                assertEquals(HexFormat.fromHexDigitsToLong(last),
                        blocks.getWord(blocks.blockCount() - 1, Argon2Blocks.WORDS_PER_BLOCK - 1));
            }
        }
    }

    /** Checks shared empty storage and operation-local ownership of nonempty input. */
    @Test
    void associatedDataStagingReusesEmptyInputAndIsolatesCopies() {
        var data = AssociatedData.of(new byte[]{1, 2, 3});
        MemorySegment copy;
        try (var buffers = staging(128)) {
            var empty = buffers.stage(MemorySegment.NULL);
            assertSame(empty, buffers.stageData(AssociatedData.empty()));
            assertSame(empty, buffers.stageData(AssociatedData.of(new byte[0])));
            copy = buffers.stageData(data);
            assertTrue(copy.isNative());
            assertArrayEquals(data.bytes(), copy.toArray(ValueLayout.JAVA_BYTE));
            copy.fill((byte) 0);
            assertArrayEquals(new byte[]{1, 2, 3}, data.bytes());
        }
        assertFalse(copy.scope().isAlive());
    }

    @Test
    void emptyPasswordWorksWithAbsentKeyAndDataAndExplicitMemoryFill() {
        try (var rt = Argon2Runtime.builder().workerThreads(1).build()) {
            var engine = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(64)).parallelism(1).iterations(1).build();
            var salt = new byte[16];
            var input = new byte[0];
            var tag = engine.deriveKey(input, salt, 32);
            assertTrue(engine.verify(input, engine.hashParsed(input, salt)));
            try (var arena = Arena.ofConfined(); var blocks = Argon2Blocks.allocate(engine.parameters())) {
                var out = arena.allocate(32);
                engine.deriveKeyInto(MemorySegment.NULL, MemorySegment.ofArray(salt), out);
                assertArrayEquals(tag, out.toArray(ValueLayout.JAVA_BYTE));
                engine.lowLevel().fillMemory(input, salt, blocks);
                var first = blocks.getWord(0, 0);
                blocks.clear();
                engine.lowLevel().fillMemory(input, salt, blocks);
                assertEquals(first, blocks.getWord(0, 0));
            }
        }
    }
}
