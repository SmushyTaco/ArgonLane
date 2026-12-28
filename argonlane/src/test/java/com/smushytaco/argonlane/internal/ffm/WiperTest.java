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

package com.smushytaco.argonlane.internal.ffm;

import com.smushytaco.argonlane.password.PasswordBuffers;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandles;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.concurrent.Executors;

import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static org.junit.jupiter.api.Assertions.*;

/** Exercises the actual bridge independently of the fallback and the caller-facing range checks. */
@NullMarked
class WiperTest {
    @Test
    void verifiedDowncallErasesOnlyTheUnalignedRange() throws Throwable {
        try (var arena = Arena.ofConfined()) {
            var memory = arena.allocate(4099).fill((byte) 19);
            var slice = memory.asSlice(1, 4097);
            var zeroize = Native.get().zeroizer();
            assertEquals(0, (int) zeroize.invokeExact(slice, slice.byteSize()));
            assertEquals(19, memory.get(JAVA_BYTE, 0));
            assertEquals(19, memory.get(JAVA_BYTE, 4098));
            assertArrayEquals(new byte[4097], slice.toArray(JAVA_BYTE));
            assertEquals(0, (int) zeroize.invokeExact(MemorySegment.NULL, 0L));
            assertNotEquals(0, (int) zeroize.invokeExact(MemorySegment.NULL, 1L));
        }
    }

    @Test
    void detachedFallbackAndExplicitCleanupEraseBeforeUnlock() throws Throwable {
        try (var arena = Arena.ofShared()) {
            var memory = arena.allocate(129);
            for (boolean detached : new boolean[]{false, true}) {
                memory.fill((byte) 31);
                if (detached) Wiper.detached(memory).invokeExact();
                else PasswordBuffers.wipe(memory);
                assertArrayEquals(new byte[129], memory.toArray(JAVA_BYTE));
            }
            var rejected = MethodHandles.dropArguments(MethodHandles.constant(int.class, 1),
                    0, MemorySegment.class, long.class);
            var failed = MethodHandles.dropArguments(MethodHandles.throwException(int.class, LinkageError.class)
                    .bindTo(new LinkageError()), 0, MemorySegment.class, long.class);
            for (var handle : Arrays.asList(null, rejected, failed)) {
                memory.fill((byte) 13);
                var order = new StringBuilder();
                AllocationCleanup.cleanDirect(() -> Wiper.erase(memory, handle), () -> {
                    assertArrayEquals(new byte[129], memory.toArray(JAVA_BYTE));
                    order.append('U');
                }, () -> order.append('C'), () -> order.append('R'));
                assertEquals("UCR", order.toString());
            }
        }
    }

    @Test
    void rejectsReadOnlyClosedAndWrongThreadAccess() throws Exception {
        MemorySegment memory;
        try (var arena = Arena.ofConfined()) {
            memory = arena.allocate(4).fill((byte) 7);
            var readOnly = memory.asReadOnly();
            assertThrows(IllegalArgumentException.class, () -> PasswordBuffers.wipe(readOnly));
            try (var threads = Executors.newVirtualThreadPerTaskExecutor()) {
                threads.submit(() -> assertThrows(WrongThreadException.class, () -> PasswordBuffers.wipe(memory))).get();
            }
            PasswordBuffers.wipe(memory.asSlice(2, 0));
            assertArrayEquals(new byte[]{7, 7, 7, 7}, memory.toArray(JAVA_BYTE));
        }
        assertThrows(IllegalStateException.class, () -> PasswordBuffers.wipe(memory));
    }

    /** The shared function must use the current view's offset, bounds and lifetime on every call. */
    @Test
    void directSlicesRetainIndependentBoundsAndScopes() {
        try (var shared = Arena.ofShared()) {
            var survivor = shared.allocate(8).asByteBuffer();
            ByteBuffer expired;
            try (var confined = Arena.ofConfined()) {
                expired = confined.allocate(8).asByteBuffer();
                for (var buffer : new ByteBuffer[]{expired, survivor, ByteBuffer.allocateDirect(8)}) {
                    buffer.putLong(0, -1L);
                    var slice = buffer.slice(2, 5).position(1).mark().limit(4);
                    PasswordBuffers.wipe(slice);
                    assertEquals(1, slice.reset().position());
                    assertEquals(4, slice.limit());
                    assertEquals(0xFFFFFF000000FFFFL, buffer.getLong(0));
                }
            }
            assertThrows(IllegalStateException.class, () -> PasswordBuffers.wipe(expired));
            PasswordBuffers.wipe(survivor);
            assertEquals(0L, survivor.getLong(0));
        }
    }

    @Test
    void directCharacterViewPreservesMarkAndSurroundingCharacters() {
        var text = ByteBuffer.allocateDirect(8).asCharBuffer();
        text.put("abcd").position(1).mark().limit(3);
        PasswordBuffers.wipe(text);
        assertEquals(1, text.reset().position());
        assertEquals(3, text.limit());
        assertEquals("a\0\0d", text.clear().toString());
    }

    @Test
    void heapAndMappedRangesKeepTheirOriginalBounds(@TempDir Path directory) throws Exception {
        try (var file = FileChannel.open(directory.resolve("sample"), StandardOpenOption.CREATE_NEW,
                StandardOpenOption.READ, StandardOpenOption.WRITE);
                var arena = Arena.ofConfined()) {
            var mapped = file.map(FileChannel.MapMode.READ_WRITE, 0, 4, arena);
            for (var memory : new MemorySegment[]{mapped, MemorySegment.ofArray(new byte[4])}) {
                memory.fill((byte) 7);
                PasswordBuffers.wipe(memory.asSlice(1, 2));
                assertArrayEquals(new byte[]{7, 0, 0, 7}, memory.toArray(JAVA_BYTE));
            }
        }
    }
}
