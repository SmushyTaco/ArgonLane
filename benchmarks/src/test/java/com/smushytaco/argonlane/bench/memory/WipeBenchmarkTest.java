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

package com.smushytaco.argonlane.bench.memory;

import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.util.Arrays;
import java.util.Collections;
import java.util.IdentityHashMap;

import static org.junit.jupiter.api.Assertions.*;

/** Checks fixture rotation and the exact ranges compared by the wipe benchmarks. */
@NullMarked
class WipeBenchmarkTest {
    /** Both heap operations reuse one array within each iteration and visit eight before repeating. */
    @Test
    void heapRotationIsPerIteration() {
        var worker = new WipeBenchmark();
        worker.size = 4096;
        var heap = new WipeBenchmark.HeapArrays();
        try {
            heap.allocate(worker);
            var seen = Collections.newSetFromMap(new IdentityHashMap<byte[], Boolean>());
            var rotation = new byte[8][];
            for (int i = 0; i < rotation.length; i++) {
                heap.select();
                var array = worker.heapFill(heap);
                assertEquals(worker.size, array.length);
                assertTrue(seen.add(array));
                rotation[i] = array;
                Arrays.fill(array, (byte) 42);
                assertSame(array, worker.heapWipe(heap));
                assertArrayEquals(new byte[worker.size], array);
            }
            for (var expected : rotation) {
                heap.select();
                assertSame(expected, worker.heapFill(heap));
            }
        } finally {
            worker.close();
        }
    }

    /** The direct and reusable paths must wipe the same bytes and preserve both guards. */
    @ParameterizedTest
    @EnumSource(BufferErasureBenchmark.Kind.class)
    void reusableAndDirectRangesAgree(BufferErasureBenchmark.Kind kind) {
        var worker = new BufferErasureBenchmark();
        worker.kind = kind;
        try {
            worker.setup();
            if (kind == BufferErasureBenchmark.Kind.CHARACTERS) {
                var view = (CharBuffer) worker.wipe();
                var full = view.duplicate().clear();
                for (int i = 0; i < full.capacity(); i++) full.put(i, 'x');
                assertSame(view, worker.reusableSegment());
                assertEquals(4, view.position());
                assertEquals(20, view.limit());
                for (int i = 0; i < full.capacity(); i++)
                    assertEquals(i >= 4 && i < 20 ? (char) 0 : 'x', full.get(i));
                return;
            }
            boolean moving = kind == BufferErasureBenchmark.Kind.MOVING
                    || kind == BufferErasureBenchmark.Kind.MIXED_MOVING;
            boolean mixed = kind == BufferErasureBenchmark.Kind.MIXED
                    || kind == BufferErasureBenchmark.Kind.MIXED_MOVING;
            var views = new ByteBuffer[mixed ? 4 : 1];
            for (int i = 0; i < views.length; i++) views[i] = (ByteBuffer) worker.wipe();
            for (int pass = 1; pass <= 16; pass++) {
                int start = moving ? 4 + pass % 8 : 8;
                for (var view : views) {
                    var full = view.duplicate().clear();
                    for (int i = 0; i < full.capacity(); i++) full.put(i, (byte) 42);
                    assertSame(view, pass <= 8 ? worker.reusableSegment() : worker.wipe());
                    assertEquals(start, view.position());
                    assertEquals(start + 32, view.limit());
                    for (int i = 0; i < full.capacity(); i++)
                        assertEquals(i >= start && i < start + 32 ? 0 : 42, full.get(i));
                }
            }
        } finally {
            worker.close();
        }
    }
}
