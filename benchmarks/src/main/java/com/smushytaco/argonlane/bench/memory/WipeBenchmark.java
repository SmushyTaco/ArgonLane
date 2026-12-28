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

import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.password.PasswordBuffers;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

/**
 * Compares in-place wipes on reusable, thread-private buffers. The Java fill
 * controls operate on the same storage layouts as their library counterparts.
 */
@NullMarked
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class WipeBenchmark {
    /** Byte count for short inputs, packed staging, pages and large buffers. */
    @Param({"32", "128", "4096", "65536", "1048576"})
    public int size;

    private final Arena arena = Arena.ofConfined();
    private MemorySegment memory = MemorySegment.NULL;
    private ByteBuffer buffer = ByteBuffer.allocate(0);

    /** Constructs an independent benchmark worker. */
    public WipeBenchmark() {}

    /** Allocates once and primes the native erasure path outside timing. */
    @Setup
    public void setup() {
        if (!Argon2Runtime.diagnostics().available()) throw new IllegalStateException("Native bridge required");
        memory = arena.allocate(size, 64);
        buffer = memory.asByteBuffer();
        PasswordBuffers.wipe(memory);
    }

    /** Measures a Java fill on the native segment.
     * @return the cleared range
     */
    @Benchmark
    public MemorySegment nativeFill() {
        return memory.fill((byte) 0);
    }

    /** Measures the public native segment path.
     * @return the cleared range
     */
    @Benchmark
    public MemorySegment nativeWipe() {
        PasswordBuffers.wipe(memory);
        return memory;
    }

    /** Measures view construction and erasure on a direct buffer.
     * @return the cleared buffer
     */
    @Benchmark
    public ByteBuffer directWipe() {
        PasswordBuffers.wipe(buffer);
        return buffer;
    }

    /** Rotates heap storage between iterations without adding work to the timed operations. */
    @State(Scope.Thread)
    @SuppressWarnings("java:S6665")
    public static class HeapArrays {
        private static final int COUNT = 8;
        private final byte[][] arrays = new byte[COUNT][];
        // Keep small intervening allocations live to vary placement even for page-sized arrays.
        @SuppressWarnings("MismatchedReadAndWriteOfArray")
        private final byte[][] padding = new byte[COUNT][];
        private byte[] active = new byte[0];
        private int next;

        /** Creates an independent rotation for one worker. */
        public HeapArrays() {}

        /**
         * Allocates the complete rotation once per trial.
         * @param worker benchmark providing the requested byte count
         */
        @Setup(Level.Trial)
        public void allocate(WipeBenchmark worker) {
            for (int i = 0; i < COUNT; i++) {
                arrays[i] = new byte[worker.size];
                padding[i] = new byte[8];
            }
            next = 0;
        }

        /** Selects the same array for every invocation in this iteration. */
        @Setup(Level.Iteration)
        public void select() {
            active = arrays[next];
            next = (next + 1) % COUNT;
        }
    }

    /** Measures the plain array control.
     * @param heap this worker's rotating arrays
     * @return the cleared array
     */
    @Benchmark
    @Measurement(iterations = HeapArrays.COUNT, time = 1)
    public byte[] heapFill(HeapArrays heap) {
        Arrays.fill(heap.active, (byte) 0);
        return heap.active;
    }

    /** Measures the public array path.
     * @param heap this worker's rotating arrays
     * @return the cleared array
     */
    @Benchmark
    @Measurement(iterations = HeapArrays.COUNT, time = 1)
    public byte[] heapWipe(HeapArrays heap) {
        PasswordBuffers.wipe(heap.active);
        return heap.active;
    }

    /** Releases the native range after all measurements. */
    @TearDown
    public void close() {
        arena.close();
    }
}
