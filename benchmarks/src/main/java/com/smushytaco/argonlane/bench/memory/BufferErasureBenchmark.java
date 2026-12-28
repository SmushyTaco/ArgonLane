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
import java.nio.Buffer;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.util.concurrent.TimeUnit;

/**
 * Compares 32-byte direct buffer wipes across storage types at the same call site.
 * Each worker owns its buffers, including when the underlying arena supports sharing.
 */
@NullMarked
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class BufferErasureBenchmark {
    /** Source of the direct view to erase. */
    @SuppressWarnings("java:S6665")
    public enum Kind {
        /** A confined arena. */
        CONFINED,
        /** A shared arena. */
        SHARED,
        /** An ordinary direct byte buffer. */
        DIRECT,
        /** Two arena views alternating with a direct buffer and its slice. */
        MIXED,
        /** The same four origins with changing positions and limits. */
        MIXED_MOVING,
        /** A direct byte buffer whose position and limit move together. */
        MOVING,
        /** Sixteen characters in a direct character view. */
        CHARACTERS
    }

    /** Storage and range selection for this trial. */
    @Param
    public Kind kind = Kind.CONFINED;

    private final Arena confined = Arena.ofConfined();
    private final Arena shared = Arena.ofShared();
    private ByteBuffer[] views = new ByteBuffer[0];
    private CharBuffer characters = CharBuffer.allocate(0);
    private MemorySegment[] storage = new MemorySegment[0];
    private boolean moving;
    private int sequence;

    /** Creates a worker with independent cursor and storage. */
    public BufferErasureBenchmark() {}

    /** Prepares fixed views and loads the verified bridge before measurement. */
    @Setup
    public void setup() {
        if (!Argon2Runtime.diagnostics().available()) throw new IllegalStateException("Native bridge required");
        var local = confined.allocate(64).asByteBuffer();
        var common = shared.allocate(64).asByteBuffer();
        var direct = ByteBuffer.allocateDirect(64);
        characters = direct.asCharBuffer().position(4).limit(20);
        views = switch (kind) {
            case CONFINED -> new ByteBuffer[]{local};
            case SHARED -> new ByteBuffer[]{common};
            case DIRECT, MOVING, CHARACTERS -> new ByteBuffer[]{direct};
            case MIXED, MIXED_MOVING -> new ByteBuffer[]{direct, common, direct.slice(), local};
        };
        moving = kind == Kind.MOVING || kind == Kind.MIXED_MOVING;
        storage = new MemorySegment[views.length];
        for (int i = 0; i < views.length; i++) {
            var buffer = views[i];
            if (!moving) buffer.position(8).limit(40);
            storage[i] = MemorySegment.ofBuffer(kind == Kind.CHARACTERS ? characters : buffer);
        }
        sequence = 0;
    }

    /**
     * Wipes only the remaining range, including view conversion and any cursor changes.
     * @return the cleared view for JMH consumption
     */
    @Benchmark
    public Buffer wipe() {
        if (kind == Kind.CHARACTERS) {
            PasswordBuffers.wipe(characters);
            return characters;
        }
        var buffer = views[nextView()];
        PasswordBuffers.wipe(buffer);
        return buffer;
    }

    /**
     * Reuses an exact segment for a fixed range or slices a full view for moving byte ranges.
     * @return the same buffer as the corresponding direct wipe
     */
    @Benchmark
    public Buffer reusableSegment() {
        if (kind == Kind.CHARACTERS) {
            PasswordBuffers.wipe(storage[0]);
            return characters;
        }
        int slot = nextView();
        var buffer = views[slot];
        var segment = storage[slot];
        PasswordBuffers.wipe(moving ? segment.asSlice(buffer.position(), buffer.remaining()) : segment);
        return buffer;
    }

    /** Moves the range once per full pass so every origin sees every offset. */
    private int nextView() {
        int index = sequence++;
        int slot = index & (views.length - 1);
        if (moving) {
            int pass = views.length == 1 ? index : index >>> 2;
            int offset = 4 + (pass & 7);
            views[slot].position(offset).limit(offset + 32);
        }
        return slot;
    }

    /** Releases both trial arenas after the worker has finished. */
    @TearDown
    public void close() {
        try (confined; shared) {
            storage = new MemorySegment[0];
            views = new ByteBuffer[0];
            characters = CharBuffer.allocate(0);
        }
    }
}
