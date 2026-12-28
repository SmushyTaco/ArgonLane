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

package com.smushytaco.argonlane.bench.engine;

import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.lang.foreign.Arena;
import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/** Compares one whole-block XOR with the word-at-a-time equivalent on identical storage. */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class BlockXorBenchmark {
    private final Arena arena = Arena.ofConfined();
    private @Nullable Argon2Blocks blocks;

    /** Creates a private arena on the JMH worker thread. */
    public BlockXorBenchmark() {}

    /** Initializes synthetic words and checks that both paths produce identical results. */
    @Setup
    public void setup() {
        var state = Argon2Blocks.wrap(arena.allocate(2048, Argon2Blocks.BLOCK_ALIGNMENT));
        blocks = state;
        for (int i = 0; i < Argon2Blocks.WORDS_PER_BLOCK; i++) state.setWord(1, i, i + 7L);
        if (bulk() != 7 || words() != 0) throw new AssertionError("Block mismatch");
    }

    /**
     * Measures individual checked accessor calls.
     * @return the first destination word after the XOR
     */
    @Benchmark
    public long words() {
        var state = requireNonNull(blocks);
        for (int i = 0; i < Argon2Blocks.WORDS_PER_BLOCK; i++)
            state.setWord(0, i, state.getWord(0, i) ^ state.getWord(1, i));
        return state.getWord(0, 0);
    }

    /**
     * Measures the whole-block API with one validation pass.
     * @return the first destination word after the XOR
     */
    @Benchmark
    public long bulk() {
        var state = requireNonNull(blocks);
        state.xorBlock(0, 1);
        return state.getWord(0, 0);
    }

    /** Clears and releases the borrowed storage. */
    @TearDown
    public void close() {
        try (arena) {
            if (blocks != null) blocks.close();
        }
    }
}
