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

import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.memory.MemoryUnit;
import com.smushytaco.argonlane.memory.MutableMemorySize;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import java.util.concurrent.TimeUnit;

/** Measures the latency and allocation of size parsing, construction and reassignment. */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(2)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class MemorySizeBenchmark {
    /** Creates a benchmark state for JMH. */
    public MemorySizeBenchmark() {}

    private final MutableMemorySize accumulator = MutableMemorySize.zero();
    @SuppressWarnings({"FieldMayBeFinal", "java:S2933"})
    private String literal = "256 MiB";
    @SuppressWarnings({"FieldMayBeFinal", "java:S2933"})
    private String expression = "(64 MiB + 63 B) * 4";
    @SuppressWarnings({"FieldMayBeFinal", "java:S2933"})
    private long amount = 256L;

    /**
     * Parses a literal into an immutable size.
     * @return an immutable size parsed from a single literal
     */
    @Benchmark
    public MemorySize immutableLiteral() {
        return MemorySize.parse(literal);
    }

    /**
     * Evaluates a compound size expression.
     * @return an immutable size parsed from a compound expression
     */
    @Benchmark
    public MemorySize immutableExpression() {
        return MemorySize.parse(expression);
    }

    /**
     * Copies the immutable result into mutable storage.
     * @return a mutable size created by copying an immutable parse result
     */
    @Benchmark
    public MutableMemorySize copiedExpression() {
        return MemorySize.parse(expression).toMutable();
    }

    /**
     * Constructs an accumulator with an explicit unit.
     * @return a fresh accumulator created with an explicit unit
     */
    @Benchmark
    public MutableMemorySize explicitUnit() {
        return MutableMemorySize.of(amount, MemoryUnit.MEBIBYTES);
    }

    /**
     * Parses a literal directly into mutable storage.
     * @return a new accumulator parsed from a single literal
     */
    @Benchmark
    public MutableMemorySize mutableLiteral() {
        return MutableMemorySize.parse(literal);
    }

    /**
     * Evaluates a compound expression directly into mutable storage.
     * @return a new accumulator parsed directly from the same compound expression
     */
    @Benchmark
    public MutableMemorySize mutableExpression() {
        return MutableMemorySize.parse(expression);
    }

    /**
     * Constructs an accumulator with a binary unit factory.
     * @return a fresh accumulator created with the binary unit factory
     */
    @Benchmark
    public MutableMemorySize unitFactory() {
        return MutableMemorySize.ofMiB(amount);
    }

    /**
     * Updates a reusable accumulator with unit conversion.
     * @return the accumulator reassigned in place with checked unit conversion
     */
    @Benchmark
    public MutableMemorySize reassignUnit() {
        return accumulator.set(amount, MemoryUnit.MEBIBYTES);
    }

    /**
     * Updates a reusable accumulator in bytes.
     * @return the accumulator reassigned in place from a byte count
     */
    @Benchmark
    public MutableMemorySize reassignBytes() {
        return accumulator.setBytes(amount);
    }
}
