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
import com.smushytaco.argonlane.memory.MutableMemorySize;
import com.smushytaco.argonlane.report.Statistics;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

/**
 * Compares checked sums of the same precomputed charges. Each invocation of a sum
 * produces one immutable snapshot, so both allocation and timing are per batch.
 */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(2)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class MemoryAmountBenchmark {
    private final MemorySize[] charges = new MemorySize[256];
    private final MutableMemorySize total = MutableMemorySize.zero();
    private final Statistics statistics = new Statistics(0, 0, 0, 0, 0, 0,
            MemorySize.ofMiB(64L), MemorySize.ofBytes(67_108_927L), Duration.ZERO);

    /** Creates a deterministic mix of logical workspace sizes with alignment padding. */
    public MemoryAmountBenchmark() {
        for (int i = 0; i < charges.length; i++) {
            charges[i] = MemorySize.ofMiB(1L + i % 64).plus(MemorySize.ofBytes(63L));
        }
    }

    /**
     * Accumulates with checked primitive arithmetic and wraps the result once.
     * @return the sum of 256 charges
     */
    @Benchmark
    public MemorySize primitiveSum() {
        long bytes = 0;
        for (var charge : charges) bytes = Math.addExact(bytes, charge.toBytes());
        return MemorySize.ofBytes(bytes);
    }

    /**
     * Builds a new immutable sum for each addition.
     * @return the sum of 256 charges
     */
    @Benchmark
    public MemorySize immutableSum() {
        MemorySize sum = MemorySize.ZERO;
        for (var charge : charges) sum = sum.plus(charge);
        return sum;
    }

    /**
     * Reuses a thread-confined accumulator and freezes the final value.
     * @return the sum of 256 charges
     */
    @Benchmark
    public MemorySize mutableSum() {
        total.clear();
        for (var charge : charges) total.add(charge);
        return total.toImmutable();
    }

    /**
     * Reads the stored typed charge from an existing report.
     * @return the report's immutable allocation charge
     */
    @Benchmark
    public MemorySize reportCharge() {
        return statistics.chargedMemory();
    }
}
