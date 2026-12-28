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

package com.smushytaco.argonlane.bench.runtime;

import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.internal.runtime.WorkspaceCache;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/**
 * Measures the serialized cache operations alone. No hashing or native allocation is timed.
 * Each trial owns its workspaces and uses exact, distinct sizes unless uniform is enabled.
 */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class WorkspaceLookupBenchmark {
    /** Actual idle population, including the ordinary and sustained-load cache limits. */
    @Param({"2", "4", "16", "64", "256"}) public int entries;

    /** Use a single size to measure repeated FIFO hits at the head of the cache. */
    @Param("false") public boolean uniform;

    private @Nullable WorkspaceCache cache;
    private long requested;
    private long[] sizes = new long[0];
    private int cursor;

    /** Creates an uninitialized per-thread fixture. */
    public WorkspaceLookupBenchmark() {}

    /** Populates the cache outside the measured region. */
    @Setup
    @SuppressWarnings({"ConstantValue", "java:S1181"})
    public void setup() {
        var idle = new WorkspaceCache(entries, Long.MAX_VALUE, Argon2Workspace::close);
        cache = idle;
        if (entries < 1) throw new IllegalArgumentException("Positive entry count required");
        sizes = new long[entries];
        cursor = 0;
        try {
            for (int i = 0; i < entries; i++) {
                var parameters = Argon2Parameters.builder().memory(MemorySize.ofKiB(8 + (uniform ? 0 : i * 4L)))
                        .parallelism(1).build();
                var workspace = Argon2Workspace.allocate(parameters);
                requested = workspace.size().toBytes();
                sizes[i] = requested;
                if (!idle.offer(workspace, 0)) {
                    workspace.close();
                    throw new AssertionError("Could not populate workspace cache");
                }
            }
            hit();
        } catch (RuntimeException | Error failure) {
            close();
            throw failure;
        }
    }

    /**
     * Claims and returns the most recently inserted size, or the oldest of equal sizes.
     * @return the actual number of bytes checked out
     */
    @Benchmark
    public long hit() {
        return checkout(requested);
    }

    /**
     * Cycles through a deterministic mix of positions instead of repeatedly selecting the tail.
     * @return the size of the workspace returned to the cache
     */
    @Benchmark
    public long mixed() {
        cursor = cursor * 1664525 + 1013904223;
        int position = (int) ((Integer.toUnsignedLong(cursor) * sizes.length) >>> 32);
        return checkout(sizes[position]);
    }

    /** Checks out and returns an exact match without including allocation in the timing. */
    private long checkout(long bytes) {
        var idle = requireNonNull(cache);
        var space = requireNonNull(idle.claim(bytes, 0));
        if (!idle.offer(space, 0)) throw new AssertionError("Failed to return workspace");
        if (space.size().toBytes() != bytes) throw new AssertionError("Wrong workspace size");
        return space.size().toBytes();
    }

    /**
     * Searches for a size absent from the cache.
     * @return the unchanged idle byte count
     */
    @Benchmark
    public long miss() {
        var idle = requireNonNull(cache);
        try (var space = idle.claim(requested + 4096, 0)) {
            if (space != null) throw new AssertionError("Unexpected hit");
        }
        return idle.bytes();
    }

    /** Releases the entire trial population. */
    @TearDown
    public void close() {
        var idle = cache;
        if (idle == null) return;
        Argon2Workspace space;
        while ((space = idle.takeLast()) != null) space.close();
        cache = null;
    }
}
