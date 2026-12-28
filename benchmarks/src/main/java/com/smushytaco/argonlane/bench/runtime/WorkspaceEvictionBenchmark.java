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

import java.util.ArrayList;
import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/** Isolates eviction bookkeeping. The fixture recycles synthetic scratch after each batch. */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class WorkspaceEvictionBenchmark {
    /** Includes ordinary, sustained, promotion threshold and unusually large caches. */
    @Param({"2", "4", "32", "256", "1024", "4096"}) public int entries;

    private final ArrayList<Argon2Workspace> owned = new ArrayList<>();
    private @Nullable WorkspaceCache cache;
    private long charge;

    /** Creates one private fixture per client thread. */
    public WorkspaceEvictionBenchmark() {}

    /** Fills the cache and triggers indexing when eligible, outside the timed region. */
    @Setup
    @SuppressWarnings({"ConstantValue", "resource", "java:S1181"})
    public void setup() {
        if (entries < 2) throw new IllegalArgumentException("At least two entries required");
        var p = Argon2Parameters.builder().parallelism(1).memory(MemorySize.ofKiB(8)).build();
        var idle = new WorkspaceCache(entries, Long.MAX_VALUE, this::recycle);
        cache = idle;
        try {
            owned.ensureCapacity(entries);
            for (int i = 0; i < entries; i++) {
                var space = Argon2Workspace.allocate(p);
                owned.add(space);
                recycle(space);
            }
            charge = owned.getFirst().allocationSize().toBytes();
            if (idle.claim(16384, 0) != null) throw new AssertionError("Expected a miss");
            single();
            two();
        } catch (RuntimeException | Error failure) {
            close();
            throw failure;
        }
    }

    /** Simulates disposal without timing any native deallocation or fresh allocation. */
    private void recycle(Argon2Workspace space) {
        if (!requireNonNull(cache).offer(space, 0)) throw new AssertionError("Cache full");
    }

    /** Evicts for slot pressure alone.
     * @return charge of the detached workspace in bytes
     */
    @Benchmark
    public long single() {
        var idle = requireNonNull(cache);
        return complete(idle, requireNonNull(idle.detach(Long.MAX_VALUE, 0, 0, true)), charge);
    }

    /** Exercises the multi-victim path under byte pressure.
     * @return charge of both detached workspaces in bytes
     */
    @Benchmark
    public long two() {
        var idle = requireNonNull(cache);
        long expected = 2 * charge;
        return complete(idle, requireNonNull(idle.detach(idle.charge() - expected, 0, 0, false)), expected);
    }

    /** Recycles the entire batch and checks that cache accounting returned to the starting state. */
    private long complete(WorkspaceCache idle, WorkspaceCache.Eviction batch, long expected) {
        batch.disposeAll();
        if (batch.charge() != expected || idle.charge() != entries * charge)
            throw new AssertionError("Eviction accounting mismatch");
        return batch.charge();
    }

    /** Releases all native storage owned by this trial. */
    @TearDown
    public void close() {
        owned.forEach(Argon2Workspace::close);
        owned.clear();
        cache = null;
    }
}
