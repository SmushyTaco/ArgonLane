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
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.MemoryLockResult;
import com.smushytaco.argonlane.platform.NativeDiagnostics;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import java.util.concurrent.TimeUnit;

/** Measures block lock state reads separately from probes that call the operating system. */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class MemoryLockBenchmark {
    private static final Argon2Parameters PROFILE = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).build();
    private final Argon2Runtime runtime = Argon2Runtime.builder().build();

    /** Creates a runtime outside the timed methods. */
    public MemoryLockBenchmark() {}

    /** Keeps live block allocations out of the OS probe benchmarks. */
    @State(Scope.Thread)
    @SuppressWarnings("java:S6665")
    public static class Blocks {
        private final Argon2Blocks closed = Argon2Blocks.allocate(PROFILE, MemoryLock.BEST_EFFORT);
        private final Argon2Blocks open;

        /** Prepares both lifecycle states without holding two locks at once. */
        public Blocks() {
            closed.close();
            open = Argon2Blocks.allocate(PROFILE, MemoryLock.BEST_EFFORT);
        }

        /** Releases the live blocks after the trial. */
        @TearDown
        public void close() {
            open.close();
        }
    }

    /**
     * Reads the current lock state of a live allocation.
     * @param blocks per-thread block storage
     * @return whether the OS granted the lock
     */
    @Benchmark
    public boolean openBlocks(Blocks blocks) {
        return blocks.open.isLocked();
    }

    /**
     * Reads the lock state after release.
     * @param blocks per-thread block storage
     * @return false regardless of the original lock outcome
     */
    @Benchmark
    public boolean closedBlocks(Blocks blocks) {
        return blocks.closed.isLocked();
    }

    /**
     * Measures the isolated single-page probe and diagnostic snapshot.
     * @return the native capabilities
     */
    @Benchmark
    public NativeDiagnostics diagnostics() {
        return Argon2Runtime.diagnostics();
    }

    /**
     * Measures admission, probing and release of a 64 KiB workspace.
     * @return the lock or unlock outcome
     */
    @Benchmark
    public MemoryLockResult workspaceProbe() {
        return runtime.probeMemoryLock(PROFILE);
    }

    /** Releases the runtime after the trial. */
    @TearDown
    public void close() {
        runtime.close();
    }
}
