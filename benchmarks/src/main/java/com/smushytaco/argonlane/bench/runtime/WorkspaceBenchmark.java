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

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.BenchmarkParams;

import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/** Compares workspace admission and prefix borrowing. The tiny profile is for measurement only. */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 2, time = 1)
@Measurement(iterations = 4, time = 1)
public class WorkspaceBenchmark {
    private final byte[] password = {1, 2, 3};
    private final byte[] salt = new byte[16];
    private final byte[] output = new byte[32];
    private @Nullable Argon2 engine;
    private @Nullable Argon2Workspace small;
    private @Nullable Argon2Workspace large;
    private @Nullable Argon2Workspace prefix;

    /** Constructs the thread-local measurement state. */
    public WorkspaceBenchmark() {}

    /**
     * Allocates only the storage needed for this trial outside the timed operation.
     * @param trial JMH benchmark identity used to select the storage to allocate
     */
    @Setup
    public void setup(BenchmarkParams trial) {
        var name = trial.getBenchmark();
        var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).workerThreads(1)
                .workspacePooling(name.endsWith(".pooled")).build();
        var task = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).parallelism(1).iterations(1).build();
        engine = task;
        var profile = task.parameters();
        if (name.endsWith(".pooled")) {
            pooled(); // Warm the cache outside the timed operation.
        } else if (name.endsWith(".reserved")) {
            small = runtime.allocateWorkspace(profile);
        } else if (name.endsWith(".exact")) {
            small = Argon2Workspace.allocate(profile);
        } else {
            var owner = Argon2Workspace.allocate(profile.toBuilder().memory(MemorySize.ofKiB(65536)).build());
            large = owner;
            if (name.endsWith(".retained")) prefix = owner.view(profile);
        }
    }

    /** Closes the lease before its owner and releases the runtime. */
    @TearDown
    @SuppressWarnings("EmptyTryBlock")
    public void close() {
        try (var _ = requireNonNull(engine).runtime(); var _ = small; var _ = large; var _ = prefix) {
            // Reverse close order preserves the exclusive lease.
        }
    }

    private byte[] derive(Argon2Workspace space) {
        requireNonNull(engine).deriveKeyInto(password, salt, output, space);
        return output;
    }

    /**
     * Derives using the runtime workspace cache.
     * @return output using a runtime-managed cached workspace charged on admission
     */
    @Benchmark
    public byte[] pooled() {
        requireNonNull(engine).deriveKeyInto(password, salt, output);
        return output;
    }

    /**
     * Derives using a long-lived reservation.
     * @return output using a workspace already charged to this runtime
     */
    @Benchmark
    public byte[] reserved() {
        return derive(requireNonNull(small));
    }

    /**
     * Derives using a dedicated exact-sized workspace.
     * @return result consumed by JMH
     */
    @Benchmark
    public byte[] exact() {
        return derive(requireNonNull(small));
    }

    /**
     * Reuses a single exact-sized prefix across calls.
     * @return result consumed by JMH
     */
    @Benchmark
    public byte[] retained() {
        return derive(requireNonNull(prefix));
    }

    /**
     * Acquires and closes a fresh lease for each operation.
     * @return result consumed by JMH
     */
    @Benchmark
    public byte[] scoped() {
        try (var view = requireNonNull(large).view(requireNonNull(engine).parameters())) {
            return derive(view);
        }
    }
}
