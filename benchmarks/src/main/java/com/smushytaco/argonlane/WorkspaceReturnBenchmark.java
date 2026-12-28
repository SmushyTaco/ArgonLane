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

package com.smushytaco.argonlane;

import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;

/**
 * Counts timer starts across four real expirations during one outstanding admission.
 * Timings include the intentional idle gaps. Compare timer counts and allocation
 * within this experiment separately from steady derivation throughput.
 */
@NullMarked
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.MILLISECONDS)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 2, time = 1)
@Measurement(iterations = 4, time = 1)
public class WorkspaceReturnBenchmark {
    private static final int RETURNS = 4;

    /** Whether the outstanding admission can eventually return an idle workspace. */
    @Param({"true", "false"})
    public boolean cacheable;

    /** Additional gap after each expiration, in multiples of the one-millisecond timeout. */
    @Param({"0", "4"})
    public int gapMillis;

    /** Counts distinct consecutive timers observed by the disposal callback. */
    @AuxCounters(AuxCounters.Type.EVENTS)
    @State(Scope.Thread)
    @SuppressWarnings("java:S6665")
    public static class Counts {
        /** Number of timer identities seen, counting each change once. */
        public long timers;
        /** Number of completed idle disposals. */
        public long expirations;

        /** Creates per-thread counters reset by JMH between iterations. */
        public Counts() {}
    }

    private final Semaphore disposed = new Semaphore(0);
    private final byte[] password = new byte[20];
    private final byte[] salt = new byte[16];
    private final byte[] result = new byte[32];
    private @Nullable Thread disposer;
    private final Argon2Runtime runtime = new Argon2Runtime(Argon2Runtime.builder()
            .workerThreads(1).maxConcurrentOperations(2).workspacePooling(true)
            .workspaceIdleTimeout(Duration.ofMillis(1)), workspace -> {
        workspace.close();
        disposer = Thread.currentThread();
        disposed.release();
    });
    private final Argon2 engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64))
            .parallelism(1).iterations(1).build();
    private final long bytes = engine.parameters().workspaceSize().toBytes();
    private final long charge = runtime.workspaceChargeBytes(bytes);

    /** Creates a private runtime for each benchmark caller. */
    public WorkspaceReturnBenchmark() {}

    /**
     * Holds an admission while another slot repeatedly returns and expires a workspace.
     * @param counts timer and expiration counts for this measurement interval
     * @return last synthetic derivation for JMH consumption
     */
    @Benchmark
    public byte[] returns(Counts counts) {
        return runtime.execute(bytes, charge, cacheable, (_, _, _) -> {
            Thread previous = null;
            for (int i = 0; i < RETURNS; i++) {
                engine.deriveKeyInto(password, salt, result);
                try {
                    if (!disposed.tryAcquire(5, TimeUnit.SECONDS)) throw new IllegalStateException("Missing expiration");
                } catch (InterruptedException failure) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException(failure);
                }
                var current = Objects.requireNonNull(disposer);
                if (current != previous) counts.timers++;
                previous = current;
                counts.expirations++;
                if (gapMillis > 0) LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(gapMillis));
            }
            return result;
        });
    }

    /** Closes the trial runtime after the final operation. */
    @TearDown
    public void close() {
        runtime.close();
    }
}
