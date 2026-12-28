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

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.bench.support.BenchmarkChecks;
import com.smushytaco.argonlane.bench.support.BenchmarkKeyring;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.config.WorkerScheduling;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.password.VerificationStatus;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;

import static java.util.Objects.requireNonNull;

/** Measures end-to-end password operations with and without private scratch reuse. */
@NullMarked
@State(Scope.Benchmark)
@OutputTimeUnit(TimeUnit.MILLISECONDS)
@BenchmarkMode({Mode.AverageTime, Mode.SampleTime, Mode.Throughput})
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class WorkflowBenchmark {
    /** Whether the four clients can reuse erased private allocations. */
    @Param({"false", "true"})
    public boolean pooling;

    /** Native CPU budget, independent of the four encoded Argon2 lanes. */
    @Param({"4", "8"})
    public int workers;

    /** Share the native workers or lease equally sized groups. */
    @Param({"SHARED", "ISOLATED"})
    public WorkerScheduling scheduling = WorkerScheduling.SHARED;

    /** Admission slots. Set to two to measure queued calls at four clients. */
    @Param({"2", "4"})
    public int active;

    @SuppressWarnings({"FieldMayBeFinal", "java:S2933"})
    private String input = "synthetic benchmark input";
    @SuppressWarnings("java:S2068")
    private final char[] password = input.toCharArray();
    private @Nullable Argon2 engine;
    private @Nullable Argon2 keyed;
    private @Nullable Argon2 missing;
    private @Nullable Argon2 delayed;
    private @Nullable ArgonLanePasswordEncoder spring;
    private @Nullable String plainHash;
    private @Nullable String keyedHash;
    private @Nullable String delayedHash;

    /** Creates an uninitialized JMH trial. */
    public WorkflowBenchmark() {}

    /** Prepares independent, valid records outside the timing window. */
    @Setup
    public void setup() {
        var budget = Argon2Runtime.sustainedLoadWorkspaceMemoryBudget(MemoryLock.OFF);
        var rt = Argon2Runtime.builder().workerThreads(workers).workerScheduling(scheduling).maxConcurrentOperations(active)
                .workspaceMemoryBudget(budget).admissionTimeout(Duration.ofSeconds(30))
                .workspacePooling(pooling).maxCachedMemory(budget).maxCachedWorkspaces(4).build();
        engine = Argon2.builder().runtime(rt).memory(MemorySize.ofMiB(64)).iterations(3).parallelism(4).build();
        keyed = engine.withKeyring(new BenchmarkKeyring());
        missing = engine.withKeyring(new PepperKeyring() {
            @Override
            public KeyId currentKeyId() { return KeyId.of(new byte[] {1}); }
            @Override
            public Optional<Secret> open(KeyId requested) { return Optional.empty(); }
        });
        delayed = engine.toBuilder().memory(MemorySize.ofMiB(16)).keyring(new PepperKeyring() {
            @Override
            public KeyId currentKeyId() { return KeyId.of(new byte[] {1}); }
            @Override
            public Optional<Secret> open(KeyId requested) {
                LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(5));
                return Optional.of(Secret.copyOf(new byte[32]));
            }
        }).build();
        delayedHash = delayed.hash(password);
        spring = ArgonLanePasswordEncoder.of(engine);
        plainHash = engine.hash(password);
        keyedHash = keyed.hash(password);
        verify();
        pepperVerify();
        springVerify();
        missingKey();
        smallWithProvider();
    }

    /**
     * Measures a new salted PHC string.
     * @return a new salted PHC string
     */
    @Benchmark
    public String hash() { return requireNonNull(engine).hash(password); }

    /**
     * Measures the core verification result.
     * @return the core verification result
     */
    @Benchmark
    public boolean verify() {
        return BenchmarkChecks.verified(requireNonNull(engine).verify(password, requireNonNull(plainHash)));
    }

    /**
     * Measures the verification result including a fresh in-memory key handle.
     * @return the verification result including a fresh in-memory key handle
     */
    @Benchmark
    public boolean pepperVerify() {
        return BenchmarkChecks.verified(requireNonNull(keyed).verify(password, requireNonNull(keyedHash)));
    }

    /**
     * Measures the Spring Security verification result.
     * @return the Spring Security verification result
     */
    @Benchmark
    public boolean springVerify() {
        return BenchmarkChecks.verified(requireNonNull(spring).matches(input, requireNonNull(plainHash)));
    }

    /**
     * Checks an unavailable key after the trial has warmed the workspace cache.
     * @return whether the key was absent
     */
    @Benchmark
    public boolean missingKey() {
        var result = requireNonNull(missing).verifyDetailed(password, requireNonNull(keyedHash));
        BenchmarkChecks.expect(result, VerificationStatus.UNKNOWN_KEY_ID);
        return true;
    }

    /**
     * Runs three large clients alongside one client with a slower key provider.
     * @return whether the large verification succeeded
     */
    @Benchmark @Group("mixed") @GroupThreads(3)
    public boolean large() { return verify(); }

    /**
     * Simulates a 5 ms provider delay on a smaller 16 MiB verification.
     * @return whether the small verification succeeded
     */
    @Benchmark @Group("mixed") @GroupThreads
    public boolean smallWithProvider() {
        return BenchmarkChecks.verified(requireNonNull(delayed).verify(password, requireNonNull(delayedHash)));
    }

    /** Releases native workers and cached memory. */
    @TearDown
    public void close() { requireNonNull(engine).runtime().close(); }

    /** Isolated budget for reproducible rejection and immediate recovery. */
    @State(Scope.Thread)
    @SuppressWarnings("java:S6665")
    public static class Saturated {
        private @Nullable Argon2 small;

        /** Creates a private state per worker. */
        public Saturated() {}

        /**
         * Creates a runtime with the same pooling policy as the parent trial.
         * @param trial shared JMH settings
         */
        @Setup
        public void setup(WorkflowBenchmark trial) {
            var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).workspacePooling(trial.pooling)
                    .maxQueuedOperations(0).workerThreads(1).maxConcurrentOperations(1)
                    .workerScheduling(trial.scheduling).build();
            small = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(768)).build();
        }

        /** Releases the worker's runtime. */
        @TearDown
        public void close() { requireNonNull(small).runtime().close(); }
    }

    /**
     * Exercises a full budget with zero queue capacity, then verifies recovery.
     * @param state thread-local budget
     * @return a successful hash after releasing the reservation
     */
    @Benchmark
    @SuppressWarnings("resource")
    public String rejectAndRecover(Saturated state) {
        var small = requireNonNull(state.small);
        try (var held = small.runtime().allocateWorkspace(small.parameters())) {
            if (held.size().toBytes() == 0) throw new AssertionError();
            try {
                small.hash(password);
                throw new AssertionError("Expected saturation");
            } catch (ResourceLimitException expected) {
                if (expected.reason() != FailureReason.QUEUE_FULL)
                    throw expected;
            }
        }
        return small.hash(password);
    }
}
