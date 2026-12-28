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

import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.Argon2Exception;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import com.smushytaco.argonlane.report.AdmissionFailureReport;
import com.smushytaco.argonlane.report.AdmissionReport;
import com.smushytaco.argonlane.report.RejectionReport;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

/** Measures initialization, admission and workspace cleanup without running a password hash. */
@NullMarked
@State(Scope.Thread)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class FailureBenchmark {
    private static final Argon2Parameters SMALL = Argon2Parameters.builder()
            .parallelism(1).memory(MemorySize.ofKiB(8)).build();
    private static final Argon2Parameters LARGE = SMALL.toBuilder().memory(MemorySize.ofKiB(16)).build();
    private final Argon2Exception disposal = new Argon2Exception(FailureStage.CLEANUP, FailureReason.MEMORY_LOCK);
    private final IllegalStateException writer = new IllegalStateException("writer");
    private @Nullable AdmissionReport last;
    private final Argon2Runtime quiet = runtime(false);
    private final Argon2Runtime observed = runtime(true);
    // Both allocations fit the budget. The one-entry limit forces eviction on return.
    private final Argon2Runtime returning = new Argon2Runtime(Argon2Runtime.builder().workerThreads(1)
            .workspacePooling(true).workspaceIdleTimeout(Duration.ZERO).maxCachedWorkspaces(1)
            .workspaceMemoryBudget(MemorySize.ofKiB(32)), workspace -> {
                workspace.close();
                // Each primary needs its own suppression list. The secondary can be reused.
                if (workspace.size().equals(SMALL.workspaceSize())) throw new IllegalStateException("eviction");
                throw disposal;
            });
    private final long charge = quiet.workspaceCharge(SMALL).toBytes();

    /** Creates independent worker groups and failure instances per benchmark thread. */
    public FailureBenchmark() {}

    private Argon2Runtime runtime(boolean listen) {
        var settings = Argon2Runtime.builder().workerThreads(1).workspacePooling(true)
                .workspaceIdleTimeout(Duration.ZERO).workspaceMemoryBudget(MemorySize.ofKiB(12));
        if (listen) settings.listener(new Argon2Listener() {
            @Override
            public void onRejected(RejectionReport report) { last = report; }
            @Override
            public void onAdmissionFailure(AdmissionFailureReport report) { last = report; }
        });
        return new Argon2Runtime(settings, workspace -> {
            workspace.close();
            throw disposal;
        });
    }

    /** Verifies both callbacks and the unobserved paths before timing. */
    @Setup
    @SuppressWarnings("ThrowableNotThrown")
    public void verify() {
        rejectionQuiet();
        evictionQuiet();
        if (last != null) throw new AssertionError("Unexpected callback");
        rejectionObserved();
        if (!(last instanceof RejectionReport)) throw new AssertionError("Expected rejection");
        evictionObserved();
        if (!(last instanceof AdmissionFailureReport)) throw new AssertionError("Expected admission failure");
        var suppressed = returnFailures().getSuppressed();
        if (suppressed.length != 1 || suppressed[0] != disposal || !returning.statistics().chargedMemory().isZero())
            throw new AssertionError("Expected two releases in order and a full refund");
    }

    /** Releases all worker groups after the trial. */
    @TearDown
    public void close() {
        try (quiet; observed; returning) {
            if (writer.getSuppressed().length != 0 || disposal.getSuppressed().length != 0)
                throw new AssertionError("Unexpected secondary failure");
        }
    }

    /** Measures successful initialization and release as a control.
     * @return initialized size in bytes
     */
    @Benchmark
    public long secretSuccess() {
        try (var secret = Secret.derive(32, quiet.derivedKeyAccount(), bytes -> bytes.fill((byte) 1))) {
            return secret.length();
        }
    }

    /** Measures release after a writer fails without constructing a new exception.
     * @return original writer failure
     */
    @Benchmark
    public IllegalStateException secretFailure() {
        try (var _ = Secret.derive(32, quiet.derivedKeyAccount(), bytes -> {
            bytes.fill((byte) 1);
            throw writer;
        })) {
            throw new AssertionError("Unexpected success");
        } catch (IllegalStateException failure) {
            if (failure != writer) throw failure;
            return failure;
        }
    }

    private static ResourceLimitException reject(Argon2Runtime runtime) {
        try {
            runtime.checkBudget(16384, 16447, true);
            throw new AssertionError("Expected rejection");
        } catch (ResourceLimitException failure) {
            return failure;
        }
    }

    private static void useWorkspace(Argon2Runtime runtime, Argon2Parameters profile, long charge) {
        runtime.execute(profile.workspaceSize().toBytes(), charge, true, (_, call, _) -> {
            call.derive(profile, scratch -> scratch.fill((byte) 0));
            return Boolean.TRUE;
        });
    }

    private Argon2Exception evict(Argon2Runtime runtime) {
        useWorkspace(runtime, SMALL, charge);
        try {
            runtime.execute(12288, _ -> { throw new AssertionError("Unexpected admission"); });
            throw new AssertionError("Expected eviction failure");
        } catch (Argon2Exception failure) {
            if (failure != disposal) throw failure;
            return failure;
        }
    }

    /**
     * Measures a failed eviction followed by failed disposal of the returning workspace.
     * @return the original eviction failure with the second failure suppressed
     */
    @Benchmark
    public IllegalStateException returnFailures() {
        useWorkspace(returning, SMALL, charge);
        try {
            useWorkspace(returning, LARGE, returning.workspaceCharge(LARGE).toBytes());
            throw new AssertionError("Expected eviction failure on return");
        } catch (IllegalStateException failure) {
            return failure;
        }
    }

    /**
     * Measures budget rejection without a listener.
     * @return the rejection
     */
    @Benchmark
    public ResourceLimitException rejectionQuiet() { return reject(quiet); }

    /**
     * Measures budget rejection with a listener retaining the report.
     * @return the rejection
     */
    @Benchmark
    public ResourceLimitException rejectionObserved() { return reject(observed); }

    /**
     * Evicts one cached workspace during admission without a listener.
     * @return the disposal failure
     */
    @Benchmark
    public Argon2Exception evictionQuiet() { return evict(quiet); }

    /**
     * Evicts one cached workspace during admission with a listener retaining the report.
     * @return the disposal failure
     */
    @Benchmark
    public Argon2Exception evictionObserved() { return evict(observed); }
}
