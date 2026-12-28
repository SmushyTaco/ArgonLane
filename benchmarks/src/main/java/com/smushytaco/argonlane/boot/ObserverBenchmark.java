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

package com.smushytaco.argonlane.boot;

import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import com.smushytaco.argonlane.report.AdmissionFailureReport;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.report.RejectionReport;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.jspecify.annotations.NullMarked;
import org.openjdk.jmh.annotations.*;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

/** Measures Micrometer recording separately from hashing, Spring startup and report creation. */
@NullMarked
@State(Scope.Benchmark)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(2)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class ObserverBenchmark {
    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();
    private final Argon2Listener observer = RuntimeMetrics.observer(registry);
    private final OperationReport completed = new OperationReport(true, MemorySize.ofBytes(1024), MemorySize.ofBytes(1087),
            Duration.ofNanos(20), Duration.ZERO, Duration.ofNanos(200), Duration.ofNanos(15));
    private final OperationReport queued = new OperationReport(false, MemorySize.ofBytes(1024), MemorySize.ofBytes(1087),
            Duration.ofNanos(30), Duration.ofNanos(20), Duration.ofNanos(200), Duration.ofNanos(15));
    private final RejectionReport rejected = new RejectionReport(FailureReason.TIMEOUT, MemorySize.ofBytes(1024), MemorySize.ofBytes(1087),
            Duration.ofNanos(30), Duration.ofNanos(20));
    private final AdmissionFailureReport failure = new AdmissionFailureReport(FailureStage.ALLOCATE,
            FailureReason.OUT_OF_MEMORY, false, MemorySize.ofBytes(1024), MemorySize.ofBytes(1087), Duration.ofNanos(30), Duration.ofNanos(20));

    /** Creates an observer with a dedicated registry. */
    public ObserverBenchmark() {}

    /** Warms each meter and checks the synthetic outcomes before measurement. */
    @Setup
    public void setup() {
        completed();
        queued();
        rejected();
        failure();
        if (registry.get("argonlane.total").tag("success", "true").timer().count() != 1
                || registry.get("argonlane.total").tag("success", "false").timer().count() != 1
                || registry.get("argonlane.rejected").counter().count() != 1
                || registry.get("argonlane.admission.failures").counter().count() != 1)
            throw new AssertionError("Missing benchmark observation");
    }

    /** Records a successful operation with immediate admission. */
    @Benchmark
    public void completed() { observer.onCompleted(completed); }

    /** Records a failed operation that waited for admission. */
    @Benchmark
    public void queued() { observer.onCompleted(queued); }

    /** Records rejection by the admission queue. */
    @Benchmark
    public void rejected() { observer.onRejected(rejected); }

    /** Records an allocation failure. */
    @Benchmark
    public void failure() { observer.onAdmissionFailure(failure); }

    /** Closes the trial registry. */
    @TearDown
    public void close() { registry.close(); }
}
