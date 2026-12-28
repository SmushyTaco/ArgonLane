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

import com.smushytaco.argonlane.exception.Argon2Exception;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.internal.jfr.Events;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.lowlevel.WorkspaceFixture;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import com.smushytaco.argonlane.report.AdmissionFailureReport;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.report.RejectionReport;
import jdk.jfr.Recording;
import jdk.jfr.consumer.RecordedEvent;
import jdk.jfr.consumer.RecordingFile;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.smushytaco.argonlane.RuntimeAwait.awaitQueue;
import static org.junit.jupiter.api.Assertions.*;

/** Reproduces disposal failures before and after admission without relying on OS lock quotas. */
@NullMarked
@Timeout(45)
class AdmissionFailureTest {
    private static final String PREFIX = "com.smushytaco.argonlane.";
    private final List<AdmissionFailureReport> errors = new ArrayList<>();
    private final List<OperationReport> results = new ArrayList<>();
    private final List<RejectionReport> rejected = new ArrayList<>();
    private final Argon2Exception fault = new Argon2Exception(FailureStage.CLEANUP, FailureReason.MEMORY_LOCK);

    private Argon2Runtime runtime(boolean pooled) {
        var once = new AtomicBoolean(true);
        var settings = Argon2Runtime.builder().workerThreads(1).workspaceMemoryBudget(MemorySize.ofMiB(1))
                .admissionTimeout(Duration.ofSeconds(15)).workspacePooling(pooled)
                .listener(Argon2Listener.combine(new Argon2Listener() {
                    @Override public void onAdmissionFailure(AdmissionFailureReport report) { errors.add(report); }
                    @Override public void onCompleted(OperationReport report) { results.add(report); }
                    @Override public void onRejected(RejectionReport report) { rejected.add(report); }
                }));
        return new Argon2Runtime(settings, workspace -> {
            WorkspaceFixture.closeErased(workspace);
            if (once.getAndSet(false)) throw Events.failure(fault);
        });
    }

    private static Argon2 engine(Argon2Runtime runtime, int memory) {
        return Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(memory)).iterations(1).build();
    }

    private static void derive(Argon2 engine) {
        engine.deriveKey(new byte[]{1}, new byte[16], 32);
    }

    private static void enable(Recording recording) {
        for (var type : List.of("Operation", "Rejection", "Failure"))
            recording.enable(PREFIX + type).withoutThreshold();
        recording.start();
    }

    private static List<RecordedEvent> finish(Recording recording, Path directory) throws Exception {
        recording.stop();
        var file = directory.resolve("disposal.jfr");
        recording.dump(file);
        var events = RecordingFile.readAllEvents(file);
        assertEquals(1, events.stream().filter(e -> e.getEventType().getName().equals(PREFIX + "Failure")).count());
        assertFalse(events.stream().anyMatch(e -> e.getEventType().getName().equals(PREFIX + "Rejection")));
        return events.stream().filter(e -> e.getEventType().getName().equals(PREFIX + "Operation")).toList();
    }

    private void checkAdmission(Argon2Runtime runtime, boolean reservation, boolean queued) {
        assertTrue(rejected.isEmpty());
        assertEquals(1, errors.size());
        var error = errors.getFirst();
        assertEquals(fault.stage(), error.stage());
        assertEquals(fault.reason(), error.reason());
        assertEquals(reservation, error.reservation());
        assertEquals(queued, error.queueTime().isPositive());
        assertTrue(error.admissionTime().compareTo(error.queueTime()) >= 0);
        assertEquals(0, fault.getSuppressed().length);
        var stats = runtime.statistics();
        assertEquals(1, stats.admissionFailures());
        assertEquals(0, stats.rejectedOperations());
        assertEquals(0, stats.failedOperations());
        assertEquals(1, stats.completedOperations());
        assertEquals(1, results.size());
        assertEquals(0, stats.activeOperations());
        assertEquals(0, stats.queuedOperations());
        assertEquals(0, stats.chargedMemory().toBytes());
        derive(engine(runtime, 768));
        assertEquals(2, results.size());
    }

    /** Nested refusals are counted and traced without recursively entering the failing observer. */
    @Test
    void nestedRejectionAndListenerFailurePreserveAdmissionError(@TempDir Path directory) throws Exception {
        var listenerFailure = new IllegalStateException("listener");
        try (var runtime = runtime(true); var recording = new Recording()) {
            derive(engine(runtime, 512));
            var large = engine(runtime, 768);
            enable(recording);
            try (var _ = runtime.addListener(new Argon2Listener() {
                @Override public void onAdmissionFailure(AdmissionFailureReport report) {
                    assertThrows(ResourceLimitException.class, () -> runtime.checkBudget(2L << 20, 2L << 20, true));
                    throw listenerFailure;
                }
            })) {
                assertSame(fault, assertThrows(Argon2Exception.class, () -> derive(large)));
            }
            recording.stop();
            var file = directory.resolve("nested.jfr");
            recording.dump(file);
            var names = RecordingFile.readAllEvents(file).stream().map(e -> e.getEventType().getName())
                    .filter(name -> name.startsWith(PREFIX)).sorted().toList();
            assertEquals(List.of(PREFIX + "Failure", PREFIX + "Rejection"), names);
            assertArrayEquals(new Throwable[]{listenerFailure}, fault.getSuppressed());
            assertEquals(1, errors.size());
            assertTrue(rejected.isEmpty());
            assertEquals(1, runtime.statistics().rejectedOperations());
            assertEquals(1, runtime.statistics().admissionFailures());
            assertEquals(0, runtime.statistics().activeOperations());
            assertTrue(runtime.statistics().chargedMemory().isZero());
            assertThrows(ResourceLimitException.class, () -> runtime.checkBudget(2L << 20, 2L << 20, true));
            assertEquals(1, rejected.size());
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void immediateEvictionFailureIsNotARejection(boolean reservation, @TempDir Path directory) throws Exception {
        try (var runtime = runtime(true); var recording = new Recording()) {
            derive(engine(runtime, 512));
            var large = engine(runtime, 768);
            var parameters = large.parameters();
            enable(recording);
            if (reservation) {
                assertSame(fault, assertThrows(Argon2Exception.class, () -> runtime.allocateWorkspace(parameters)));
            } else {
                assertSame(fault, assertThrows(Argon2Exception.class, () -> derive(large)));
            }
            assertTrue(finish(recording, directory).isEmpty());
            checkAdmission(runtime, reservation, false);
            assertEquals(parameters.workspaceSize(), errors.getFirst().workspaceSize());
            assertEquals(runtime.workspaceCharge(parameters), errors.getFirst().chargedMemory());
        }
    }

    @Test
    void selectedWaiterCanFailEvictionAndRecover() throws Exception {
        try (var runtime = runtime(true); var executor = Executors.newSingleThreadExecutor()) {
            var large = engine(runtime, 896);
            Future<Argon2Exception> pending;
            try (var held = runtime.allocateWorkspace(engine(runtime, 192).parameters())) {
                assertFalse(held.isClosed());
                derive(engine(runtime, 512));
                pending = executor.submit(() -> assertThrows(Argon2Exception.class, () -> derive(large)));
                awaitQueue(runtime, 1, pending);
            }
            assertSame(fault, pending.get(10, TimeUnit.SECONDS));
            checkAdmission(runtime, false, true);
        }
    }

    @Test
    void operationEventIncludesFinalDisposal(@TempDir Path directory) throws Exception {
        try (var runtime = runtime(false); var recording = new Recording()) {
            var engine = engine(runtime, 64);
            enable(recording);
            assertSame(fault, assertThrows(Argon2Exception.class, () -> derive(engine)));
            var operations = finish(recording, directory);
            assertEquals(1, operations.size());
            assertFalse(operations.getFirst().getBoolean("success"));
            assertEquals(1, results.size());
            assertFalse(results.getFirst().success());
            assertTrue(errors.isEmpty());
            assertEquals(0, runtime.statistics().admissionFailures());
            assertEquals(1, runtime.statistics().failedOperations());
        }
    }
}
