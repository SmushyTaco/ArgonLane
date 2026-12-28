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

package com.smushytaco.argonlane.jfr;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.exception.PepperProviderException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationDeferralReason;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.report.RejectionReport;
import jdk.jfr.Recording;
import jdk.jfr.consumer.RecordedEvent;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.IOException;
import java.lang.foreign.Arena;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.*;

import static com.smushytaco.argonlane.RuntimeAwait.awaitQueue;
import static com.smushytaco.argonlane.jfr.NativeImageRecording.PREFIX;
import static org.junit.jupiter.api.Assertions.*;

/** Checks opt-in behavior, sensitive data boundaries and both sides of admission. */
@NullMarked
@Timeout(45)
class FlightRecorderTest {
    private static List<RecordedEvent> finish(Recording recording, Path directory) throws IOException {
        var file = directory.resolve("test.jfr");
        recording.stop();
        recording.dump(file);
        return NativeImageRecording.read(file);
    }

    private static List<RecordedEvent> ofType(List<RecordedEvent> events, String type) {
        return events.stream().filter(e -> e.getEventType().getName().equals(PREFIX + type)).toList();
    }

    @Test
    void keyedOperationsReportAdmissionChargeAfterLaneRounding(@TempDir Path directory) throws IOException {
        var keys = new PepperKeyring() {
            @Override public KeyId currentKeyId() { return KeyId.of(new byte[] {1}); }
            @Override public Optional<Secret> open(KeyId id) { return Optional.of(Secret.copyOf(id.bytes())); }
        };
        try (var runtime = Argon2Runtime.builder().workspacePooling(true).build();
                var recording = new Recording()) {
            var engine = Argon2.builder().runtime(runtime).keyring(keys)
                    .memory(MemorySize.ofKiB(67)).parallelism(2).iterations(1).build();
            var password = new byte[] {1};
            recording.enable(PREFIX + "Operation").withoutThreshold();
            recording.start();
            var stored = engine.hash(password);
            assertTrue(engine.verify(password, stored));
            assertFalse(engine.verify(new byte[] {2}, stored));
            var operations = ofType(finish(recording, directory), "Operation");
            assertEquals(3, operations.size());
            long expected = runtime.workspaceCharge(engine.parameters()).toBytes();
            assertTrue(expected > 65536L);
            for (var event : operations) {
                assertEquals(65536L, event.getLong("workspaceBytes"));
                assertEquals(expected, event.getLong("chargedBytes"));
            }
        }
    }

    @Test
    void recordsPrivateScratchTransitions(@TempDir Path directory) throws IOException {
        try (var recording = new Recording()) {
            recording.enable(PREFIX + "Workspace");
            recording.start();
            try (var runtime = Argon2Runtime.builder().workspacePooling(true).workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
                var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(768)).build();
                byte[] password = {1};
                assertTrue(engine.verify(password, engine.hash(password)));
                var unavailable = engine.withKeyring(new PepperKeyring() {
                    @Override public KeyId currentKeyId() { return KeyId.of(new byte[] {1}); }
                    @Override public Optional<Secret> open(KeyId id) { return Optional.empty(); }
                });
                assertThrows(PepperProviderException.class, () -> unavailable.hash(password));
                try (var reservation = runtime.allocateWorkspace(engine.parameters())) {
                    assertFalse(reservation.isClosed());
                }
            }
            var actions = ofType(finish(recording, directory), "Workspace").stream()
                    .map(event -> event.getString("action")).toList();
            assertTrue(actions.containsAll(List.of("CACHE", "HIT", "UNUSED", "EVICT")));
        }
    }

    @Test
    void disabledByDefault(@TempDir Path directory) throws IOException {
        try (var recording = new Recording()) {
            recording.start();
            NativeImageSmoke.main();
            assertTrue(finish(recording, directory).isEmpty());
        }
    }

    @Test
    void independentSettingsRespectDurationThresholds(@TempDir Path directory) throws IOException {
        try (var recording = new Recording()) {
            recording.enable(PREFIX + "Operation").withThreshold(Duration.ofDays(1));
            recording.enable(PREFIX + "Rejection");
            recording.start();
            NativeImageSmoke.main();
            var events = finish(recording, directory);
            assertEquals(1, events.size());
            assertEquals(PREFIX + "Rejection", events.getFirst().getEventType().getName());
            assertEquals("TIMEOUT", events.getFirst().getString("reason"));
        }
    }

    @Test
    void completionIsIndependentOfPasswordMatch(@TempDir Path directory) throws IOException {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).iterations(1).parallelism(1).build();
        var password = new byte[] {1};
        var salt = new byte[16];
        var output = new byte[32];
        try (var recording = new Recording()) {
            recording.enable(PREFIX + "Operation").withoutThreshold();
            recording.enable(PREFIX + "Workspace");
            recording.enable(PREFIX + "Failure");
            recording.start();
            var hash = engine.hash(password, salt);
            assertFalse(engine.verify(new byte[] {2}, hash));
            try (var arena = Arena.ofConfined();
                    var blocks = Argon2Blocks.wrap(arena.allocate(65536, Argon2Blocks.BLOCK_ALIGNMENT))) {
                engine.lowLevel().fillMemory(password, salt, blocks);
            }
            // Closed storage is rejected before admission and emits no operation event.
            var closed = Argon2Workspace.allocate(engine.parameters());
            closed.close();
            assertThrows(IllegalStateException.class,
                    () -> engine.deriveKeyInto(password, salt, output, closed));
            var events = finish(recording, directory);
            var operations = ofType(events, "Operation");
            assertEquals(3, operations.size());
            for (var event : operations) {
                assertEquals(65536, event.getLong("workspaceBytes"));
                assertEquals(event.getBoolean("fillMemory") ? 65536 : 65599, event.getLong("chargedBytes"));
            }
            var workspaces = ofType(events, "Workspace");
            for (var event : workspaces) {
                if ("ALLOCATE".equals(event.getString("action"))) assertEquals(65599, event.getLong("allocationBytes"));
                if ("WRAP".equals(event.getString("action"))) assertEquals(0, event.getLong("allocationBytes"));
            }
            // The wrapped segment is still caller-owned when the wrapper closes.
            assertEquals(1, workspaces.stream().filter(e -> "RELEASE".equals(e.getString("action"))
                    && e.getLong("allocationBytes") == 0).count());
            assertEquals(3, operations.stream().filter(e -> e.getBoolean("success")).count());
            assertEquals(1, operations.stream().filter(e -> e.getBoolean("fillMemory")).count());
            assertTrue(ofType(events, "Failure").isEmpty());
            assertEquals(1, ofType(events, "Workspace").stream()
                    .filter(e -> e.getString("action").equals("WRAP")).count());
        }
    }

    @Test
    void keyringFailuresExposeOnlyClassifications(@TempDir Path directory) throws IOException {
        var engine = Argon2.builder().build().withKeyring(new PepperKeyring() {
            @Override
            public KeyId currentKeyId() {
                throw new IllegalStateException("private provider details");
            }

            @Override
            public Optional<Secret> open(KeyId id) {
                return Optional.empty();
            }
        });
        try (var recording = new Recording()) {
            recording.enable(PREFIX + "Failure");
            recording.start();
            assertThrows(PepperProviderException.class, () -> engine.hash(new byte[] {1}));
            var events = finish(recording, directory);
            assertEquals(1, events.size());
            var failure = events.getFirst();
            assertEquals("KEY_PROVIDER", failure.getString("reason"));
            assertEquals("EXECUTE", failure.getString("stage"));
        }
    }

    @Test
    void closedKeyProducesOneProviderFailureBeforeAdmission(@TempDir Path directory) throws IOException {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).build().withKeyring(new PepperKeyring() {
            @Override public KeyId currentKeyId() { return KeyId.of(new byte[] {1}); }
            @Override public Optional<Secret> open(KeyId id) {
                var key = Secret.copyOf(id.bytes());
                key.close();
                return Optional.of(key);
            }
        });
        try (var recording = new Recording()) {
            recording.enable(PREFIX + "Failure");
            recording.enable(PREFIX + "Operation").withoutThreshold();
            recording.start();
            var result = engine.writeAfterAuthentication(new byte[] {1});
            assertEquals(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE, result.deferralReason().orElseThrow());
            var events = finish(recording, directory);
            assertEquals(1, events.size());
            var failure = events.getFirst();
            assertEquals(PREFIX + "Failure", failure.getEventType().getName());
            assertEquals("KEY_PROVIDER", failure.getString("reason"));
            assertEquals("EXECUTE", failure.getString("stage"));
        }
    }

    @Test
    void queuedAdmissionAndImmediateRejectionAreDistinct(@TempDir Path directory) throws Exception {
        var input = new byte[] {1};
        var salt = new byte[16];
        try (var recording = new Recording();
                var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).workerThreads(1)
                        .maxQueuedOperations(1).admissionTimeout(Duration.ofSeconds(15)).build();
                var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(1008)).iterations(1)
                    .parallelism(1).build();
            recording.enable(PREFIX + "QueueWait").withoutThreshold();
            recording.enable(PREFIX + "Rejection");
            recording.enable(PREFIX + "Failure");
            recording.start();
            Future<byte[]> pending;
            try (var _ = runtime.allocateWorkspace(engine.parameters())) {
                pending = executor.submit(() -> engine.deriveKey(input, salt, 32));
                awaitQueue(runtime, 1, pending);
                assertThrows(ResourceLimitException.class, () -> engine.deriveKey(input, salt, 32));
            }
            assertEquals(32, pending.get(10, TimeUnit.SECONDS).length);
            var events = finish(recording, directory);
            assertEquals(2, events.size());
            var queued = ofType(events, "QueueWait").getFirst();
            assertTrue(queued.getBoolean("admitted"));
            assertEquals(1, queued.getInt("queueDepth"));
            var rejection = ofType(events, "Rejection").getFirst();
            assertEquals("QUEUE_FULL", rejection.getString("reason"));
            assertEquals(Duration.ZERO, rejection.getDuration("queueTime"));
            assertEquals(engine.parameters().workspaceSize().toBytes(), rejection.getLong("workspaceBytes"));
            assertEquals(runtime.workspaceCharge(engine.parameters()).toBytes(), rejection.getLong("chargedBytes"));
        }
    }

    @ParameterizedTest
    @CsvSource({"false,false", "false,true", "true,false", "true,true"})
    @SuppressWarnings({"SynchronizationOnLocalVariableOrMethodParameter", "java:S5961"})
    void interruptedAfterNotificationCannotStartNativeWork(
            boolean virtual, boolean migrate, @TempDir Path directory) throws Exception {
        var input = new byte[] {1};
        var source = Argon2.builder().memory(MemorySize.ofKiB(64)).iterations(1).build();
        var stored = source.hashParsed(input);
        var refusals = new ConcurrentLinkedQueue<RejectionReport>();
        var listener = new Argon2Listener() {
            @Override public void onRejected(RejectionReport report) { refusals.add(report); }
        };
        try (var recording = new Recording();
                var runtime = Argon2Runtime.builder().workerThreads(1).workspaceMemoryBudget(MemorySize.ofMiB(2))
                        .listener(listener).admissionTimeout(Duration.ofSeconds(15)).build()) {
            var target = source.toBuilder().runtime(runtime).memory(MemorySize.ofMiB(1)).build();
            var migration = PasswordMigration.builder().source(source).destination(target).build();
            var task = new FutureTask<>(() -> {
                if (migrate) {
                    var result = migration.verifyAndMigrate(input, stored);
                    assertTrue(result.authenticated());
                    assertEquals(MigrationStatus.DEFERRED, result.status());
                    assertEquals(MigrationDeferralReason.ADMISSION_REJECTED, result.deferralReason().orElseThrow());
                    assertEquals(FailureReason.INTERRUPTED, result.admissionFailure().orElseThrow());
                    assertTrue(result.replacement().isEmpty());
                } else {
                    var salt = new byte[16];
                    var failure = assertThrows(ResourceLimitException.class, () -> target.deriveKey(input, salt, 32));
                    assertEquals(FailureReason.INTERRUPTED, failure.reason());
                }
                return Thread.currentThread().isInterrupted();
            });
            recording.enable(PREFIX + "QueueWait").withoutThreshold();
            recording.enable(PREFIX + "Rejection");
            recording.start();
            try (var held = runtime.allocateWorkspace(target.parameters())) {
                var worker = virtual ? Thread.ofVirtual().start(task) : Thread.ofPlatform().start(task);
                // Notify first, then interrupt while the waiter still cannot reacquire the monitor.
                synchronized (runtime) {
                    long start = System.nanoTime();
                    while (runtime.statistics().queuedOperations() == 0 && !task.isDone()
                            && System.nanoTime() - start < TimeUnit.SECONDS.toNanos(5)) runtime.wait(1);
                    assertEquals(1, runtime.statistics().queuedOperations());
                    held.close();
                    worker.interrupt();
                }
                assertTrue(task.get(5, TimeUnit.SECONDS));
            }
            var events = finish(recording, directory);
            assertEquals(2, events.size());
            assertFalse(ofType(events, "QueueWait").getFirst().getBoolean("admitted"));
            assertEquals("INTERRUPTED", ofType(events, "Rejection").getFirst().getString("reason"));
            assertEquals(1, refusals.size());
            assertEquals(FailureReason.INTERRUPTED, refusals.element().reason());
            var rejected = ofType(events, "Rejection").getFirst();
            assertTrue(refusals.element().queueTime().isPositive());
            assertEquals(refusals.element().queueTime(), rejected.getDuration("queueTime"));
            assertEquals(refusals.element().admissionTime(), rejected.getDuration("admissionTime"));
            var stats = runtime.statistics();
            assertEquals(1, stats.rejectedOperations());
            assertEquals(0, stats.completedOperations());
            assertEquals(0, stats.failedOperations());
            assertEquals(0, stats.queuedOperations());
            assertEquals(0, stats.activeOperations());
            assertEquals(0, stats.chargedMemory().toBytes());
            assertEquals(32, target.deriveKey(input, new byte[16], 32).length);
        }
    }

    @Test
    void impossiblePepperedReadEmitsOneBudgetRejectionBeforeKeyLookup(@TempDir Path directory) throws IOException {
        var id = KeyId.of(new byte[] {1});
        var params = Argon2Parameters.builder().memory(MemorySize.ofMiB(1)).keyId(id).build();
        var stored = PasswordHash.of(params, new byte[16], new byte[32]);
        var rejections = new ArrayList<RejectionReport>();
        var observer = new Argon2Listener() {
            @Override public void onRejected(RejectionReport report) { rejections.add(report); }
        };
        try (var recording = new Recording();
                var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).listener(observer).build()) {
            var reader = Argon2.builder().runtime(runtime).parameters(params).clearKeyId().keyring(new PepperKeyring() {
                @Override public KeyId currentKeyId() { return fail("Unexpected write key selection"); }
                @Override public Optional<Secret> open(KeyId key) { return fail("Unexpected read key lookup"); }
            }).build();
            recording.enable(PREFIX + "Rejection");
            recording.enable(PREFIX + "Operation").withoutThreshold();
            recording.start();
            var password = new char[] {'x'};
            assertThrows(ResourceLimitException.class, () -> reader.verifyDetailed(password, stored));
            var events = finish(recording, directory);
            assertEquals(1, runtime.statistics().rejectedOperations());
            assertEquals(1, rejections.size());
            var report = rejections.getFirst();
            assertEquals(FailureReason.BUDGET_EXCEEDED, report.reason());
            assertEquals(params.workspaceSize(), report.workspaceSize());
            assertEquals(runtime.workspaceCharge(params), report.chargedMemory());
            assertEquals(1, events.size());
            var event = ofType(events, "Rejection").getFirst();
            assertEquals(report.reason().name(), event.getString("reason"));
            assertEquals(report.chargedMemory().toBytes(), event.getLong("chargedBytes"));
            assertEquals(report.workspaceSize().toBytes(), event.getLong("workspaceBytes"));
        }
    }
}
