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

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.exception.Argon2Exception;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import com.smushytaco.argonlane.report.AdmissionFailureReport;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.report.RejectionReport;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.Tag;
import io.micrometer.core.instrument.Timer;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/** Checks meter lifetimes, labels, queue timing and failure counters. */
@NullMarked
class MetricsTest {
    private final ApplicationContextRunner runner = BootFixture.contextRunner();

    @Test
    void concurrentOutcomesRespectRemovedMeters() throws Exception {
        var meters = new SimpleMeterRegistry();
        try {
            var observer = RuntimeMetrics.observer(meters);
            assertThat(meters.getMeters()).isEmpty();
            try (var pool = Executors.newFixedThreadPool(4)) {
                var tasks = new ArrayList<Future<?>>();
                for (int i = 0; i < 4; i++) {
                    var report = new OperationReport(i % 2 == 0, MemorySize.ofBytes(1024), MemorySize.ofBytes(1024), Duration.ZERO,
                            Duration.ZERO, Duration.ofMillis(1), Duration.ZERO);
                    tasks.add(pool.submit(() -> {
                        for (int j = 0; j < 100; j++) observer.onCompleted(report);
                    }));
                }
                for (var task : tasks) task.get(10, TimeUnit.SECONDS);
            }
            for (String name : List.of("argonlane.duration", "argonlane.total")) {
                for (String value : List.of("true", "false")) {
                    var timer = meters.get(name).tag("success", value).timer();
                    assertThat(timer.count()).isEqualTo(200);
                    meters.remove(timer);
                }
            }
            observer.onCompleted(new OperationReport(false, MemorySize.ofBytes(1024), MemorySize.ofBytes(1024), Duration.ZERO,
                    Duration.ZERO, Duration.ofMillis(1), Duration.ZERO));
            for (String name : List.of("argonlane.duration", "argonlane.total")) {
                assertThat(meters.get(name).tag("success", "false").timer().count()).isOne();
                assertThat(meters.find(name).tag("success", "true").timer()).isNull();
            }
        } finally {
            meters.close();
        }
    }

    /** A live observer follows replacement meters and retains no state across registries. */
    @Test
    void observerFollowsReplacementTimersAndCounters() {
        var meters = new SimpleMeterRegistry();
        try {
            meters.config().commonTags("instance", "first");
            var observer = RuntimeMetrics.observer(meters);
            var elapsed = Duration.ofSeconds(1, 7);
            var queued = Duration.ofNanos(3);
            var report = new OperationReport(true, MemorySize.ofBytes(1024), MemorySize.ofBytes(1087), elapsed, queued, queued, queued);
            var rejection = new RejectionReport(FailureReason.TIMEOUT, MemorySize.ofBytes(1024), MemorySize.ofBytes(1087), elapsed, queued);
            var failure = new AdmissionFailureReport(FailureStage.ALLOCATE, FailureReason.OUT_OF_MEMORY,
                    false, MemorySize.ofBytes(1024), MemorySize.ofBytes(1087), elapsed, queued);
            observer.onCompleted(report);
            observer.onRejected(rejection);
            observer.onAdmissionFailure(failure);
            var original = List.copyOf(meters.getMeters());
            for (var meter : original) meters.remove(meter);
            assertThat(meters.getMeters()).isEmpty();
            var total = meters.timer("argonlane.total", "success", "true");
            var rejected = meters.counter("argonlane.rejected", "reason", "TIMEOUT");
            var failed = meters.counter("argonlane.admission.failures", "stage", "ALLOCATE",
                    "reason", "OUT_OF_MEMORY", "reservation", "false");
            observer.onCompleted(report);
            observer.onRejected(rejection);
            observer.onAdmissionFailure(failure);
            assertThat(total.totalTime(TimeUnit.NANOSECONDS)).isEqualTo(1_000_000_013L);
            assertThat(rejected.count()).isOne();
            assertThat(failed.count()).isOne();
            assertThat(meters.getMeters()).hasSameSizeAs(original).allSatisfy(meter ->
                    assertThat(meter.getId().getTag("instance")).isEqualTo("first"));
            for (var meter : original) {
                if (meter instanceof Timer timer) assertThat(timer.count()).isOne();
                if (meter instanceof Counter counter) assertThat(counter.count()).isOne();
            }
        } finally {
            meters.close();
        }
    }

    /** Every valid label combination must be independent and registered only when observed. */
    @Test
    void labelsFollowTheReportDomain() {
        var meters = new SimpleMeterRegistry();
        try {
            var observer = RuntimeMetrics.observer(meters);
            assertThat(meters.getMeters()).isEmpty();
            for (var reason : FailureReason.values()) {
                for (var stage : FailureStage.values()) {
                    if (!reason.appliesTo(stage)) continue;
                    if (stage == FailureStage.ADMIT) {
                        observer.onRejected(new RejectionReport(reason, MemorySize.ofBytes(1), MemorySize.ofBytes(1), Duration.ZERO, Duration.ZERO));
                        assertThat(meters.get("argonlane.rejected").tag("reason", reason.name())
                                .counter().count()).isOne();
                        continue;
                    }
                    for (boolean reserved : new boolean[]{true, false}) {
                        observer.onAdmissionFailure(new AdmissionFailureReport(stage, reason, reserved,
                                MemorySize.ofBytes(1), MemorySize.ofBytes(1), Duration.ZERO, Duration.ZERO));
                        assertThat(meters.get("argonlane.admission.failures").tags("reason", reason.name(),
                                "stage", stage.name(), "reservation", Boolean.toString(reserved))
                                .counter().count()).isOne();
                    }
                }
            }
            assertThat(meters.find("argonlane.admission.failed.queue").timer()).isNull();
            assertThat(meters.find("argonlane.rejected.queue").timer()).isNull();
            assertThat(meters.find("argonlane.total").timer()).isNull();
        } finally {
            meters.close();
        }
    }

    /** Admission and wait timers retain distinct names and durations for all three callbacks. */
    @Test
    void commonTimingRecorderKeepsTheOutcomeSpecificMetersSeparate() {
        var meters = new SimpleMeterRegistry();
        try {
            var listener = RuntimeMetrics.observer(meters);
            var size = MemorySize.ofKiB(8);
            listener.onCompleted(new OperationReport(true, size, size, Duration.ofMillis(9),
                    Duration.ofMillis(1), Duration.ZERO, Duration.ZERO));
            listener.onRejected(new RejectionReport(FailureReason.TIMEOUT, size, size,
                    Duration.ofMillis(10), Duration.ofMillis(2)));
            listener.onAdmissionFailure(new AdmissionFailureReport(FailureStage.ALLOCATE,
                    FailureReason.OUT_OF_MEMORY, false, size, size, Duration.ofMillis(11), Duration.ofMillis(3)));
            var unit = TimeUnit.MILLISECONDS;
            assertThat(meters.get("argonlane.admission").timer().totalTime(unit)).isEqualTo(9.0);
            assertThat(meters.get("argonlane.queue").timer().totalTime(unit)).isEqualTo(1.0);
            assertThat(meters.get("argonlane.rejected.admission").timer().totalTime(unit)).isEqualTo(10.0);
            assertThat(meters.get("argonlane.rejected.queue").timer().totalTime(unit)).isEqualTo(2.0);
            assertThat(meters.get("argonlane.admission.failed.duration").timer().totalTime(unit)).isEqualTo(11.0);
            assertThat(meters.get("argonlane.admission.failed.queue").timer().totalTime(unit)).isEqualTo(3.0);
        } finally {
            meters.close();
        }
    }

    @Test
    void totalTimerCountsQueueOnceAndSeparatesOutcomes() {
        var meters = new SimpleMeterRegistry();
        try {
            var listener = RuntimeMetrics.observer(meters);
            for (boolean success : new boolean[]{true, false}) {
                listener.onCompleted(new OperationReport(success, MemorySize.ofBytes(1024), MemorySize.ofBytes(1024), Duration.ofMillis(7),
                        Duration.ofMillis(5), Duration.ofMillis(11), Duration.ofMillis(3)));
                var timer = meters.get("argonlane.total").tag("success", Boolean.toString(success)).timer();
                assertThat(timer.count()).isOne();
                assertThat(timer.totalTime(TimeUnit.MILLISECONDS)).isEqualTo(21);
                assertThat(timer.getId().getTags()).hasSize(1);
                assertThat(meters.get("argonlane.duration").tag("success", Boolean.toString(success))
                        .timer().totalTime(TimeUnit.MILLISECONDS)).isEqualTo(11);
            }
            assertThat(meters.get("argonlane.total").timers()).hasSize(2);
        } finally {
            meters.close();
        }
    }

    @Test
    void operationalErrorsHaveSeparateMetrics() {
        var meters = new SimpleMeterRegistry();
        try {
            var observer = RuntimeMetrics.observer(meters);
            for (boolean reservation : new boolean[]{true, false}) {
                observer.onAdmissionFailure(new AdmissionFailureReport(
                        FailureStage.CLEANUP, FailureReason.MEMORY_LOCK, reservation, MemorySize.ofBytes(1024), MemorySize.ofBytes(1087),
                        Duration.ofMillis(5), reservation ? Duration.ZERO : Duration.ofMillis(3)));
                assertThat(meters.get("argonlane.admission.failures").tags("reason", "MEMORY_LOCK",
                        "stage", "CLEANUP", "reservation", Boolean.toString(reservation)).counter().count()).isOne();
            }
            assertThat(meters.get("argonlane.admission.failed.duration").timer().count()).isEqualTo(2);
            assertThat(meters.get("argonlane.admission.failed.queue").timer().count()).isOne();
            assertThat(meters.find("argonlane.total").timer()).isNull();
            assertThat(meters.find("argonlane.rejected").counter()).isNull();
            assertThat(meters.find("argonlane.admission").timer()).isNull();
        } finally {
            meters.close();
        }
    }

    @Test
    void sharedRegistryRebindsAndKeepsApplicationOwnedGauges() {
        var registry = new SimpleMeterRegistry();
        try {
            var counter = new AtomicInteger(72);
            registry.gauge("argonlane.active", counter);
            for (var size : List.of(64, 128)) {
                try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
                    var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(size)).build();
                    runner.withPropertyValues("argonlane.enabled=true", "argonlane.metrics.enabled=true")
                            .withBean(Argon2.class, () -> engine)
                            .withBean(SimpleMeterRegistry.class, () -> registry, b -> b.setDestroyMethodName(""))
                            .run(_ -> {
                                try (var work = runtime.allocateWorkspace(engine.parameters())) {
                                    assertThat(registry.get("argonlane.memory.bytes").gauge().value())
                                            .isEqualTo((double) work.size().toBytes());
                                }
                                assertThat(registry.get("argonlane.active").gauge().value()).isEqualTo(72.0);
                            });
                    assertThat(registry.find("argonlane.memory.bytes").gauge()).isNull();
                    assertThat(registry.find("argonlane.memory.charged.bytes").gauge()).isNull();
                    assertThat(registry.get("argonlane.active").gauge().value()).isEqualTo(72.0);
                }
            }
        } finally {
            registry.close();
        }
    }

    /** Common tags can make Micrometer return an existing application gauge during registration. */
    @Test
    void commonTagsPreserveApplicationGaugeAcrossContextShutdown() {
        var registry = new SimpleMeterRegistry();
        try {
            registry.config().commonTags("env", "test");
            var application = Gauge.builder("argonlane.active", () -> 51.0).register(registry);
            runner.withPropertyValues("argonlane.enabled=true", "argonlane.metrics.enabled=true")
                    .withBean(SimpleMeterRegistry.class, () -> registry, b -> b.setDestroyMethodName(""))
                    .run(ctx -> {
                        assertThat(ctx).hasNotFailed();
                        assertThat(registry.get("argonlane.active").tag("env", "test").gauge()).isSameAs(application);
                        assertThat(registry.get("argonlane.queued").tag("env", "test").gauge().value()).isZero();
                    });
            var retained = registry.get("argonlane.active").tag("env", "test").gauge();
            assertThat(retained).isSameAs(application);
            assertThat(retained.value()).isEqualTo(51.0);
            assertThat(registry.find("argonlane.queued").gauge()).isNull();
        } finally {
            registry.close();
        }
    }

    @Test
    void gaugesWithTheSameNameAndDifferentTagsCoexist() {
        var registry = new SimpleMeterRegistry();
        try {
            var external = new AtomicInteger(5);
            registry.gauge("argonlane.active", List.of(
                    Tag.of("app", "other")), external);
            runner.withPropertyValues("argonlane.enabled=true", "argonlane.metrics.enabled=true")
                    .withBean(SimpleMeterRegistry.class, () -> registry, b -> b.setDestroyMethodName(""))
                    .run(ctx -> {
                        assertThat(ctx).hasSingleBean(Argon2.class);
                        var gauges = registry.find("argonlane.active").gauges();
                        assertThat(gauges).hasSize(2);
                        assertThat(gauges.stream().filter(g -> g.getId().getTags().isEmpty())
                                .findFirst().orElseThrow().value()).isZero();
                    });
            assertThat(registry.find("argonlane.active").gauges()).hasSize(1);
            assertThat(registry.get("argonlane.active").tag("app", "other").gauge().value()).isEqualTo(5.0);
        } finally {
            registry.close();
        }
    }

    @Test
    @SuppressWarnings("resource")
    void metricsIncludeOperationsTriggeredByAnotherRuntimeListener() {
        runner.withPropertyValues("argonlane.enabled=true", "argonlane.metrics.enabled=true",
                        "argonlane.password-encoder.memory=1MiB")
                .withBean(SimpleMeterRegistry.class, SimpleMeterRegistry::new)
                .run(ctx -> {
                    var destination = ctx.getBean(Argon2.class);
                    var listener = new Argon2Listener() {
                        @Override public void onCompleted(OperationReport report) {
                            destination.hash(new byte[] {1}, new byte[16]);
                        }
                    };
                    try (var source = Argon2Runtime.builder().listener(listener).build()) {
                        Argon2.builder().runtime(source).memory(MemorySize.ofKiB(64)).build()
                                .deriveKey(new byte[] {2}, new byte[16], 16);
                    }
                    assertThat(destination.runtime().statistics().completedOperations()).isEqualTo(1);
                    assertThat(ctx.getBean(SimpleMeterRegistry.class).get("argonlane.duration")
                            .timer().count()).isEqualTo(1);
                });
    }

    @Test
    @SuppressWarnings("resource")
    void refusalMetricsKeepImmediateAndTimedOutWaitsSeparate() {
        for (int capacity : new int[]{0, 1}) {
            runner.withPropertyValues("argonlane.enabled=true", "argonlane.metrics.enabled=true",
                    "argonlane.runtime.workspace-memory-budget=2MiB", "argonlane.password-encoder.memory=1MiB",
                    "argonlane.runtime.admission-timeout=10ms", "argonlane.runtime.max-queued-operations=" + capacity)
                    .withBean(SimpleMeterRegistry.class, SimpleMeterRegistry::new)
                    .run(ctx -> {
                        var engine = ctx.getBean(Argon2.class);
                        var meters = ctx.getBean(SimpleMeterRegistry.class);
                        try (var _ = engine.runtime().allocateWorkspace(engine.parameters())) {
                            assertThatThrownBy(() -> engine.hash(new byte[]{1}))
                                    .isInstanceOf(Argon2Exception.class);
                        }
                        assertThat(meters.get("argonlane.rejected.admission").timer().count()).isOne();
                        assertThat(meters.find("argonlane.queue").timer()).isNull();
                        assertThat(meters.find("argonlane.admission").timer()).isNull();
                        if (capacity == 0) assertThat(meters.find("argonlane.rejected.queue").timer()).isNull();
                        else assertThat(meters.get("argonlane.rejected.queue").timer().count()).isOne();
                    });
        }
    }

    @Test
    @SuppressWarnings("resource")
    void queueGaugeAndTimerTrackOnlyRealWaits() {
        runner.withPropertyValues("argonlane.enabled=true", "argonlane.metrics.enabled=true",
                "argonlane.runtime.workspace-memory-budget=2MiB", "argonlane.password-encoder.memory=1MiB",
                "argonlane.runtime.admission-timeout=10s")
                .withBean(SimpleMeterRegistry.class, SimpleMeterRegistry::new)
                .run(ctx -> {
                    var engine = ctx.getBean(Argon2.class);
                    var meters = ctx.getBean(SimpleMeterRegistry.class);
                    var queued = meters.get("argonlane.queued").gauge();
                    try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
                        Future<String> pending;
                        try (var _ = engine.runtime().allocateWorkspace(engine.parameters())) {
                            pending = executor.submit(() -> engine.hash(new byte[]{1}));
                            await("queued operation gauge").dontCatchUncaughtExceptions()
                                    .pollDelay(Duration.ZERO).pollInterval(Duration.ofMillis(1)).atMost(Duration.ofSeconds(5))
                                    .failFast("Hash completed before it was queued", pending::isDone)
                                    .untilAsserted(() -> assertThat(queued.value()).isOne());
                        }
                        assertThat(pending.get()).isNotBlank();
                        assertThat(queued.value()).isZero();
                        assertThat(meters.get("argonlane.queue").timer().count()).isOne();
                    }
                });
    }
}
