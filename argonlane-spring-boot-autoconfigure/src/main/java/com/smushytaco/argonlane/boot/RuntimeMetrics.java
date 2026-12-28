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

import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import com.smushytaco.argonlane.report.AdmissionFailureReport;
import com.smushytaco.argonlane.report.AdmissionReport;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.report.RejectionReport;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Tags;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;

import java.util.EnumMap;
import java.util.Objects;

/** Resolves the registry after all auto-configurations, including later metrics providers. */
final class RuntimeMetrics implements SmartInitializingSingleton, AutoCloseable {
    private final ObjectProvider<MeterRegistry> registries;
    private final Argon2Runtime runtime;
    private @Nullable RuntimeGauges gauges;
    private Argon2Runtime.@Nullable Registration registration;

    RuntimeMetrics(ObjectProvider<MeterRegistry> registries, Argon2Runtime runtime) {
        this.registries = registries;
        this.runtime = runtime;
    }

    @Override
    public void afterSingletonsInstantiated() {
        var registry = registries.getIfAvailable();
        if (registry == null || registration != null) return;
        var owned = new RuntimeGauges(registry, runtime);
        gauges = owned;
        owned.register();
        registration = runtime.addListener(observer(registry));
    }

    /** Initialized on first rejection. Shares only immutable tags, never registry-owned meters. */
    private static final class Rejections {
        private static final EnumMap<FailureReason, Tags> TAGS = new EnumMap<>(FailureReason.class);

        static {
            for (var reason : FailureReason.values()) {
                if (reason.appliesTo(FailureStage.ADMIT)) TAGS.put(reason, Tags.of("reason", reason.name()));
            }
        }
    }

    /** Bounded label pairs, initialized once on the first operational admission failure. */
    private record FailureTags(Tags operation, Tags reservation) {
        private static final EnumMap<FailureStage, EnumMap<FailureReason, FailureTags>> TAGS =
                new EnumMap<>(FailureStage.class);

        static {
            for (var stage : FailureStage.values()) {
                if (stage == FailureStage.ADMIT) continue;
                var byReason = new EnumMap<FailureReason, FailureTags>(FailureReason.class);
                for (var reason : FailureReason.values()) {
                    if (!reason.appliesTo(stage)) continue;
                    var tags = Tags.of("stage", stage.name(), "reason", reason.name());
                    byReason.put(reason, new FailureTags(tags.and("reservation", "false"),
                            tags.and("reservation", "true")));
                }
                TAGS.put(stage, byReason);
            }
        }

        /** Selects the immutable tags for the validated report. */
        static Tags forReport(AdmissionFailureReport report) {
            var reasons = Objects.requireNonNull(TAGS.get(report.stage()));
            var tags = Objects.requireNonNull(reasons.get(report.reason()));
            return report.reservation() ? tags.reservation : tags.operation;
        }
    }

    /** Creates the runtime observer independently of Spring's registry lifecycle. */
    static Argon2Listener observer(MeterRegistry registry) {
        // Keep meter lookup lazy so removing a timer from the registry is respected.
        var succeeded = Tags.of("success", "true");
        var failed = Tags.of("success", "false");
        return new Argon2Listener() {
            private void recordAdmission(AdmissionReport report, String admissionTimer, String queueTimer) {
                registry.timer(admissionTimer, Tags.empty()).record(report.admissionTime());
                if (report.waitedInQueue()) registry.timer(queueTimer, Tags.empty()).record(report.queueTime());
            }

            @Override
            public void onCompleted(OperationReport report) {
                var outcome = report.success() ? succeeded : failed;
                registry.timer("argonlane.duration", outcome).record(report.executionTime());
                registry.timer("argonlane.total", outcome).record(report.totalTime());
                recordAdmission(report, "argonlane.admission", "argonlane.queue");
                registry.timer("argonlane.release").record(report.releaseTime());
            }

            @Override
            public void onAdmissionFailure(AdmissionFailureReport report) {
                registry.counter("argonlane.admission.failures", FailureTags.forReport(report)).increment();
                recordAdmission(report, "argonlane.admission.failed.duration", "argonlane.admission.failed.queue");
            }

            @Override
            public void onRejected(RejectionReport report) {
                recordAdmission(report, "argonlane.rejected.admission", "argonlane.rejected.queue");
                var tags = Objects.requireNonNull(Rejections.TAGS.get(report.reason()));
                registry.counter("argonlane.rejected", tags).increment();
            }
        };
    }

    @Override
    public void close() {
        if (registration != null) registration.close();
        if (gauges != null) gauges.close();
    }
}
