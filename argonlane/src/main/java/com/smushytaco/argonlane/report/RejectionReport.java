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

package com.smushytaco.argonlane.report;

import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;

import java.time.Duration;
import java.util.Objects;

/**
 * Refusal to admit a request.
 *
 * @param reason admission failure
 * @param workspaceSize requested logical block bytes, zero for key selection
 * @param chargedMemory additional budget requested, zero for an existing reservation or key selection
 * @param admissionTime elapsed admission time, including any queue wait
 * @param queueTime time spent enqueued before refusal, zero if never enqueued
 */
public record RejectionReport(FailureReason reason, MemorySize workspaceSize, MemorySize chargedMemory,
        Duration admissionTime, Duration queueTime) implements AdmissionReport {
    /** Requires a rejection reason and a nonnegative wait. */
    public RejectionReport {
        Objects.requireNonNull(chargedMemory);
        Objects.requireNonNull(workspaceSize);
        if (!reason.appliesTo(FailureStage.ADMIT)) throw new IllegalArgumentException("Invalid rejection");
        if (ReportValidator.invalidCharge(workspaceSize, chargedMemory)
                || ReportValidator.invalidTimes(admissionTime, queueTime)
                || (!queueTime.isZero() && reason != FailureReason.TIMEOUT && reason != FailureReason.INTERRUPTED))
            throw new IllegalArgumentException("Invalid rejection measurement");
    }
}
