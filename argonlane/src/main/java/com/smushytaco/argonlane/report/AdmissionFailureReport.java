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
 * Operational error before a computation or explicit storage reservation was admitted.
 * Includes cleanup of cached storage needed to satisfy the request. Capacity refusals
 * and interrupted or timed-out waits are reported separately by {@link RejectionReport}.
 *
 * @param stage stage of the underlying error, such as cleanup
 * @param reason nonsecret failure classification for that stage
 * @param reservation true for explicit workspace and block reservations
 * @param workspaceSize requested logical workspace size
 * @param chargedMemory requested additional budget including any alignment padding
 * @param admissionTime time spent attempting admission, including any queue wait
 * @param queueTime time spent waiting for selection, zero for immediate requests
 */
public record AdmissionFailureReport(
        FailureStage stage, FailureReason reason, boolean reservation,
        MemorySize workspaceSize, MemorySize chargedMemory, Duration admissionTime, Duration queueTime) implements AdmissionReport {
    /** Checks the failure classification, requested charge and timing invariants. */
    public AdmissionFailureReport {
        Objects.requireNonNull(chargedMemory);
        Objects.requireNonNull(workspaceSize);
        if (stage == FailureStage.ADMIT || !reason.appliesTo(stage))
            throw new IllegalArgumentException("Invalid admission failure");
        if (workspaceSize.isZero() || chargedMemory.isZero()
                || ReportValidator.invalidCharge(workspaceSize, chargedMemory)
                || ReportValidator.invalidTimes(admissionTime, queueTime) || (reservation && !queueTime.isZero()))
            throw new IllegalArgumentException("Invalid admission failure measurement");
    }
}
