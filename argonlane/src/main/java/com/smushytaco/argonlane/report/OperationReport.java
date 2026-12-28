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

import java.time.Duration;
import java.util.Objects;

/**
 * Nonsecret timings for an admitted operation. Listener callbacks and work
 * outside the runtime, such as PHC parsing, are excluded.
 *
 * @param success whether the admitted operation succeeded, including workspace release and recycling
 * @param workspaceSize logical bytes used by the algorithm
 * @param chargedMemory additional budget used by this call, zero for an existing reservation
 * @param admissionTime time to obtain a slot, including contention and queueing
 * @param queueTime time from enqueue to selection, zero for immediate admission
 * @param executionTime admitted work including key access, native execution and native erasure
 * @param releaseTime scratch cleanup, returning workers, restoring capacity and recycling
 */
public record OperationReport(
        boolean success,
        MemorySize workspaceSize,
        MemorySize chargedMemory,
        Duration admissionTime,
        Duration queueTime,
        Duration executionTime,
        Duration releaseTime) implements AdmissionReport {
    /** Rejects invalid charges, negative durations and impossible queue times. */
    public OperationReport {
        Objects.requireNonNull(chargedMemory);
        Objects.requireNonNull(workspaceSize);
        if (ReportValidator.invalidCharge(workspaceSize, chargedMemory)
                || ReportValidator.invalidTimes(admissionTime, queueTime)
                || executionTime.isNegative() || releaseTime.isNegative())
            throw new IllegalArgumentException("Invalid operation measurement");
    }

    /**
     * Time from the start of admission through the end of release.
     *
     * @return total duration, counting queue time only once
     */
    public Duration totalTime() {
        return admissionTime.plus(executionTime).plus(releaseTime);
    }
}
