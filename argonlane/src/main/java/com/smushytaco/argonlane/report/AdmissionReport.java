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

/**
 * Workspace and timing measurements shared by all runtime admission outcomes.
 * A listener can use this view to record common measurements while handling
 * each outcome separately. An admission attempt can end before execution starts.
 *
 * @see OperationReport
 * @see RejectionReport
 * @see AdmissionFailureReport
 */
public sealed interface AdmissionReport permits OperationReport, RejectionReport, AdmissionFailureReport {
    /**
     * Returns the logical workspace size before alignment padding.
     *
     * @return logical workspace requested, or zero for a key selection without a workspace
     */
    MemorySize workspaceSize();

    /**
     * Returns the incremental charge requested from the workspace budget.
     *
     * @return additional memory budget requested, including padding, zero for an existing reservation or key selection
     */
    MemorySize chargedMemory();

    /**
     * Measures the attempt through admission or refusal, excluding execution and release.
     *
     * @return elapsed time during admission, including time spent queued
     */
    Duration admissionTime();

    /**
     * Measures the portion of admission spent waiting for selection.
     *
     * @return measured time in the admission queue, or zero if no wait was recorded
     */
    Duration queueTime();

    /**
     * Checks the recorded duration, even if the queue entry was removed immediately.
     *
     * @return whether the runtime measured a positive queue wait
     */
    default boolean waitedInQueue() {
        return !queueTime().isZero();
    }

    /**
     * Excludes queue time, execution and release. An unsuccessful admission can
     * include work such as attempting to evict a cached workspace.
     *
     * @return time spent on admission outside the queue
     */
    default Duration admissionOverhead() {
        return admissionTime().minus(queueTime());
    }
}
