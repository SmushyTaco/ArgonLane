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
 * Point-in-time nonsecret operation counters.
 *
 * @param completedOperations completed operations
 * @param failedOperations failed operations
 * @param rejectedOperations denied computations, explicit reservations and live key selections
 * @param admissionFailures operational failures before admission, excluding intentional refusals
 * @param activeOperations admitted computations, excluding explicit workspace and block reservations
 * @param queuedOperations queued operations
 * @param workspaceSize logical block bytes reserved or in use, including pending allocations and cached blocks
 * @param chargedMemory actual usage including runtime-owned padding, also tracked for unlimited workspace budgets
 * @param totalExecutionTime total execution time
 */
public record Statistics(
        long completedOperations,
        long failedOperations,
        long rejectedOperations,
        long admissionFailures,
        int activeOperations,
        int queuedOperations,
        MemorySize workspaceSize,
        MemorySize chargedMemory,
        Duration totalExecutionTime) {
    /** Rejects negative measurements and charges below the logical workspace size. */
    public Statistics {
        Objects.requireNonNull(chargedMemory);
        Objects.requireNonNull(workspaceSize);
        if (completedOperations < 0 || failedOperations < 0 || rejectedOperations < 0 || admissionFailures < 0
                || activeOperations < 0 || queuedOperations < 0 || chargedMemory.isLessThan(workspaceSize)
                || totalExecutionTime.isNegative())
            throw new IllegalArgumentException("Invalid runtime measurement");
    }

    /**
     * Returns the extra memory charged for rounding and alignment.
     *
     * @return the extra memory charged for rounding and alignment
     */
    public MemorySize workspaceOverhead() {
        return chargedMemory.minus(workspaceSize);
    }
}
