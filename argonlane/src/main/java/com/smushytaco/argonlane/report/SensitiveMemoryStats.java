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
import com.smushytaco.argonlane.platform.MemoryLockResult;

import java.util.Objects;

/**
 * Snapshot for one category of runtime-managed sensitive pages or for all three combined.
 * Standalone secrets and disabled categories do not contribute. A rejection belongs to the
 * requesting category, including when another category holds the remaining allowance.
 * @param reservedMemory current page-rounded charge including in-progress allocations
 * @param successfulLocks cumulative successful requests
 * @param failedLocks cumulative OS lock refusals, including best-effort fallbacks
 * @param globalBudgetRejections requests refused by the shared ceiling
 * @param categoryBudgetRejections requests refused by an individual ceiling, checked first
 * @param lastFailure most recent unsuccessful lock or {@link MemoryLockResult#NOT_REQUESTED}
 */
public record SensitiveMemoryStats(MemorySize reservedMemory, long successfulLocks, long failedLocks,
        long globalBudgetRejections, long categoryBudgetRejections, MemoryLockResult lastFailure) {
    /** Checks nonnegative counts and consistent lock failure metadata. */
    public SensitiveMemoryStats {
        Objects.requireNonNull(reservedMemory);
        Objects.requireNonNull(lastFailure);
        if (successfulLocks < 0 || failedLocks < 0
                || globalBudgetRejections < 0 || categoryBudgetRejections < 0
                || globalBudgetRejections > Long.MAX_VALUE - categoryBudgetRejections
                || lastFailure.succeeded()
                || (failedLocks == 0) != lastFailure.equals(MemoryLockResult.NOT_REQUESTED))
            throw new IllegalArgumentException("Invalid sensitive memory statistics");
    }

    /**
     * Combines shared and category limit refusals.
     * @return total refusals, counting each rejected reservation once
     */
    public long budgetRejections() {
        return globalBudgetRejections + categoryBudgetRejections;
    }
}
