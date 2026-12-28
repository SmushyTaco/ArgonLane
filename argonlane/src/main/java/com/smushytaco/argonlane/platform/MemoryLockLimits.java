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

package com.smushytaco.argonlane.platform;

import com.smushytaco.argonlane.memory.MemoryBudget;
import com.smushytaco.argonlane.memory.MemorySize;

import java.util.Objects;

/** Process limits observed at query time. Actual page locks remain subject to OS decisions. */
public sealed interface MemoryLockLimits {
    /**
     * Unix {@code RLIMIT_MEMLOCK}. Each bound is a finite size (including zero)
     * or {@link MemorySize#UNLIMITED}.
     * @param softLimit current process allowance
     * @param hardLimit ceiling for an unprivileged increase
     */
    record Unix(MemoryBudget softLimit, MemoryBudget hardLimit) implements MemoryLockLimits {
        /**
         * Validates the ordering of the two bounds.
         * @throws IllegalArgumentException if the soft limit exceeds a finite hard limit
         */
        public Unix {
            Objects.requireNonNull(softLimit);
            Objects.requireNonNull(hardLimit);
            if (hardLimit instanceof MemorySize hard
                    && (!(softLimit instanceof MemorySize soft) || soft.compareTo(hard) > 0))
                throw new IllegalArgumentException("Soft limit exceeds hard limit");
        }
    }

    /**
     * Windows working-set bounds. The minimum includes overhead unavailable to page locks.
     * @param minimum working-set minimum
     * @param maximum working-set maximum
     * @param hardMinimum whether Windows enforces the minimum
     * @param hardMaximum whether Windows enforces the maximum
     */
    record Windows(MemorySize minimum, MemorySize maximum,
            boolean hardMinimum, boolean hardMaximum) implements MemoryLockLimits {
        /** Validates the ordering of the two bounds. */
        public Windows {
            Objects.requireNonNull(minimum);
            Objects.requireNonNull(maximum);
            if (minimum.compareTo(maximum) > 0) throw new IllegalArgumentException("Inverted working-set bounds");
        }
    }
}
