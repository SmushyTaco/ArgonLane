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

/** Common measurements for completed, rejected and failed admissions. */
final class ReportValidator {
    private ReportValidator() {}

    /**
     * Checks whether a nonzero charge falls short of the logical workspace size.
     * Reserved operations may have a zero charge.
     *
     * @param workspace logical workspace size
     * @param charge memory charged for the operation
     * @return true if the charge is nonzero and smaller than the workspace
     */
    static boolean invalidCharge(MemorySize workspace, MemorySize charge) {
        return !charge.isZero() && charge.isLessThan(workspace);
    }

    /**
     * Checks the reported admission and queue durations.
     *
     * @param admission total admission time, including time spent in the queue
     * @param queue time spent waiting in the queue
     * @return true if either duration is negative or queue time exceeds admission time
     */
    static boolean invalidTimes(Duration admission, Duration queue) {
        return admission.isNegative() || queue.isNegative() || queue.compareTo(admission) > 0;
    }
}
