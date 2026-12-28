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

import com.smushytaco.argonlane.config.Argon2Limits;

import java.time.Duration;
import java.util.Objects;

/**
 * Observed cost of the selected pass count on the current runtime. The result is
 * a local estimate. Load, scheduling and memory reuse can change subsequent timings.
 *
 * @param iterations selected Argon2 pass count, at least the configured starting count
 * @param median median elapsed time of three measured raw derivations at this count
 * @param target requested positive duration per derivation
 * @param limit boundary that stopped the search
 */
public record IterationCalibration(long iterations, Duration median, Duration target, CalibrationLimit limit) {
    /**
     * Validates the measured count, durations and stopping reason.
     * @throws IllegalArgumentException if the count or times are invalid or the reason contradicts the median
     */
    public IterationCalibration {
        Objects.requireNonNull(limit);
        if (iterations < 1 || iterations > Argon2Limits.MAX_ITERATIONS
                || median.isNegative() || target.isNegative() || target.isZero()
                || (median.compareTo(target) > 0) != (limit == CalibrationLimit.MINIMUM_EXCEEDS_TARGET))
            throw new IllegalArgumentException("Invalid iteration calibration");
    }

    /**
     * Determines whether the observed median was within the requested time.
     * @return false if even the starting count exceeded the target
     */
    public boolean meetsTarget() {
        return median.compareTo(target) <= 0;
    }
}
