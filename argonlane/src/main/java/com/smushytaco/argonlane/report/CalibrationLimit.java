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

/** Boundary that determined the pass count in an {@link IterationCalibration}. */
public enum CalibrationLimit {
    /** The next measured pass count exceeded the time target. */
    TARGET_DURATION,
    /** The selected count reached the caller's or verification policy's iteration ceiling. */
    ITERATION_CEILING,
    /** The next pass count would exceed the policy's encoded PHC length. */
    ENCODED_LENGTH,
    /** Even the configured starting count exceeded the time target. */
    MINIMUM_EXCEEDS_TARGET
}
