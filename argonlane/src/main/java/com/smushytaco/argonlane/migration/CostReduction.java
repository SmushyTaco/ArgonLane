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

package com.smushytaco.argonlane.migration;

/** Protected settings that would decrease when writing the configured target profile. */
public enum CostReduction {
    /** Lower requested memory cost in KiB. */
    MEMORY,
    /** Fewer passes over memory. */
    ITERATIONS,
    /** Earlier Argon2 revision than the effective source revision. */
    VERSION,
    /** Fewer salt bytes. */
    SALT_LENGTH,
    /** Fewer output tag bytes. */
    OUTPUT_LENGTH
}
