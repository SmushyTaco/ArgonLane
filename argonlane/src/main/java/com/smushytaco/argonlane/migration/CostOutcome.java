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

import com.smushytaco.argonlane.password.UpgradeResult;

import java.util.Set;

/**
 * Distinguishes proposed reductions from those applied when generating a replacement.
 * For example, key rotation can produce a new hash while preserving a stronger source
 * profile. These observations do not establish that the replacement was persisted.
 * Use {@link MigrationReport} when observers must receive only credential-free metadata.
 */
public sealed interface CostOutcome extends CostComparison permits MigrationOutcome, UpgradeResult {
    /**
     * Reports whether the operation produced a replacement, including rotations
     * that preserved the original profile.
     *
     * @return true if a replacement was generated, even when this view omits the credential
     */
    boolean replacementGenerated();

    /**
     * Indicates whether key rotation kept the source profile in the replacement.
     *
     * @return true when the source profile was retained instead of applying the configured target
     */
    boolean retainedProfile();

    /**
     * Lists protected settings lowered in the generated replacement. A deferred operation
     * or rotation that kept the original profile applies no reductions.
     *
     * @return immutable applied reductions, empty if no replacement was generated or no setting decreased
     */
    default Set<CostReduction> appliedReductions() {
        return replacementGenerated() && !retainedProfile() ? reductions() : Set.of();
    }

    /**
     * Checks the generated replacement for an actual downgrade.
     *
     * @return true exactly when {@link #appliedReductions()} is nonempty
     */
    default boolean downgraded() {
        return !appliedReductions().isEmpty();
    }
}
