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

import java.util.Set;

/**
 * Compares the configured target with the effective source profile before policy
 * approval, deferral or profile retention. A comparison alone establishes neither
 * authentication nor the generation of a replacement.
 *
 * @see CostOutcome
 */
public sealed interface CostComparison permits RehashContext, RehashAssessment, MigrationDecision, CostOutcome {
    /**
     * Lists protected settings that the configured target would lower.
     * An empty set can also mean that the operation stopped before comparing profiles.
     *
     * @return immutable set of observed reductions
     */
    Set<CostReduction> reductions();

    /**
     * Checks whether the proposed target would lower any protected setting,
     * even if the change was vetoed or the original profile was retained.
     *
     * @return true exactly when {@link #reductions()} is nonempty
     */
    default boolean wouldDowngrade() {
        return !reductions().isEmpty();
    }
}
