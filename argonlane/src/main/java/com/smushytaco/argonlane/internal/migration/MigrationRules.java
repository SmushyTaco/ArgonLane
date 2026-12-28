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

package com.smushytaco.argonlane.internal.migration;

import com.smushytaco.argonlane.migration.MigrationDeferralReason;
import com.smushytaco.argonlane.migration.RehashAssessment;
import com.smushytaco.argonlane.migration.RehashReason;

/** Decisions shared by migration planning, outcome validation and credential-free reporting. */
public final class MigrationRules {
    private MigrationRules() {}

    /**
     * Identifies deferrals that can only occur before the source and target profiles are compared.
     * @param reason why the replacement was deferred
     * @return whether this reason always precedes comparison, ruling out both an assessment and reductions
     */
    public static boolean beforeComparison(MigrationDeferralReason reason) {
        return switch (reason) {
            case INVALID_TEXT, PEPPER_REMOVAL, ASSOCIATED_DATA_CHANGE -> true;
            case PASSWORD_TOO_LONG, COST_REDUCTION, POLICY_DECLINED, DESTINATION_POLICY_REJECTED,
                    WRITE_KEY_UNAVAILABLE, ADMISSION_REJECTED, DESTINATION_ENCODING_UNSUPPORTED -> false;
        };
    }

    /**
     * Checks the custom policy decision independently of any cross-engine permission.
     * @param assessment comparison with the proposed target
     * @return whether the key must rotate without explicit approval from a custom policy
     */
    public static boolean rotatesWithoutPolicyApproval(RehashAssessment assessment) {
        return assessment.requiresKeyRotation() && !assessment.reasons().contains(RehashReason.CUSTOM_POLICY);
    }
}
