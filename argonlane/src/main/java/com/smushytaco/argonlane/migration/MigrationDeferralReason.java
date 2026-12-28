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

import com.smushytaco.argonlane.internal.migration.MigrationRules;

/**
 * Why a migration or replacement write was deferred. A metadata decision alone
 * does not establish authentication. See {@link RehashReason} for rewrite reasons.
 */
public enum MigrationDeferralReason {
    /** The password in bytes exceeds the destination limit. */
    PASSWORD_TOO_LONG,
    /** The authenticated legacy credential contains malformed text, such as an unpaired UTF-16 surrogate. */
    INVALID_TEXT,
    /** The destination would remove the source pepper. */
    PEPPER_REMOVAL,
    /** The associated data context would change. */
    ASSOCIATED_DATA_CHANGE,
    /** At least one protected cost or revision would decrease. */
    COST_REDUCTION,
    /** The configured rehash policy declined a rewrite. */
    POLICY_DECLINED,
    /** The selected replacement profile or encoded length exceeds the writer's PHC limits. */
    DESTINATION_POLICY_REJECTED,
    /** The destination write key could not be obtained. */
    WRITE_KEY_UNAVAILABLE,
    /** The destination refused admission. See {@link MigrationResult}.{@code admissionFailure()} for the cause. */
    ADMISSION_REJECTED,
    /** The authenticated password cannot be represented in the destination charset. */
    DESTINATION_ENCODING_UNSUPPORTED;

    /**
     * Checks whether an existing comparison is consistent with this deferral.
     * A policy veto or protected reduction prevents approval. Failure to write or
     * preflight an approved plan leaves the recommendation intact. Some deferrals
     * occur before comparison and therefore cannot carry an assessment.
     *
     * @param assessment comparison to check
     * @return whether this deferral can accompany the supplied comparison
     */
    public boolean acceptsAssessment(RehashAssessment assessment) {
        boolean approved = assessment.recommended();
        return switch (this) {
            case POLICY_DECLINED -> !approved && (assessment.migrationRequested() || !assessment.reasons().isEmpty());
            case COST_REDUCTION -> !approved && assessment.wouldDowngrade();
            case DESTINATION_ENCODING_UNSUPPORTED -> approved && assessment.charsetChanged();
            default -> approved && !MigrationRules.beforeComparison(this);
        };
    }
}
