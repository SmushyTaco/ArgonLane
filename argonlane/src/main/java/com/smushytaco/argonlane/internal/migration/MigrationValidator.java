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

import com.smushytaco.argonlane.migration.CostReduction;
import com.smushytaco.argonlane.migration.MigrationDeferralReason;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.migration.RehashAssessment;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import org.jspecify.annotations.Nullable;

import java.util.Set;

/** Validates credential-free decisions for upgrades, migration results and Spring reports. */
public final class MigrationValidator {
    private MigrationValidator() {}

    /**
     * @param violation failed destination constraint
     * @return the deferral exposed by a rejected password write
     */
    public static MigrationDeferralReason rejectionReason(PasswordPolicyViolation violation) {
        return violation == PasswordPolicyViolation.PASSWORD_LENGTH
                ? MigrationDeferralReason.PASSWORD_TOO_LONG : MigrationDeferralReason.DESTINATION_POLICY_REJECTED;
    }

    /**
     * Checks the common outcome invariants. Each caller enforces its own authentication
     * and replacement rules. No credential material is needed to validate the comparison.
     *
     * @param status migration outcome
     * @param reason cause of deferral, or null for a non-deferred outcome
     * @param violation rejected destination constraint, or null if absent
     * @param admissionFailure admission refusal, or null if absent
     * @param reductions immutable snapshot of proposed cost reductions
     * @param retainedProfile whether a completed rotation kept the source profile
     * @param assessment original comparison, or null if unavailable
     * @param invalidDetails caller-specific message for inconsistent outcome details
     * @throws IllegalArgumentException if the supplied fields disagree
     */
    @SuppressWarnings("DoubleNegation")
    public static void validate(MigrationStatus status, @Nullable MigrationDeferralReason reason,
                                                                    @Nullable PasswordPolicyViolation violation, @Nullable FailureReason admissionFailure,
                                                                    Set<CostReduction> reductions, boolean retainedProfile, @Nullable RehashAssessment assessment,
                                                                    String invalidDetails) {
        if (assessment != null) checkAssessment(status, reason, reductions, retainedProfile, assessment);
        if (retainedProfile && status != MigrationStatus.MIGRATED)
            throw new IllegalArgumentException("Profile retention requires a replacement");
        if (violation == PasswordPolicyViolation.MISSING_VERSION || violation == PasswordPolicyViolation.MISSING_KEY_ID)
            throw new IllegalArgumentException("Source violations cannot describe a write");
        if (reason == MigrationDeferralReason.COST_REDUCTION && reductions.isEmpty())
            throw new IllegalArgumentException("Cost reduction requires the affected settings");
        if (!reductions.isEmpty() && reason != null && MigrationRules.beforeComparison(reason))
            throw new IllegalArgumentException("Deferrals before comparison cannot report cost reductions");

        boolean policyRejection = reason == MigrationDeferralReason.PASSWORD_TOO_LONG
                || reason == MigrationDeferralReason.DESTINATION_POLICY_REJECTED;
        if ((reason != null) != (status == MigrationStatus.DEFERRED)
                || (reason == MigrationDeferralReason.ADMISSION_REJECTED) != (admissionFailure != null)
                || (admissionFailure != null && !admissionFailure.appliesTo(FailureStage.ADMIT))
                || (violation != null) != policyRejection
                || (violation != null && reason != rejectionReason(violation)))
            throw new IllegalArgumentException(invalidDetails);
    }

    /** Checks the proposed profile against approval, deferral and retention decisions. */
    private static void checkAssessment(MigrationStatus status, @Nullable MigrationDeferralReason reason,
            Set<CostReduction> reductions, boolean retainedProfile, RehashAssessment comparison) {
        if (!comparison.reductions().equals(reductions)
                || (status == MigrationStatus.CURRENT && (comparison.recommended() || comparison.migrationRequested()))
                || (reason != null && !reason.acceptsAssessment(comparison))
                || (status == MigrationStatus.MIGRATED && !comparison.recommended()))
            throw new IllegalArgumentException("Assessment contradicts the migration outcome");
        // A completed cross-engine migration may have separate permission to lower costs.
        checkRetention(comparison, retainedProfile, status == MigrationStatus.MIGRATED && !comparison.engineChanged());
    }

    /**
     * Checks retention for an ordinary upgrade. Only explicit custom policy approval
     * can authorize a reduction during rotation, even if an assessment names another engine.
     *
     * @param assessment authenticated comparison, or null after failed verification
     * @param retainedProfile whether the replacement kept the original profile
     * @throws IllegalArgumentException if retention is required but absent, or incorrectly claimed
     */
    public static void validateUpgradeRetention(@Nullable RehashAssessment assessment, boolean retainedProfile) {
        checkRetention(assessment, retainedProfile, true);
    }

    /** Checks when a rotation can or must retain its source profile. */
    private static void checkRetention(@Nullable RehashAssessment comparison, boolean retainedProfile,
            boolean requireRetentionOnReduction) {
        if (comparison != null && MigrationRules.rotatesWithoutPolicyApproval(comparison)) {
            if (requireRetentionOnReduction && !retainedProfile && comparison.wouldDowngrade())
                throw new IllegalArgumentException("Key rotation must retain the profile without approval to lower costs");
        } else if (retainedProfile) {
            throw new IllegalArgumentException("Only a rotation without explicit target approval can retain the profile");
        }
    }
}
