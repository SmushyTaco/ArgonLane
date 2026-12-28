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

import com.smushytaco.argonlane.internal.migration.MigrationValidator;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.platform.FailureReason;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Credential-free summary of an authenticated migration. No user identifier,
 * original hash or replacement is included. Creating a report does not persist
 * a credential. Spring listeners receive it after any required update succeeds.
 * <p>
 * The reductions compare the configured target with the effective source before policy
 * approval or profile retention. They do not imply that a lower cost was written.
 * <p>
 * The assessment describes the comparison before the write. A recommended replacement
 * can still be deferred. No comparison is available for external legacy verification
 * or a refusal before the target profile was selected. A policy or cost veto keeps
 * the request without approving it. When present, the comparison must satisfy
 * {@link MigrationDeferralReason#acceptsAssessment(RehashAssessment)} for a deferral.
 * Deferrals for {@link MigrationDeferralReason#INVALID_TEXT}, {@link MigrationDeferralReason#PEPPER_REMOVAL}
 * or {@link MigrationDeferralReason#ASSOCIATED_DATA_CHANGE} occur before comparison.
 * They require empty reductions even in summaries without an assessment.
 * <p>
 * With an assessment, a completed same-engine key rotation must retain the source
 * profile if the target lowers a protected setting, unless {@link RehashReason#CUSTOM_POLICY}
 * approves the target. Route and charset changes alone cannot approve a reduction.
 * An engine change can accompany either retention or a separately authorized reduction.
 * The assessment does not record the cross-engine permission itself.
 *
 * @param status current, deferred or migrated
 * @param deferralReason present exactly for deferred migrations
 * @param violation exact destination constraint for a password length or write policy refusal
 * @param admissionFailure destination admission cause exactly for {@link MigrationDeferralReason#ADMISSION_REJECTED}
 * @param reductions immutable observed reductions, empty when no comparison ran or no setting decreased
 * @param retainedProfile whether a completed rotation preserved the source profile instead of applying the target
 * @param assessment original immutable comparison, empty when unavailable
 */
public record MigrationReport(MigrationStatus status, Optional<MigrationDeferralReason> deferralReason,
        Optional<PasswordPolicyViolation> violation, Optional<FailureReason> admissionFailure,
        Set<CostReduction> reductions, boolean retainedProfile, Optional<RehashAssessment> assessment) implements MigrationOutcome {
    /**
     * Creates a summary when the original assessment is unavailable.
     *
     * @param status current, deferred or migrated
     * @param deferralReason present exactly for deferred migrations
     * @param violation exact destination constraint for a password length or write policy refusal
     * @param admissionFailure destination admission cause exactly for {@link MigrationDeferralReason#ADMISSION_REJECTED}
     * @param reductions immutable observed reductions, empty when no comparison ran or no setting decreased
     * @param retainedProfile whether a completed rotation preserved the source profile instead of applying the target
     * @throws IllegalArgumentException for inconsistent outcome details
     */
    @SuppressWarnings("OptionalUsedAsFieldOrParameterType")
    public MigrationReport(MigrationStatus status, Optional<MigrationDeferralReason> deferralReason,
            Optional<PasswordPolicyViolation> violation, Optional<FailureReason> admissionFailure,
            Set<CostReduction> reductions, boolean retainedProfile) {
        this(status, deferralReason, violation, admissionFailure, reductions, retainedProfile, Optional.empty());
    }

    /**
     * Validates that the outcome describes a successful authentication and any deferral is consistent.
     *
     * @throws IllegalArgumentException for failed authentication or inconsistent details
     */
    public MigrationReport {
        Objects.requireNonNull(status);
        reductions = Set.copyOf(reductions);
        MigrationValidator.validate(status, deferralReason.orElse(null), violation.orElse(null),
                admissionFailure.orElse(null), reductions, retainedProfile, assessment.orElse(null),
                "Inconsistent migration report");
        if (status == MigrationStatus.AUTHENTICATION_FAILED)
            throw new IllegalArgumentException("Inconsistent migration report");
    }

    /**
     * Copies the observations of an authenticated result without retaining the
     * result or its replacement. This method performs no credential storage.
     *
     * @param result outcome of a credential-aware migration
     * @return a credential-free summary
     * @throws IllegalArgumentException if authentication failed
     */
    public static MigrationReport from(MigrationResult result) {
        return new MigrationReport(result.status(), result.deferralReason(), result.violation(),
                result.admissionFailure(), result.reductions(), result.retainedProfile(), result.assessment());
    }
}
