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
import com.smushytaco.argonlane.platform.FailureStage;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Outcome of a credential-aware migration. A replacement has not yet been persisted.
 * Update the original record atomically only if it has not changed since verification.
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
 * @param status outcome of authentication and migration
 * @param replacement destination PHC string (prefixed for Spring routes), present exactly for a migrated credential
 * @param deferralReason reason for deferral, present exactly for a deferred credential
 * @param violation rejected write constraint for password length or destination policy deferrals
 * @param admissionFailure admission cause exactly for {@link MigrationDeferralReason#ADMISSION_REJECTED}
 * @param reductions immutable observed reductions, empty when no comparison ran or no setting decreased
 * @param retainedProfile whether a completed rotation preserved the source profile instead of applying the target
 * @param assessment original immutable comparison, empty when unavailable
 */
public record MigrationResult(MigrationStatus status, Optional<String> replacement,
        Optional<MigrationDeferralReason> deferralReason, Optional<PasswordPolicyViolation> violation,
        Optional<FailureReason> admissionFailure,
        Set<CostReduction> reductions, boolean retainedProfile, Optional<RehashAssessment> assessment) implements MigrationOutcome {
    /**
     * Creates a summary when the original assessment is unavailable.
     *
     * @param status outcome of authentication and migration
     * @param replacement destination PHC string (prefixed for Spring routes), present exactly for a migrated credential
     * @param deferralReason reason for deferral, present exactly for a deferred credential
     * @param violation rejected write constraint for password length or destination policy deferrals
     * @param admissionFailure admission cause exactly for {@link MigrationDeferralReason#ADMISSION_REJECTED}
     * @param reductions immutable observed reductions, empty when no comparison ran or no setting decreased
     * @param retainedProfile whether a completed rotation preserved the source profile instead of applying the target
     * @throws IllegalArgumentException for inconsistent outcome details
     */
    @SuppressWarnings("OptionalUsedAsFieldOrParameterType")
    public MigrationResult(MigrationStatus status, Optional<String> replacement,
            Optional<MigrationDeferralReason> deferralReason, Optional<PasswordPolicyViolation> violation,
            Optional<FailureReason> admissionFailure,
            Set<CostReduction> reductions, boolean retainedProfile) {
        this(status, replacement, deferralReason, violation, admissionFailure, reductions, retainedProfile, Optional.empty());
    }

    /**
     * Checks that the outcome and payload agree.
     *
     * @throws IllegalArgumentException for inconsistent details, including reductions on failed
     *         authentication or a cost reduction deferral without affected settings
     */
    public MigrationResult {
        Objects.requireNonNull(status);
        reductions = Set.copyOf(reductions);
        if (status == MigrationStatus.AUTHENTICATION_FAILED && assessment.isPresent())
            throw new IllegalArgumentException("Assessment contradicts the migration outcome");
        MigrationValidator.validate(status, deferralReason.orElse(null), violation.orElse(null),
                admissionFailure.orElse(null), reductions, retainedProfile, assessment.orElse(null),
                "Inconsistent migration result");
        if ((status == MigrationStatus.AUTHENTICATION_FAILED && !reductions.isEmpty())
                || replacement.isPresent() != (status == MigrationStatus.MIGRATED)
                || replacement.filter(String::isBlank).isPresent())
            throw new IllegalArgumentException("Inconsistent migration result");
    }

    /**
     * Records an unsuccessful authentication.
     *
     * @return migration outcome
     */
    public static MigrationResult failed() {
        return new MigrationResult(MigrationStatus.AUTHENTICATION_FAILED, Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), Set.of(), false);
    }

    /**
     * Records a verified credential needing no change.
     *
     * @return migration outcome
     */
    public static MigrationResult current() {
        return current(Set.of());
    }

    /**
     * Records a verified credential kept at its existing settings.
     *
     * @param reductions observed reductions relative to the configured target
     * @return migration outcome
     */
    public static MigrationResult current(Set<CostReduction> reductions) {
        return new MigrationResult(MigrationStatus.CURRENT, Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), reductions, false);
    }

    /**
     * Records a verified credential that could not be migrated.
     *
     * @param deferralReason cause of deferral
     * @throws IllegalArgumentException for a rejection requiring a typed detail.
     *         Use {@link #deferred(MigrationDeferralReason, Set)} for cost reductions,
     *         {@link #rejected(PasswordPolicyViolation)} for a policy rejection or
     *         {@link #admissionRejected(FailureReason)} for an admission failure.
     * @return migration outcome
     */
    public static MigrationResult deferred(MigrationDeferralReason deferralReason) {
        return deferred(deferralReason, Set.of());
    }

    /**
     * Records a deferral and preserves the comparison from this authentication.
     *
     * @param deferralReason cause of deferral
     * @param reductions settings the configured target would lower
     * @return migration outcome
     * @throws IllegalArgumentException if a cost reduction has no affected settings,
     *         a deferral before comparison has any reductions, or the reason requires
     *         a separate policy or admission detail
     */
    public static MigrationResult deferred(MigrationDeferralReason deferralReason, Set<CostReduction> reductions) {
        return deferred(deferralReason, reductions, Optional.empty());
    }

    /** Preserves the comparison when destination encoding cannot produce a replacement. */
    @SuppressWarnings("OptionalUsedAsFieldOrParameterType")
    static MigrationResult deferred(MigrationDeferralReason deferralReason, Set<CostReduction> reductions,
            Optional<RehashAssessment> assessment) {
        var violation = deferralReason == MigrationDeferralReason.PASSWORD_TOO_LONG
                ? Optional.of(PasswordPolicyViolation.PASSWORD_LENGTH) : Optional.<PasswordPolicyViolation>empty();
        return new MigrationResult(MigrationStatus.DEFERRED, Optional.empty(),
                Optional.of(deferralReason), violation, Optional.empty(), reductions, false, assessment);
    }

    /**
     * Preserves the exact constraint that prevented writing an authenticated credential.
     *
     * @param violation typed write failure
     * @return a deferred outcome with the corresponding migration reason
     * @throws IllegalArgumentException for a source-only violation
     */
    public static MigrationResult rejected(PasswordPolicyViolation violation) {
        return rejected(violation, Set.of());
    }

    /**
     * Preserves the target comparison when the destination refuses a write.
     *
     * @param violation typed write failure
     * @param reductions settings the configured target would lower
     * @return deferred outcome with the corresponding reason and violation
     * @throws IllegalArgumentException for a source-only violation
     */
    public static MigrationResult rejected(PasswordPolicyViolation violation, Set<CostReduction> reductions) {
        var deferralReason = MigrationValidator.rejectionReason(violation);
        return new MigrationResult(MigrationStatus.DEFERRED, Optional.empty(),
                Optional.of(deferralReason), Optional.of(violation), Optional.empty(), reductions, false);
    }

    /**
     * Records a successful verification whose replacement was refused by the destination runtime.
     *
     * @param cause specific admission failure
     * @return deferred migration with the original admission cause
     * @throws IllegalArgumentException if the cause does not apply to {@link FailureStage#ADMIT}
     */
    public static MigrationResult admissionRejected(FailureReason cause) {
        return admissionRejected(cause, Set.of());
    }

    /**
     * Preserves the target comparison when the destination cannot admit the write.
     *
     * @param cause specific admission failure
     * @param reductions settings the configured target would lower
     * @return deferred outcome with the original admission cause
     * @throws IllegalArgumentException if the cause does not apply to {@link FailureStage#ADMIT}
     */
    public static MigrationResult admissionRejected(FailureReason cause, Set<CostReduction> reductions) {
        return admissionRejected(cause, reductions, Optional.empty());
    }

    /** Preserves the comparison when the destination encoding buffer is refused. */
    @SuppressWarnings("OptionalUsedAsFieldOrParameterType")
    static MigrationResult admissionRejected(FailureReason cause, Set<CostReduction> reductions,
            Optional<RehashAssessment> assessment) {
        return new MigrationResult(MigrationStatus.DEFERRED, Optional.empty(),
                Optional.of(MigrationDeferralReason.ADMISSION_REJECTED), Optional.empty(), Optional.of(cause), reductions, false, assessment);
    }

    /**
     * Records a generated replacement awaiting persistence.
     *
     * @param replacement encoded credential for the destination
     * @return migration outcome
     */
    public static MigrationResult migrated(String replacement) {
        return migrated(replacement, Set.of());
    }

    /**
     * Records a replacement written at the configured target without profile retention.
     *
     * @param replacement encoded credential for the destination
     * @param reductions settings the configured target would lower
     * @return migration outcome
     */
    public static MigrationResult migrated(String replacement, Set<CostReduction> reductions) {
        return migrated(replacement, reductions, false);
    }

    /**
     * Records a generated replacement with its original comparison and rotation outcome.
     *
     * @param replacement encoded credential awaiting persistence
     * @param reductions settings the configured target would lower
     * @param retainedProfile whether rotation preserved source settings instead of using the target
     * @return migration outcome
     */
    public static MigrationResult migrated(String replacement, Set<CostReduction> reductions, boolean retainedProfile) {
        return new MigrationResult(MigrationStatus.MIGRATED, Optional.of(replacement),
                Optional.empty(), Optional.empty(), Optional.empty(), reductions, retainedProfile);
    }

    /**
     * Reports authentication independently of the replacement decision.
     *
     * @return true for current, deferred and migrated credentials
     */
    public boolean authenticated() {
        return status != MigrationStatus.AUTHENTICATION_FAILED;
    }

    /** Returns the status and reason without exposing the encoded credential. */
    @Override
    public String toString() {
        return "MigrationResult[status=" + status + ", deferralReason=" + deferralReason + ", admissionFailure=" + admissionFailure + "]";
    }
}
