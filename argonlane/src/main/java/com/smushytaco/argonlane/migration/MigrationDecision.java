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

import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.platform.FailureReason;
import org.jspecify.annotations.Nullable;

import java.util.Optional;
import java.util.Set;

/**
 * Metadata-only migration decision. It never proves authentication, checks the
 * submitted password, or opens a historical key. Use a selected plan only after
 * authenticating the same record, and discard it after that operation.
 */
public final class MigrationDecision implements CostComparison, MigrationDiagnostics {
    /** Outcome of comparing the stored metadata against the source and destination policies. */
    public enum Status {
        /** No replacement is recommended. The current plan is available for inspection. */
        CURRENT,
        /** The selected replacement passed metadata and destination preflight checks. */
        RECOMMENDED,
        /** A protection, policy or writer constraint prevents the requested migration. */
        DEFERRED,
        /** The source cannot accept this record under its configured metadata policy. */
        SOURCE_DISALLOWED,
        /** The record passes source policy but needs more workspace than the source runtime can admit. */
        SOURCE_BUDGET_EXCEEDED
    }

    private final Status status;
    private final @Nullable RehashAssessment assessment;
    private final @Nullable RehashPlan plan;
    private final @Nullable MigrationDeferralReason deferralReason;
    private final @Nullable PasswordPolicyViolation policyViolation;
    private final @Nullable FailureReason admissionFailure;

    private MigrationDecision(Status status, @Nullable RehashPlan plan,
            @Nullable MigrationDeferralReason deferralReason, @Nullable PasswordPolicyViolation violation,
            @Nullable FailureReason admissionFailure, @Nullable RehashAssessment assessment) {
        this.status = status;
        this.assessment = assessment;
        this.plan = plan;
        this.deferralReason = deferralReason;
        this.policyViolation = violation;
        this.admissionFailure = admissionFailure;
    }

    static MigrationDecision disallowed(PasswordPolicyViolation violation) {
        return new MigrationDecision(Status.SOURCE_DISALLOWED, null, null, violation, null, null);
    }

    static MigrationDecision sourceBudgetExceeded() {
        return new MigrationDecision(Status.SOURCE_BUDGET_EXCEEDED, null, null, null, null, null);
    }

    static MigrationDecision selected(RehashPlan plan) {
        var status = plan.assessment().recommended() ? Status.RECOMMENDED : Status.CURRENT;
        return new MigrationDecision(status, plan, null, null, null, plan.assessment());
    }

    static MigrationDecision admissionRejected(FailureReason cause) {
        return new MigrationDecision(Status.DEFERRED, null, MigrationDeferralReason.ADMISSION_REJECTED, null, cause, null);
    }

    static MigrationDecision defer(MigrationDeferralReason deferralReason) {
        return new MigrationDecision(Status.DEFERRED, null, deferralReason, null, null, null);
    }

    /** Preserves the pre-approval request without marking engine or route changes as approved. */
    static MigrationDecision defer(MigrationDeferralReason deferralReason, RehashAssessment assessment,
            MigrationIntent intent) {
        var comparison = intent == assessment.migrationIntent() ? assessment
                : new RehashAssessment(assessment.reasons(), assessment.recommended(), assessment.reductions(), intent);
        return new MigrationDecision(Status.DEFERRED, null, deferralReason, null, null, comparison);
    }

    /** Preflights metadata inquiries without changing live operation admission or counters. */
    MigrationDecision preflight() {
        if (status != Status.RECOMMENDED) return this;
        try {
            plan().orElseThrow().validateReplacement();
            return this;
        } catch (PasswordPolicyException refused) {
            return new MigrationDecision(Status.DEFERRED, null,
                    MigrationDeferralReason.DESTINATION_POLICY_REJECTED, refused.violation(), null, assessment);
        } catch (ResourceLimitException unavailable) {
            return new MigrationDecision(Status.DEFERRED, null,
                    MigrationDeferralReason.ADMISSION_REJECTED, null, unavailable.reason(), assessment);
        }
    }

    /**
     * Reports the outcome without consulting the engines again.
     *
     * @return metadata decision status
     */
    public Status status() {
        return status;
    }

    /**
     * Returns the original comparison even if policy or preflight prevented a plan.
     * The comparison retains the requested engine and route even after a veto.
     * This metadata does not establish authentication or guarantee a write.
     *
     * @return the plan's assessment or the deferred comparison, empty if comparison never ran
     */
    public Optional<RehashAssessment> assessment() {
        return Optional.ofNullable(assessment);
    }

    /**
     * Reports settings that would decrease under the configured target, even if a plan
     * preserves the original profile or is deferred after comparison. An early refusal
     * before profile comparison has no observed reductions.
     *
     * @return immutable set of observed reductions
     */
    @Override
    public Set<CostReduction> reductions() {
        return assessment == null ? Set.of() : assessment.reductions();
    }

    /**
     * Returns the selected profile and key identifier for immediate use.
     *
     * @return a plan exactly for current or recommended decisions
     */
    public Optional<RehashPlan> plan() {
        return Optional.ofNullable(plan);
    }

    /**
     * Explains why a replacement could not be planned.
     *
     * @return the reason exactly for deferred decisions
     */
    @Override
    public Optional<MigrationDeferralReason> deferralReason() {
        return Optional.ofNullable(deferralReason);
    }

    /**
     * Identifies the destination constraint that failed preflight.
     *
     * @return the violation for a destination policy rejection, otherwise empty
     */
    @Override
    public Optional<PasswordPolicyViolation> violation() {
        return status == Status.DEFERRED ? Optional.ofNullable(policyViolation) : Optional.empty();
    }

    /**
     * Identifies the first source metadata constraint that failed before destination planning.
     * Missing key identifiers are detected without consulting a keyring. A source budget
     * refusal has its own status and is independent of metadata policy.
     *
     * @return the rejected constraint exactly for {@link Status#SOURCE_DISALLOWED}
     */
    public Optional<PasswordPolicyViolation> sourceViolation() {
        return status == Status.SOURCE_DISALLOWED ? Optional.ofNullable(policyViolation) : Optional.empty();
    }

    /**
     * Identifies a destination admission refusal. Planning checks the fixed budget and local key-selection capacity.
     * Source budget failures have their own {@link Status#SOURCE_BUDGET_EXCEEDED} status.
     *
     * @return the admission cause exactly for {@link MigrationDeferralReason#ADMISSION_REJECTED}
     */
    @Override
    public Optional<FailureReason> admissionFailure() {
        return Optional.ofNullable(admissionFailure);
    }
}
