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

import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.PasswordWriteResult;
import com.smushytaco.argonlane.platform.FailureReason;

import java.util.Optional;

/**
 * Destination diagnostics from planning, writing after external authentication, or migration.
 * Empty diagnostics alone establish neither authentication nor a completed write.
 * Source policy refusals are reported separately by {@link MigrationDecision#sourceViolation()}.
 * Use {@link MigrationReport} to pass credential-free metadata to observers.
 */
public sealed interface MigrationDiagnostics permits MigrationDecision, PasswordWriteResult, MigrationOutcome {
    /**
     * Explains why a proposed write was deferred.
     *
     * @return the reason for deferral, empty for other outcomes
     */
    Optional<MigrationDeferralReason> deferralReason();

    /**
     * Identifies the destination policy constraint that prevented the write.
     *
     * @return the rejected constraint for a password length or destination policy refusal
     */
    Optional<PasswordPolicyViolation> violation();

    /**
     * Identifies a resource admission failure during planning or writing.
     *
     * @return the cause exactly for {@link MigrationDeferralReason#ADMISSION_REJECTED}
     */
    Optional<FailureReason> admissionFailure();
}
