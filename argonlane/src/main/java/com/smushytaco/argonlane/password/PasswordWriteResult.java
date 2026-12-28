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

package com.smushytaco.argonlane.password;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.internal.Access;
import com.smushytaco.argonlane.internal.migration.MigrationValidator;
import com.smushytaco.argonlane.migration.MigrationDeferralReason;
import com.smushytaco.argonlane.migration.MigrationDiagnostics;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.FailureStage;
import org.jspecify.annotations.Nullable;

import java.lang.invoke.MethodHandles;
import java.util.Optional;

/**
 * Outcome of generating a replacement after an external verifier checked the credential.
 * This result reports only the write attempt. It establishes neither identity nor persistence.
 * Exactly one of {@link #replacement()} and {@link #deferralReason()} is present.
 * A temporary memory budget refusal during input preparation is reported through
 * {@link #admissionFailure()} just like a workspace admission refusal.
 *
 * @see Argon2#writeAfterAuthentication(byte[])
 * @see Argon2#writeAfterAuthentication(char[])
 */
public final class PasswordWriteResult implements MigrationDiagnostics {
    static {
        Access.WRITES.bind(MethodHandles.lookup(), new Access.Writes() {
            @Override
            public PasswordWriteResult generated(PasswordHash hash) {
                return new PasswordWriteResult(hash.encode(), null, null, null);
            }

            @Override
            public PasswordWriteResult unsupportedEncoding() {
                return new PasswordWriteResult(null, MigrationDeferralReason.DESTINATION_ENCODING_UNSUPPORTED, null, null);
            }

            @Override
            public PasswordWriteResult keyUnavailable() {
                return new PasswordWriteResult(null, MigrationDeferralReason.WRITE_KEY_UNAVAILABLE, null, null);
            }

            @Override
            public PasswordWriteResult rejected(PasswordPolicyViolation violation) {
                return new PasswordWriteResult(null, MigrationValidator.rejectionReason(violation), violation, null);
            }

            @Override
            public PasswordWriteResult admissionRejected(FailureReason cause) {
                if (!cause.appliesTo(FailureStage.ADMIT)) throw new IllegalArgumentException("Invalid admission failure");
                return new PasswordWriteResult(null, MigrationDeferralReason.ADMISSION_REJECTED, null, cause);
            }
        });
    }

    private final @Nullable String replacement;
    private final @Nullable MigrationDeferralReason deferralReason;
    private final @Nullable PasswordPolicyViolation violation;
    private final @Nullable FailureReason admissionFailure;

    private PasswordWriteResult(@Nullable String replacement, @Nullable MigrationDeferralReason deferralReason,
            @Nullable PasswordPolicyViolation violation, @Nullable FailureReason admissionFailure) {
        this.replacement = replacement;
        this.deferralReason = deferralReason;
        this.violation = violation;
        this.admissionFailure = admissionFailure;
    }

    /**
     * Indicates whether the writer generated a replacement awaiting persistence.
     *
     * @return true exactly when a replacement is available
     */
    public boolean written() {
        return replacement != null;
    }

    /**
     * Returns the newly generated credential. Do not log this value.
     *
     * @return bare PHC string, empty if the write was deferred
     */
    public Optional<String> replacement() {
        return Optional.ofNullable(replacement);
    }

    /**
     * Explains a deferred write. Only password length, destination policy, write key
     * availability and runtime admission can defer this operation.
     *
     * @return deferral reason, empty for a successful write
     */
    @Override
    public Optional<MigrationDeferralReason> deferralReason() {
        return Optional.ofNullable(deferralReason);
    }

    /**
     * Identifies a rejected password length or destination profile constraint.
     *
     * @return exact policy violation, empty for other outcomes
     */
    @Override
    public Optional<PasswordPolicyViolation> violation() {
        return Optional.ofNullable(violation);
    }

    /**
     * Identifies the runtime limit that prevented generation.
     *
     * @return admission cause exactly for {@link MigrationDeferralReason#ADMISSION_REJECTED}
     */
    @Override
    public Optional<FailureReason> admissionFailure() {
        return Optional.ofNullable(admissionFailure);
    }

    /** Returns a summary without the credential or its metadata. */
    @Override
    public String toString() {
        return "PasswordWriteResult[written=" + written() + ", deferralReason=" + deferralReason + "]";
    }
}
