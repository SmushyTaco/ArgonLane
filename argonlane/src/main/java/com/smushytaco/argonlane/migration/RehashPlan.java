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

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.internal.Access;
import com.smushytaco.argonlane.internal.Passwords;
import com.smushytaco.argonlane.internal.migration.bridge.MigrationResults;
import com.smushytaco.argonlane.password.PasswordBuffers;
import com.smushytaco.argonlane.password.PasswordEncoding;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PasswordProfile;

import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandles;
import java.nio.charset.Charset;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Optional;

/**
 * Short-lived write settings for one migration, including the selected public pepper ID.
 * Planning inspects metadata only. Use the plan immediately after authenticating the
 * original credential. It borrows the destination engine and stores no password or
 * opened key. Prefer {@link Argon2#verifyAndRehash(char[], PasswordHash)} for ordinary
 * verification and rotation within a single engine.
 */
public final class RehashPlan implements RehashEncoding {
    static {
        Access.PLANS.bind(MethodHandles.lookup(), RehashPlan::new);
    }

    /**
     * Records approved engine and route changes. Charset differences are already in the assessment.
     *
     * @param intent engine and route changes requested before approval
     * @return the approved plan, unchanged when neither change was requested
     */
    RehashPlan forMigration(MigrationIntent intent) {
        if (intent == MigrationIntent.NONE) return this;
        var reasons = EnumSet.noneOf(RehashReason.class);
        if (intent.engineChangeRequested())
            reasons.add(RehashReason.ENGINE_CHANGE);
        if (intent.routeChangeRequested())
            reasons.add(RehashReason.ROUTE_CHANGE);
        reasons.addAll(assessment.reasons());
        var decision = new RehashAssessment(reasons, true, assessment.reductions(), intent);
        return new RehashPlan(passwords, decision, target, saltLength, retained, sourceEncoding, destinationEncoding);
    }

    /** Executes the selected write only after the source authenticated this password. */
    MigrationResult migrate(MemorySegment password) {
        var write = passwords.writeReplacement(password, target, saltLength);
        return MigrationResults.planned(write, assessment, retained);
    }

    private final Passwords passwords;
    private final RehashAssessment assessment;
    private final Argon2Parameters target;
    private final int saltLength;
    private final boolean retained;
    private final PasswordEncoding sourceEncoding;
    private final PasswordEncoding destinationEncoding;

    /**
     * Describes the input considered by the policy.
     * @return original encoding or the binary marker
     */
    @Override
    public PasswordEncoding sourceEncoding() { return sourceEncoding; }

    /**
     * Describes the encoding authorized for the replacement.
     * @return planned encoding or the binary marker
     */
    @Override
    public PasswordEncoding destinationEncoding() { return destinationEncoding; }

    private void requireByteInputAllowed() {
        if (charsetChanged()) throw new IllegalStateException("Charset migration requires character input");
    }

    private Charset plannedCharset() {
        if (destinationEncoding instanceof PasswordEncoding.Text(Charset charset)) return charset;
        throw new IllegalStateException("Binary plans require byte input");
    }

    private Charset checkCharset(Charset charset) {
        var planned = plannedCharset();
        if (!planned.equals(PasswordBuffers.requireEncodable(charset)))
            throw new IllegalArgumentException("Charset differs from the planned destination");
        return planned;
    }

    RehashPlan(Passwords passwords, RehashAssessment assessment,
            Argon2Parameters target, int saltLength, boolean retained,
            PasswordEncoding sourceEncoding, PasswordEncoding destinationEncoding) {
        this.sourceEncoding = sourceEncoding;
        this.destinationEncoding = destinationEncoding;
        this.passwords = passwords;
        this.assessment = assessment;
        this.target = target;
        this.saltLength = saltLength;
        this.retained = retained;
    }

    /**
     * Returns the decision evaluated with the same write ID as the replacement.
     *
     * @return assessment against the configured destination
     */
    public RehashAssessment assessment() {
        return assessment;
    }

    /**
     * Indicates that mandatory key rotation preserves source settings because the target
     * lowers protected costs or the custom rehash policy declined a profile change.
     *
     * @return true when the replacement will preserve the original costs and sizes
     */
    public boolean retainsProfile() {
        return retained;
    }

    /**
     * Describes the exact settings selected for a write, including the pinned public
     * key identifier and any retained costs. Does not generate a salt or open a key.
     *
     * @return effective parameters and salt length
     * @throws IllegalArgumentException if the raw target cannot be represented as a PHC profile
     */
    public PasswordProfile replacementProfile() {
        return new PasswordProfile(target, saltLength);
    }

    /**
     * Checks representation, encoded length, verification policy and the runtime's total
     * workspace budget without opening a key or reserving memory. This does not guarantee
     * runtime admission or predict later configuration changes.
     *
     * @throws PasswordPolicyException if the selected profile fails destination policy
     * @throws ResourceLimitException if the workspace exceeds the configured budget
     * @throws IllegalStateException if the engine's runtime or fixed secret is closed
     */
    public void validateReplacement() {
        passwords.validateReplacement(target, saltLength);
    }

    /**
     * Applies an explicitly approved cross-encoder cost reduction to a retained rotation.
     * The configured destination replaces the retained profile using the already selected
     * key ID. A custom policy veto still preserves the source profile. This method does
     * not grant permission to remove a pepper or change the associated data.
     *
     * @return the adjusted plan, or this instance if no adjustment applies
     */
    RehashPlan withApprovedCostReduction() {
        return retained ? passwords.approvedReduction(this) : this;
    }

    /**
     * Writes only if the assessment recommends replacement. The caller must first
     * authenticate the password. A declined plan does no hashing or key lookup.
     *
     * @throws IllegalStateException if the plan requires character re-encoding
     * @param password borrowed verified password bytes
     * @return the new hash, or empty when no replacement was recommended
     * @throws PasswordPolicyException if a recommended write violates the destination policy
     */
    public Optional<PasswordHash> hashIfRecommended(byte[] password) {
        requireByteInputAllowed();
        Objects.requireNonNull(password);
        return assessment.recommended() ? Optional.of(passwords.replace(MemorySegment.ofArray(password), target, saltLength)) : Optional.empty();
    }

    /**
     * Writes the planned destination encoding only if recommended. A declined plan skips character encoding.
     *
     * @throws IllegalStateException for a binary plan
     * @param password borrowed verified password characters
     * @return the new hash, or empty when no replacement was recommended
     * @throws PasswordPolicyException if a recommended write violates the destination policy
     */
    public Optional<PasswordHash> hashIfRecommended(char[] password) {
        return writeIfRecommended(password, plannedCharset());
    }

    /**
     * Checks the supplied charset and writes the planned encoding only if recommended. A declined plan skips character encoding.
     *
     * @throws IllegalStateException for a binary plan
     * @throws IllegalArgumentException for a conflicting or decode-only charset
     * @param password borrowed, stable password characters
     * @param charset must match the planned destination charset
     * @return the new hash, or empty when no replacement was recommended
     * @throws PasswordPolicyException if a recommended write violates the destination policy
     */
    public Optional<PasswordHash> hashIfRecommended(char[] password, Charset charset) {
        return writeIfRecommended(password, checkCharset(charset));
    }

    private Optional<PasswordHash> writeIfRecommended(char[] password, Charset planned) {
        Objects.requireNonNull(password);
        return assessment.recommended() ? Optional.of(writeCharacters(password, planned)) : Optional.empty();
    }

    /**
     * Writes the selected profile with a fresh salt after independent authorization,
     * even when the assessment does not recommend rewriting. This operation does not
     * authenticate the password. Destination verification limits still apply.
     *
     * @throws IllegalStateException if the plan requires character re-encoding
     * @param password borrowed verified password bytes
     * @return replacement hash
     * @throws PasswordPolicyException if the destination cannot accept the replacement
     */
    public PasswordHash hashAfterApproval(byte[] password) {
        requireByteInputAllowed();
        return passwords.replace(MemorySegment.ofArray(password), target, saltLength);
    }

    /**
     * Writes the planned destination encoding after independent approval as described by {@link #hashAfterApproval(byte[])}.
     *
     * @throws IllegalStateException for a binary plan
     * @param password borrowed verified password characters
     * @return replacement hash
     * @throws PasswordPolicyException if the destination cannot accept the replacement
     */
    public PasswordHash hashAfterApproval(char[] password) {
        return writeCharacters(password, plannedCharset());
    }

    /**
     * Checks the supplied charset and writes the planned encoding after independent approval as described by {@link #hashAfterApproval(byte[])}.
     *
     * @throws IllegalStateException for a binary plan
     * @throws IllegalArgumentException for a conflicting or decode-only charset
     * @param password borrowed, stable password characters
     * @param charset must match the planned destination charset
     * @return replacement hash
     * @throws PasswordPolicyException if the destination cannot accept the replacement
     */
    @SuppressWarnings("UnusedReturnValue")
    public PasswordHash hashAfterApproval(char[] password, Charset charset) {
        return writeCharacters(password, checkCharset(charset));
    }

    private PasswordHash writeCharacters(char[] password, Charset planned) {
        return passwords.encodeForWrite(password, planned, bytes -> passwords.replace(bytes, target, saltLength));
    }
}
