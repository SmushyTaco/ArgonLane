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
import com.smushytaco.argonlane.exception.PepperProviderException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.internal.Access;
import com.smushytaco.argonlane.internal.Buffers;
import com.smushytaco.argonlane.internal.SensitiveRegion;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordBuffers;
import com.smushytaco.argonlane.password.PasswordEncoding;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandles;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Optional;

/**
 * Authenticates a PHC credential with a source engine and optionally replaces it
 * using a destination engine. Distinct engines request a rewrite even at equal
 * cost, since fixed secrets can differ without a public key ID. Using the same
 * instance performs ordinary upgrades unless a rewrite is explicitly requested.
 * Both text and parsed credentials exceeding the source PHC length limit fail
 * authentication before password conversion or copying. Metadata planning reports
 * {@link PasswordPolicyViolation#ENCODED_LENGTH}
 * before checking for a missing version.
 * Byte-array verification always reports binary input to the policy. For the corresponding
 * metadata decision use {@link #planRehash(PasswordHash, PasswordEncoding)} with
 * {@link PasswordEncoding#binary()}. The default metadata path uses the configured charsets.
 * A charset change requires character input and requests a rewrite even at equal cost.
 * If the destination cannot represent an authenticated password, the result defers
 * with {@link MigrationDeferralReason#DESTINATION_ENCODING_UNSUPPORTED}. Store any replacement
 * and its destination encoding together. PHC text omits charset metadata.
 * A temporary budget refusal while re-encoding an authenticated password defers the
 * replacement with {@link MigrationDeferralReason#ADMISSION_REJECTED}. A snapshot required
 * for source verification must succeed before any authentication outcome is available.
 * Both engines are borrowed and must remain usable throughout the operation.
 * Exceptions thrown by the destination {@link RehashPolicy} propagate unchanged
 * during planning and authenticated migration. Salt generator exceptions also
 * propagate unchanged when writing a replacement. A failure to select or open the
 * destination key defers the write with {@link MigrationDeferralReason#WRITE_KEY_UNAVAILABLE}.
 * This includes an already-closed secret returned by the destination keyring. A closed
 * secret returned by the source keyring raises {@link PepperProviderException} during
 * authentication. A closed runtime raises {@link IllegalStateException} before a keyring
 * lookup on that runtime.
 * Persist a replacement only if the original stored credential is still current.
 */
public final class PasswordMigration {
    private static final Access.Engine ENGINE_ACCESS = Access.ENGINE.get(MethodHandles.lookup());

    static {
        Access.ROUTED_TEXT.bind(MethodHandles.lookup(), PasswordMigration::verifySnapshot);
    }

    private final Argon2 source;
    private final Argon2 destination;
    private final MigrationPolicy policy;
    private final MigrationIntent intent;
    private final PasswordEncoding.Text originalEncoding;
    private final PasswordEncoding.Text replacementEncoding;

    /**
     * Returns the trusted encoding of the original credential.
     * @return source encoding
     */
    public Charset sourceCharset() { return originalEncoding.value(); }

    /**
     * Returns the encoding for newly written credentials.
     * @return destination encoding
     */
    public Charset destinationCharset() { return replacementEncoding.value(); }

    private boolean changesCharset() {
        return !originalEncoding.equals(replacementEncoding);
    }

    private PasswordMigration(Builder builder) {
        source = Objects.requireNonNull(builder.source, "source");
        destination = Objects.requireNonNull(builder.destination, "destination");
        policy = builder.policy;
        originalEncoding = builder.sourceEncoding;
        replacementEncoding = builder.destinationEncoding;
        intent = MigrationIntent.of(source != destination, builder.routeChanged);
    }

    /**
     * Checks records against a single engine's current profile. Reusing this migration
     * after an upgrade does not request another rewrite solely because of engine identity.
     *
     * @param engine borrowed verifier and writer
     * @return ordinary same-engine migration with default protections
     */
    public static PasswordMigration within(Argon2 engine) {
        return builder().source(engine).destination(engine).build();
    }

    /**
     * Migrates a legacy credential to a distinct writer. Even equal profiles can use
     * different secrets. Route the replacement to the destination on subsequent logins.
     *
     * @param source borrowed verifier for the original route
     * @param destination borrowed writer for the new route
     * @return cross-engine migration with default protections
     * @throws IllegalArgumentException if the same engine was supplied twice
     */
    public static PasswordMigration between(Argon2 source, Argon2 destination) {
        return betweenBuilder(source, destination).build();
    }

    /**
     * Requests an encoding transition with the same verifier and writer.
     * @param engine borrowed verifier and writer
     * @param sourceCharset encoding of the original record
     * @param destinationCharset encoding for replacements
     * @return a migration subject to ordinary profile protections
     */
    public static PasswordMigration within(Argon2 engine, Charset sourceCharset, Charset destinationCharset) {
        return builder().source(engine).destination(engine)
                .sourceCharset(sourceCharset).destinationCharset(destinationCharset).build();
    }

    /**
     * Configures separate engines and password encodings. Use {@link #within(Argon2, Charset, Charset)}
     * when the same engine performs both operations.
     * @param source borrowed verifier
     * @param sourceCharset original encoding
     * @param destination borrowed writer
     * @param destinationCharset replacement encoding
     * @return a cross-engine migration with default protections
     * @throws IllegalArgumentException if the same engine was supplied twice
     */
    public static PasswordMigration between(Argon2 source, Charset sourceCharset,
            Argon2 destination, Charset destinationCharset) {
        return betweenBuilder(source, destination)
                .sourceCharset(sourceCharset).destinationCharset(destinationCharset).build();
    }

    /**
     * Sets up a cross-engine migration before applying optional encoding overrides.
     *
     * @param source borrowed verifier
     * @param destination borrowed writer
     * @return a builder with distinct engines
     * @throws IllegalArgumentException if the same engine was supplied twice
     */
    private static Builder betweenBuilder(Argon2 source, Argon2 destination) {
        var migration = builder().source(source).destination(destination);
        if (source == destination) throw new IllegalArgumentException("Use within for a single engine");
        return migration;
    }

    /**
     * Starts a migration with all protection changes disabled.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Copies this route into an independent builder, preserving both borrowed engines,
     * permissions, encodings and the explicit route-change request.
     * @return a preconfigured builder
     */
    public Builder toBuilder() {
        return builder().source(source).destination(destination).sourceEncoding(originalEncoding)
                .destinationEncoding(replacementEncoding).policy(policy)
                .routeChanged(intent.routeChangeRequested());
    }

    /** Configures an immutable migration without selecting or opening any keys. */
    public static final class Builder {
        private @Nullable Argon2 source;
        private @Nullable Argon2 destination;
        private MigrationPolicy policy = MigrationPolicy.defaults();
        private boolean routeChanged;
        private PasswordEncoding.Text sourceEncoding = PasswordEncoding.UTF_8;
        private PasswordEncoding.Text destinationEncoding = PasswordEncoding.UTF_8;

        /**
         * Selects the trusted original encoding. Defaults to UTF-8.
         * @param value source encoding
         * @return this builder
         * @throws IllegalArgumentException for a decode-only charset
         */
        public Builder sourceCharset(Charset value) {
            return sourceEncoding(PasswordEncoding.text(value));
        }

        /**
         * Reuses a validated source encoding without creating a charset encoder.
         *
         * @param value text encoding for the source profile
         * @return this builder
         */
        public Builder sourceEncoding(PasswordEncoding.Text value) {
            sourceEncoding = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Selects the replacement encoding. Defaults to UTF-8 independently of the source.
         * @param value destination encoding
         * @return this builder
         * @throws IllegalArgumentException for a decode-only charset
         */
        public Builder destinationCharset(Charset value) {
            return destinationEncoding(PasswordEncoding.text(value));
        }

        /**
         * Reuses a validated destination encoding without creating a charset encoder.
         *
         * @param value text encoding for the destination profile
         * @return this builder
         */
        public Builder destinationEncoding(PasswordEncoding.Text value) {
            destinationEncoding = Objects.requireNonNull(value);
            return this;
        }


        private Builder() {}

        /**
         * Sets the verifier that understands the original credential.
         *
         * @param value source engine, which need not support writing
         * @return this builder
         */
        public Builder source(Argon2 value) {
            source = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Selects the writer for approved replacements.
         *
         * @param value destination engine
         * @return this builder
         */
        public Builder destination(Argon2 value) {
            destination = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Sets independent permissions for cross-engine protection changes.
         *
         * @param value migration policy
         * @return this builder
         */
        public Builder policy(MigrationPolicy value) {
            policy = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Requests replacement even for the same engine, for example to retire a route ID.
         * This signals a route change to the rehash policy and grants no additional permissions.
         *
         * @param value whether to request a rewrite of a current credential
         * @return this builder
         */
        public Builder routeChanged(boolean value) {
            routeChanged = value;
            return this;
        }

        /**
         * Creates a migration between the two borrowed engines.
         *
         * @return configured migration
         * @throws IllegalStateException if either engine is missing
         */
        public PasswordMigration build() {
            if (source == null || destination == null)
                throw new IllegalStateException("Both source and destination are required");
            return new PasswordMigration(this);
        }
    }

    /**
     * Checks the source's metadata constraints and fixed workspace budget before any
     * destination key selection or rehash callback. Temporary reservations and queue
     * pressure are evaluated only during execution. A recommended plan passes the writer's profile and
     * budget checks. Neither historical key availability nor a password match can
     * be established from metadata. Use plans only after successful authentication.
     * <p>
     * Consult {@link MigrationDecision#sourceViolation()} for a source metadata rejection.
     *
     * @param stored original credential
     * @return typed planning outcome, including the selected plan or deferral details
     * @throws IllegalStateException if write key selection encounters a closed destination runtime
     */
    public MigrationDecision planRehash(PasswordHash stored) {
        return planRehash(stored, originalEncoding);
    }

    /**
     * Plans for opaque bytes or a trusted per-record character encoding. Characters
     * retain the configured writer charset. Opaque bytes cannot be transcoded.
     * @param stored original credential
     * @param encoding original input description
     * @return metadata decision without authentication
     * @throws IllegalStateException if a binary plan would require a charset transition
     */
    @SuppressWarnings("resource")
    public MigrationDecision planRehash(PasswordHash stored, PasswordEncoding encoding) {
        if (encoding.isBinary()) requireSameCharset();
        var check = ENGINE_ACCESS.passwords(source).checkSource(stored);
        if (check.violation() != null) return MigrationDecision.disallowed(check.violation());
        var parameters = Objects.requireNonNull(check.parameters());
        if (source.runtime().workspaceMemoryBudget() instanceof MemorySize budget
                && source.runtime().workspaceCharge(parameters).isGreaterThan(budget))
            return MigrationDecision.sourceBudgetExceeded();
        return decision(stored, parameters, false, encoding).preflight();
    }

    /**
     * Plans a migration with a per-record source encoding. The destination stays fixed.
     * This metadata check neither authenticates nor tests character representability.
     * @param stored original credential
     * @param charset trusted original encoding
     * @return the same decision used by the matching per-record authentication route
     * @throws IllegalArgumentException if the encoding is decode-only
     */
    public MigrationDecision planRehash(PasswordHash stored, Charset charset) {
        return planRehash(stored, PasswordEncoding.text(charset));
    }

    /**
     * Tests ordinary framework upgrade eligibility using a per-record source encoding.
     * A charset transition requires credential-aware migration and returns false.
     * @param stored unprefixed PHC credential
     * @param charset trusted original encoding
     * @return whether a separate ordinary encode call can perform the rewrite
     * @throws IllegalArgumentException if the encoding is decode-only
     */
    public boolean canUpgradeAutomatically(String stored, Charset charset) {
        return canUpgradeAutomatically(stored, PasswordEncoding.text(charset));
    }

    /**
     * Tests whether a framework can safely use a separate ordinary encode call.
     * Requires a compatible password limit and a replacement with the writer's
     * standard profile. This hint does not authenticate or reserve a write key.
     *
     * @param stored unprefixed PHC credential
     * @return whether an automatic rewrite is recommended and preflight succeeded
     */
    public boolean canUpgradeAutomatically(String stored) {
        return canUpgradeAutomatically(stored, originalEncoding);
    }

    /**
     * Checks ordinary rewrite eligibility for binary input or a per-record charset.
     * @param stored unprefixed PHC text
     * @param encoding trusted input description
     * @return false for any required character conversion or refused rewrite
     */
    public boolean canUpgradeAutomatically(String stored, PasswordEncoding encoding) {
        Objects.requireNonNull(stored);
        if (!automaticUpgradeAllowed(encoding)) return false;
        var parsed = ENGINE_ACCESS.passwords(source).parseForVerification(stored);
        return parsed != null && recommendsOrdinaryRewrite(parsed, encoding);
    }

    /**
     * Checks an already parsed credential using the configured source encoding.
     * This hint does not authenticate the password or reserve a write key.
     * @param stored parsed PHC credential
     * @return whether a separate ordinary encode call can perform the recommended rewrite
     */
    public boolean canUpgradeAutomatically(PasswordHash stored) {
        return canUpgradeAutomatically(stored, originalEncoding);
    }

    /**
     * Checks an already parsed credential using its original charset.
     * @param stored parsed PHC credential
     * @param charset trusted original encoding
     * @return false if conversion is required or an ordinary rewrite is unsuitable
     * @throws IllegalArgumentException if the encoding is decode-only
     */
    public boolean canUpgradeAutomatically(PasswordHash stored, Charset charset) {
        return canUpgradeAutomatically(stored, PasswordEncoding.text(charset));
    }

    /**
     * Checks an already parsed credential with binary input or a per-record charset.
     * The same limits and rewrite policy apply as for PHC text.
     * @param stored parsed PHC credential
     * @param encoding trusted input description
     * @return whether the writer's ordinary profile can perform the recommended rewrite
     */
    public boolean canUpgradeAutomatically(PasswordHash stored, PasswordEncoding encoding) {
        return !ENGINE_ACCESS.passwords(source).exceedsEncodedLength(stored)
                && automaticUpgradeAllowed(encoding) && recommendsOrdinaryRewrite(stored, encoding);
    }

    private boolean automaticUpgradeAllowed(PasswordEncoding encoding) {
        if (encoding.isBinary() ? changesCharset() : !encoding.equals(replacementEncoding)) return false;
        return source.verificationPolicy().maxPasswordSize().toBytes()
                <= destination.verificationPolicy().maxPasswordSize().toBytes();
    }

    private boolean recommendsOrdinaryRewrite(PasswordHash stored, PasswordEncoding encoding) {
        var decision = planRehash(stored, encoding);
        return decision.status() == MigrationDecision.Status.RECOMMENDED
                && !decision.plan().orElseThrow().retainsProfile();
    }

    /**
     * Authenticates using the configured source encoding before considering any write.
     * Source service failures propagate. A refused replacement preserves authentication.
     *
     * @param password caller-owned characters, never modified
     * @param stored bare PHC credential
     * @return outcome with an unprefixed replacement only on migration
     * @throws IllegalArgumentException for malformed UTF-16 during encoding
     */
    public MigrationResult verifyAndMigrate(char[] password, String stored) {
        var parsed = parseText(password, stored);
        return parsed == null ? MigrationResult.failed() : verifyAndMigrate(password, parsed);
    }

    /**
     * Authenticates using the configured source encoding before considering any write.
     * Source service failures propagate. A refused replacement preserves authentication.
     *
     * @param password caller-owned characters, never modified
     * @param stored parsed source credential
     * @return outcome with an unprefixed replacement only on migration
     * @throws IllegalArgumentException for malformed UTF-16 during encoding
     */
    public MigrationResult verifyAndMigrate(char[] password, PasswordHash stored) {
        if (ENGINE_ACCESS.passwords(source).exceedsEncodedLength(stored)) return MigrationResult.failed();
        long limit = source.verificationPolicy().maxPasswordSize().toBytes();
        if (!changesCharset())
            return Buffers.encoded(snapshotAccount(), password, sourceCharset(), limit, bytes -> authenticate(bytes, stored, null, originalEncoding),
                    MigrationResult::failed, MigrationResult::failed);
        // Only copy an unusually long source for transcoding if it fits the encoded byte limit.
        // Re-encode the private snapshot so authentication and replacement use identical characters.
        var account = ENGINE_ACCESS.temporaryAccount(source.runtime());
        if (password.length > limit) {
            if (sourceCharset() == StandardCharsets.UTF_8) return MigrationResult.failed();
            boolean fits = Buffers.encoded(account, password, sourceCharset(), limit,
                    _ -> true, () -> false, () -> false);
            if (!fits) return MigrationResult.failed();
        }
        char[] snapshot = password.clone();
        try {
            return Buffers.encoded(account, snapshot, sourceCharset(), limit,
                    bytes -> authenticate(bytes, stored, snapshot, originalEncoding),
                    MigrationResult::failed, MigrationResult::failed);
        } finally {
            PasswordBuffers.wipe(snapshot);
        }
    }

    private @Nullable PasswordHash parseText(char[] password, String stored) {
        int minimumBytes = sourceCharset() == StandardCharsets.UTF_8 ? password.length : 0;
        return ENGINE_ACCESS.passwords(source).parseForVerification(stored, minimumBytes);
    }

    /** The router owns and wipes the private copy, including across a charset change. */
    private MigrationResult verifySnapshot(char[] password, String stored, long utf8Bytes) {
        var parsed = parseText(password, stored);
        if (parsed == null) return MigrationResult.failed();
        char[] original = changesCharset() ? password : null;
        var account = original == null ? snapshotAccount() : ENGINE_ACCESS.temporaryAccount(source.runtime());
        return Buffers.encodedSnapshot(account, password, sourceCharset(), utf8Bytes,
                source.verificationPolicy().maxPasswordSize().toBytes(),
                bytes -> authenticate(bytes, parsed, original, originalEncoding),
                MigrationResult::failed);
    }

    private PasswordMigration reading(Charset charset) {
        if (charset == sourceCharset()) return this;
        var encoding = PasswordEncoding.text(charset);
        return originalEncoding.equals(encoding) ? this : toBuilder().sourceEncoding(encoding).build();
    }

    /**
     * Overrides only the original encoding for this call. The configured writer encoding still applies.
     * @param password caller-owned characters
     * @param charset trusted source encoding
     * @param stored bare PHC credential
     * @return authentication and replacement outcome
     */
    public MigrationResult verifyAndMigrate(char[] password, Charset charset, String stored) {
        return reading(charset).verifyAndMigrate(password, stored);
    }

    /**
     * Overrides only the original encoding for this call. The configured writer encoding still applies.
     * @param password caller-owned characters
     * @param charset trusted source encoding
     * @param stored parsed credential
     * @return authentication and replacement outcome
     */
    public MigrationResult verifyAndMigrate(char[] password, Charset charset, PasswordHash stored) {
        return reading(charset).verifyAndMigrate(password, stored);
    }

    private void requireSameCharset() {
        if (changesCharset()) throw new IllegalStateException("Charset migration requires character input");
    }

    /**
     * Authenticates the original password bytes before considering any write.
     * Source service failures propagate. A refused replacement preserves authentication.
     *
     * @throws IllegalStateException if the migration requires re-encoding characters
     * @param password caller-owned bytes, never modified
     * @param stored bare PHC credential
     * @return outcome with an unprefixed replacement only on migration
     */
    public MigrationResult verifyAndMigrate(byte[] password, String stored) {
        requireSameCharset();
        var parsed = ENGINE_ACCESS.passwords(source).parseForVerification(stored, password.length);
        return parsed == null ? MigrationResult.failed() : verifyAndMigrate(password, parsed);
    }

    /**
     * Authenticates the original password bytes before considering any write.
     * Source service failures propagate. A refused replacement preserves authentication.
     *
     * @throws IllegalStateException if the migration requires re-encoding characters
     * @param password caller-owned bytes, never modified
     * @param stored parsed source credential
     * @return outcome with an unprefixed replacement only on migration
     */
    public MigrationResult verifyAndMigrate(byte[] password, PasswordHash stored) {
        requireSameCharset();
        var reader = ENGINE_ACCESS.passwords(source);
        if (reader.exceedsEncodedLength(stored) || reader.exceedsPasswordLength(password.length))
            return MigrationResult.failed();
        return Buffers.snapshot(snapshotAccount(), password,
                bytes -> authenticate(bytes, stored, null, PasswordEncoding.binary()));
    }

    // A single snapshot can serve two runtimes. Honor the stricter policy for its entire lifetime.
    @SuppressWarnings("resource")
    private SensitiveRegion.Account snapshotAccount() {
        var read = source.runtime().temporaryMemoryLock();
        var write = destination.runtime().temporaryMemoryLock();
        return ENGINE_ACCESS.temporaryAccount(read == MemoryLock.OFF || write == MemoryLock.REQUIRED
                ? destination.runtime() : source.runtime());
    }

    private MigrationResult authenticate(MemorySegment password, PasswordHash stored, char @Nullable [] original,
            PasswordEncoding encoding) {
        var reader = ENGINE_ACCESS.passwords(source);
        var parameters = reader.authenticate(password, stored).parameters();
        if (parameters == null) return MigrationResult.failed();

        var decision = decision(stored, parameters, true, encoding);
        boolean current = decision.status() == MigrationDecision.Status.CURRENT;
        if (current || decision.status() == MigrationDecision.Status.DEFERRED) {
            var status = current ? MigrationStatus.CURRENT : MigrationStatus.DEFERRED;
            return new MigrationResult(status, Optional.empty(), decision.deferralReason(), decision.violation(),
                    decision.admissionFailure(), decision.reductions(), false, decision.assessment());
        }
        var plan = decision.plan().orElseThrow();
        if (original == null) return plan.migrate(password);
        return Buffers.encoded(ENGINE_ACCESS.temporaryAccount(destination.runtime()), original, destinationCharset(), destination.verificationPolicy().maxPasswordSize().toBytes(),
                plan::migrate,
                () -> MigrationResult.deferred(MigrationDeferralReason.PASSWORD_TOO_LONG,
                        decision.reductions(), decision.assessment()),
                () -> MigrationResult.deferred(MigrationDeferralReason.DESTINATION_ENCODING_UNSUPPORTED,
                        decision.reductions(), decision.assessment()),
                refused -> MigrationResult.admissionRejected(refused.reason(), decision.reductions(), decision.assessment()));
    }

    private MigrationDecision decision(PasswordHash hash, Argon2Parameters parameters, boolean live,
            PasswordEncoding encoding) {
        var targetEncoding = encoding.isBinary() ? encoding : replacementEncoding;
        boolean separate = source != destination;
        boolean rewrite = intent.requestsMigration(!encoding.equals(targetEncoding));
        if (source.usesPepper(hash) && !destination.usesPepper() && !policy.allowPepperRemoval())
            return MigrationDecision.defer(MigrationDeferralReason.PEPPER_REMOVAL);
        if (!parameters.associatedData().equals(destination.parameters().associatedData())
                && !policy.allowAssociatedDataChange())
            return MigrationDecision.defer(MigrationDeferralReason.ASSOCIATED_DATA_CHANGE);
        Argon2Parameters target;
        try {
            target = ENGINE_ACCESS.passwords(destination).writeParameters(destination.parameters(), live);
        } catch (ResourceLimitException busy) {
            return MigrationDecision.admissionRejected(busy.reason());
        } catch (PepperProviderException _) {
            return MigrationDecision.defer(MigrationDeferralReason.WRITE_KEY_UNAVAILABLE);
        }
        var plan = ENGINE_ACCESS.passwords(destination).plan(hash, parameters, target, intent, encoding, targetEncoding);
        var assessment = plan.assessment();
        if (!rewrite && !assessment.recommended() && assessment.reasons().isEmpty())
            return MigrationDecision.selected(plan);
        boolean explicit = assessment.reasons().contains(RehashReason.CUSTOM_POLICY);
        if (destination.verificationPolicy().rehashPolicy().isPresent()
                && !explicit && !assessment.requiresKeyRotation())
            return MigrationDecision.defer(MigrationDeferralReason.POLICY_DECLINED, assessment, intent);
        if (assessment.wouldDowngrade() && !explicit) {
            if (separate && policy.allowCrossEngineCostReduction()) {
                plan = plan.withApprovedCostReduction();
            } else if (!plan.retainsProfile()) {
                return MigrationDecision.defer(MigrationDeferralReason.COST_REDUCTION, assessment, intent);
            }
        }
        return MigrationDecision.selected(plan.forMigration(intent));
    }
}
