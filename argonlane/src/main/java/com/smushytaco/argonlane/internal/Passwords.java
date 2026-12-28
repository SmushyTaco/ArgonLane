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

package com.smushytaco.argonlane.internal;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.exception.AdmissionTimeoutException;
import com.smushytaco.argonlane.exception.PasswordPolicyException;
import com.smushytaco.argonlane.exception.PepperProviderException;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.internal.jfr.Events;
import com.smushytaco.argonlane.internal.migration.MigrationRules;
import com.smushytaco.argonlane.internal.migration.ProfileComparison;
import com.smushytaco.argonlane.lowlevel.Argon2LowLevel;
import com.smushytaco.argonlane.migration.*;
import com.smushytaco.argonlane.password.*;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandles;
import java.nio.charset.Charset;
import java.util.EnumSet;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

/** Internal password operations and policy checks bound to a single engine. */
public final class Passwords {
    private static final Access.Engine ENGINE_ACCESS = Access.ENGINE.get(MethodHandles.lookup());
    private static final Access.Memory MEMORY_ACCESS = Access.MEMORY.get(MethodHandles.lookup());
    private static final Access.Plans PLANS_ACCESS = Access.PLANS.get(MethodHandles.lookup());
    private static final Function<PasswordHash, MemorySegment> SALTS_ACCESS = Access.SALTS.get(MethodHandles.lookup());
    private static final Access.TagCopy<PasswordHash> TAG_COPY_ACCESS = Access.TAG_COPY.get(MethodHandles.lookup());
    private static final Access.RecordFactory RECORDS_ACCESS = Access.RECORDS.get(MethodHandles.lookup());
    private static final Access.Writes WRITES_ACCESS = Access.WRITES.get(MethodHandles.lookup());

    private final Argon2 engine;
    private final VerificationPolicy policy;
    /** Exact default PHC profile, even when raw derivations allow variable lengths. */
    private final Argon2Parameters verificationParameters;
    // Immutable metadata only. Each request still compares its own tag before returning this value.
    private final Authentication configuredMatch;

    /** Immutable outcome for an exact match under the default policy. */
    private static final RehashAssessment UNCHANGED = new RehashAssessment(Set.of(), false, Set.of());

    /** Binds password operations to the supplied engine. */
    public Passwords(Argon2 engine) {
        this.engine = engine;
        this.policy = engine.verificationPolicy();
        verificationParameters = Phc.normalizeOutputLength(engine.parameters());
        configuredMatch = new Authentication(MATCH, verificationParameters);
    }

    /**
     * Parses a bounded source record. Only parser failures are treated as malformed.
     * @param encoded stored PHC text
     * @return the parsed record, or null for oversized or malformed input
     */
    public @Nullable PasswordHash parseForVerification(String encoded) {
        return parseForVerification(encoded, 0);
    }

    /**
     * Rejects known oversized migration inputs before decoding or copying. A character count
     * is a valid lower bound for UTF-8 but may overestimate the length in a legacy charset.
     * @param encoded stored PHC text
     * @param minimumPasswordBytes known lower bound on encoded password length, or zero if unknown
     * @return the parsed record, or null if either bound fails or parsing fails
     */
    public @Nullable PasswordHash parseForVerification(String encoded, int minimumPasswordBytes) {
        if (exceedsEncodedLength(encoded.length()) || exceedsPasswordLength(minimumPasswordBytes)) return null;
        return Phc.tryParse(encoded);
    }

    /**
     * Classifies a rejected PHC record after the single-argument parsing method returns null.
     * @param encoded original stored text
     * @return the encoded length violation or malformed record result
     */
    public Verification recordFailure(String encoded) {
        return exceedsEncodedLength(encoded.length()) ? ENCODED_TOO_LONG : MALFORMED;
    }

    /** Checks the cached PHC length before copying or encoding a password. */
    public boolean exceedsEncodedLength(PasswordHash stored) {
        return exceedsEncodedLength(stored.encodedLength());
    }

    /**
     * Tests the password byte ceiling without choosing a rejection outcome.
     * @param bytes encoded length or a known lower bound in bytes
     * @return whether the input exceeds the inclusive policy limit
     */
    public boolean exceedsPasswordLength(long bytes) {
        return bytes > policy.maxPasswordSize().toBytes();
    }

    private boolean exceedsEncodedLength(int length) {
        return length > policy.maxEncodedLength();
    }

    /** Keep lifecycle errors outside the provider handler, including after a salt callback. */
    @SuppressWarnings("resource")
    private Optional<Secret> open(KeyId id) {
        ENGINE_ACCESS.checkOpen(engine);
        Optional<Secret> key;
        try {
            var ring = Objects.requireNonNull(ENGINE_ACCESS.ring(engine));
            key = Objects.requireNonNull(ring.open(id));
        } catch (RuntimeException _) {
            throw Events.failure(new PepperProviderException());
        }
        if (key.isPresent() && key.orElseThrow().isClosed())
            throw Events.failure(new PepperProviderException());
        return key;
    }

    /** Check the runtime before consulting the write keyring, even for metadata-only plans. */
    private KeyId current(boolean live) {
        ENGINE_ACCESS.checkOpen(engine);
        return ENGINE_ACCESS.selectKey(engine.runtime(), live, () -> {
            try {
                KeyId id = Objects.requireNonNull(ENGINE_ACCESS.ring(engine)).currentKeyId();
                if (!id.isEmpty()) return id;
            } catch (RuntimeException _) {
                // Provider messages and causes can contain sensitive details.
                throw Events.failure(new PepperProviderException());
            }
            throw Events.failure(new PepperProviderException());
        });
    }

    /** Checks the stored salt bounds before copying any caller-provided salt. */
    private boolean rejectsSaltLength(int length) {
        return Phc.invalidSaltLength(length) || length > policy.maxSaltLength();
    }

    private @Nullable PasswordPolicyViolation violation(Argon2Parameters p, Argon2Parameters target, int saltLength) {
        if (!target.associatedData().equals(p.associatedData())) return PasswordPolicyViolation.ASSOCIATED_DATA;
        if (policy.allowedAlgorithms().isEmpty() ? p.algorithm() != target.algorithm()
                : !policy.allowedAlgorithms().contains(p.algorithm())) return PasswordPolicyViolation.ALGORITHM;
        if (policy.allowedVersions().isEmpty() ? p.version() != target.version()
                : !policy.allowedVersions().contains(p.version())) return PasswordPolicyViolation.VERSION;
        if (p.memory().isGreaterThan(policy.maxMemory())) return PasswordPolicyViolation.MEMORY_COST;
        if (p.iterations() > policy.maxIterations()) return PasswordPolicyViolation.ITERATIONS;
        if (p.parallelism() > policy.maxParallelism()) return PasswordPolicyViolation.PARALLELISM;
        if (rejectsSaltLength(saltLength)) return PasswordPolicyViolation.SALT_LENGTH;
        long length = Phc.effectiveOutputLength(p);
        if (Phc.invalidTagLength(length) || length > policy.maxTagLength()) return PasswordPolicyViolation.OUTPUT_LENGTH;
        return null;
    }

    private void validate(Argon2Parameters p, int saltLength) {
        long length = Phc.effectiveOutputLength(p);
        var violation = violation(p, engine.parameters(), saltLength);
        if (violation != null) throw new PasswordPolicyException(violation);
        int encoded = Phc.encodedLength(p.algorithm(), p.version(), p.fields(), saltLength, (int) length);
        if (exceedsEncodedLength(encoded)) throw new PasswordPolicyException(PasswordPolicyViolation.ENCODED_LENGTH);
    }

    /** Resolves the write profile with the requested key availability checks. */
    public Argon2Parameters writeParameters(Argon2Parameters p, boolean live) {
        return ENGINE_ACCESS.ring(engine) == null ? p : p.toBuilder().keyId(current(live)).build();
    }

    /** Checks that this engine can accept the configured write profile. */
    public void validateTarget() {
        validateReplacement(writeParameters(engine.parameters(), false), engine.saltLength());
    }

    /** Checks a replacement profile and salt length before writing. */
    public void validateReplacement(Argon2Parameters target, int saltLength) {
        preflight(target, saltLength, false);
    }

    /** Check the pinned target before opening its key. Only live refusals count as rejections. */
    private void preflight(Argon2Parameters target, int saltLength, boolean live) {
        ENGINE_ACCESS.checkOpen(engine);
        validate(target, saltLength);
        var runtime = engine.runtime();
        long bytes = Access.workspaceBytes(target);
        ENGINE_ACCESS.checkBudget(runtime, bytes, ENGINE_ACCESS.workspaceChargeBytes(runtime, bytes), live);
    }

    /** Reject a PHC write before allocating any over-limit password encoding. */
    public <T> T encodeForWrite(char[] password, Charset charset, Function<MemorySegment, T> action) {
        return Buffers.encoded(ENGINE_ACCESS.temporaryAccount(engine.runtime()), password, charset, policy.maxPasswordSize().toBytes(), action,
                () -> { throw new PasswordPolicyException(PasswordPolicyViolation.PASSWORD_LENGTH); },
                Buffers::malformedPassword);
    }

    /** Checks the encoded length before selecting a key or requesting a salt. */
    private void checkPasswordLength(MemorySegment password) {
        policy.checkPasswordLength(password.byteSize());
    }

    /** Pins the public salt across key selection, derivation, listener callbacks and PHC encoding. */
    private byte[] snapshotSalt(byte[] salt) {
        if (rejectsSaltLength(salt.length))
            throw new PasswordPolicyException(PasswordPolicyViolation.SALT_LENGTH);
        return salt.clone();
    }

    /** Select a single write key and validate the complete PHC profile before requesting random bytes. */
    public PasswordHash hash(MemorySegment password) {
        checkPasswordLength(password);
        return replaceWithinLimit(password, writeParameters(engine.parameters(), true), engine.saltLength());
    }

    /** Generates a replacement credential with a fresh salt. */
    public PasswordHash replace(MemorySegment password, Argon2Parameters target, int saltLength) {
        checkPasswordLength(password);
        return replaceWithinLimit(password, target, saltLength);
    }

    /** Checks the selected profile after bounding the password, before drawing a fresh salt. */
    private PasswordHash replaceWithinLimit(MemorySegment password, Argon2Parameters target, int saltLength) {
        preflight(target, saltLength, true);
        return hashValidated(password, freshSalt(saltLength), target);
    }

    /** Isolates salt bytes from the application-provided random source. */
    private byte[] freshSalt(int saltLength) {
        return snapshotSalt(engine.generateSalt(saltLength));
    }

    /**
     * Bounds a verified binary password before snapshotting it for a write.
     * @param password externally authenticated bytes borrowed for this call
     * @return a replacement or a typed deferral
     */
    public PasswordWriteResult writeVerified(byte[] password) {
        if (exceedsPasswordLength(password.length)) return passwordTooLong();
        return Buffers.snapshot(ENGINE_ACCESS.temporaryAccount(engine.runtime()), password, this::writeBounded,
                refused -> WRITES_ACCESS.admissionRejected(refused.reason()));
    }

    /**
     * Encodes verified text within the write policy's byte limit.
     * @param password externally authenticated characters borrowed for this call
     * @param charset destination encoding
     * @return a replacement or a typed deferral
     */
    public PasswordWriteResult writeVerified(char[] password, Charset charset) {
        return Buffers.encoded(ENGINE_ACCESS.temporaryAccount(engine.runtime()), password, charset,
                policy.maxPasswordSize().toBytes(), this::writeBounded, Passwords::passwordTooLong,
                WRITES_ACCESS::unsupportedEncoding, refused -> WRITES_ACCESS.admissionRejected(refused.reason()));
    }

    /** Reports the same length refusal for binary, encoded and migration writes. */
    private static PasswordWriteResult passwordTooLong() {
        return WRITES_ACCESS.rejected(PasswordPolicyViolation.PASSWORD_LENGTH);
    }

    /** Selects one write key only after the snapshot or encoder has enforced the byte limit. */
    private PasswordWriteResult writeBounded(MemorySegment password) {
        Argon2Parameters target;
        try {
            target = writeParameters(engine.parameters(), true);
        } catch (ResourceLimitException busy) {
            return WRITES_ACCESS.admissionRejected(busy.reason());
        } catch (PepperProviderException _) {
            return WRITES_ACCESS.keyUnavailable();
        }
        return writeWithinLimit(password, target, engine.saltLength());
    }

    /** Checks the destination byte limit independently of the migration source's policy. */
    public PasswordWriteResult writeReplacement(MemorySegment password, Argon2Parameters target, int saltLength) {
        if (exceedsPasswordLength(password.byteSize())) return passwordTooLong();
        return writeWithinLimit(password, target, saltLength);
    }

    /** Only actual write refusals defer migration. The application's salt source runs outside both handlers. */
    private PasswordWriteResult writeWithinLimit(MemorySegment password, Argon2Parameters target, int saltLength) {
        try {
            preflight(target, saltLength, true);
        } catch (PasswordPolicyException refused) {
            return WRITES_ACCESS.rejected(refused.violation());
        } catch (ResourceLimitException rejected) {
            return WRITES_ACCESS.admissionRejected(rejected.reason());
        }
        var salt = freshSalt(saltLength);
        try {
            return WRITES_ACCESS.generated(hashValidated(password, salt, target));
        } catch (PepperProviderException _) {
            return WRITES_ACCESS.keyUnavailable();
        } catch (ResourceLimitException | AdmissionTimeoutException rejected) {
            return WRITES_ACCESS.admissionRejected(rejected.reason());
        }
    }

    /** Hashes with the supplied salt and selected write parameters. */
    public PasswordHash hash(MemorySegment password, byte[] salt, Argon2Parameters p, boolean custom) {
        checkPasswordLength(password);
        var snapshot = snapshotSalt(salt);
        var target = writeParameters(p, true);
        if (custom && !p.keyId().isEmpty() && !p.keyId().equals(target.keyId()))
            throw new IllegalArgumentException("Custom key ID differs from the current write key");
        preflight(target, snapshot.length, true);
        return hashValidated(password, snapshot, target);
    }

    /** Consumes the private salt snapshot after key selection and write policy validation. */
    private PasswordHash hashValidated(MemorySegment password, byte[] salt, Argon2Parameters p) {
        int length = Math.toIntExact(Phc.effectiveOutputLength(p));
        var inputSalt = MemorySegment.ofArray(salt);
        byte[] derived;
        if (ENGINE_ACCESS.ring(engine) == null) {
            var selected = ENGINE_ACCESS.fixed(engine, p);
            derived = tag(selected, password, inputSalt, length);
        } else {
            derived = keyedTag(p, password, inputSalt, length)
                    .orElseThrow(() -> Events.failure(new PepperProviderException()));
        }
        return finishWrite(p, salt, derived, RECORDS_ACCESS);
    }

    /** Holds one admission across historical or write-key lookup, hashing and secret closure. */
    private Optional<byte[]> keyedTag(Argon2Parameters p, MemorySegment password, MemorySegment salt, int length) {
        return withKey(p, (low, pool, call, charge) ->
                MEMORY_ACCESS.admittedTag(low, pool, call, password, salt, length, charge));
    }

    /** One admitted operation on the selected engine, bounded by the pepper lease. */
    @FunctionalInterface
    private interface KeyedAction<T> {
        /** Use the leased key for one derivation or comparison. */
        T run(Argon2LowLevel low, MemorySegment pool,
                Access.Operation call, long charge);
    }

    private <T> Optional<T> withKey(Argon2Parameters p, KeyedAction<T> action) {
        var runtime = engine.runtime();
        long bytes = Access.workspaceBytes(p);
        long charge = ENGINE_ACCESS.workspaceChargeBytes(runtime, bytes);
        return ENGINE_ACCESS.execute(runtime, bytes, charge, true, (pool, call, admittedCharge) -> {
            var key = ENGINE_ACCESS.openKey(runtime, () -> open(p.keyId()));
            if (key.isEmpty()) return Optional.empty();
            try (var pepper = key.orElseThrow()) {
                var fixed = ENGINE_ACCESS.derive(engine, p, pepper);
                return Optional.of(action.run(fixed.lowLevel(), pool, call, admittedCharge));
            }
        });
    }

    /** Transfers private arrays to the record, erasing an unclaimed tag even if construction fails. */
    static PasswordHash finishWrite(Argon2Parameters p, byte[] salt, byte[] tag, Access.RecordFactory factory) {
        boolean transferred = false;
        try {
            var passwordHash = factory.create(p, salt, tag);
            transferred = true;
            return passwordHash;
        } finally {
            if (!transferred) PasswordBuffers.wipe(tag);
        }
    }

    // Immutable results shared by the text, binary and parsed-record entry points.

    /** Result for an invalid credential representation. */
    public static final Verification MALFORMED = new Verification(VerificationStatus.MALFORMED);

    /** Result for an input the selected encoding cannot represent. */
    public static final Verification UNMAPPABLE = new Verification(VerificationStatus.UNMAPPABLE);

    /** Result for a password exceeding the configured length limit. */
    public static final Verification PASSWORD_TOO_LONG = disallowed(PasswordPolicyViolation.PASSWORD_LENGTH);

    /** Result for a credential exceeding the encoded length limit. */
    public static final Verification ENCODED_TOO_LONG = disallowed(PasswordPolicyViolation.ENCODED_LENGTH);
    private static final Verification MATCH = new Verification(VerificationStatus.MATCH);
    private static final Authentication MISMATCH = Authentication.failed(new Verification(VerificationStatus.MISMATCH));
    private static final Authentication UNKNOWN_KEY =
            Authentication.failed(new Verification(VerificationStatus.UNKNOWN_KEY_ID));

    /** Carries a verification failure through an upgrade without writing a replacement. */
    public static UpgradeResult failedUpgrade(Verification failure) {
        return new UpgradeResult(failedAssessment(failure), Optional.empty(), false);
    }

    /** Carries a verification failure through an assessment without a rehash decision. */
    public static AssessedVerification failedAssessment(Verification failure) {
        return new AssessedVerification(failure.status(), Optional.empty(), failure.violation());
    }

    /** Combines successful verification with a rehash assessment. */
    private static AssessedVerification matched(RehashAssessment assessment) {
        return new AssessedVerification(VerificationStatus.MATCH, Optional.of(assessment));
    }

    private static Verification disallowed(PasswordPolicyViolation violation) {
        return new Verification(VerificationStatus.DISALLOWED, Optional.of(violation));
    }

    /**
     * Source metadata checked before looking up any key.
     *
     * @param parameters resolved parameters exactly for permitted records
     * @param violation first rejected constraint, absent for permitted records
     */
    public record SourceCheck(@Nullable Argon2Parameters parameters, @Nullable PasswordPolicyViolation violation) {}

    /** Check the record length before resolving metadata for a migration plan. */
    public SourceCheck checkSource(PasswordHash stored) {
        if (exceedsEncodedLength(stored))
            return new SourceCheck(null, PasswordPolicyViolation.ENCODED_LENGTH);
        return checkMetadata(stored);
    }

    /** Applies the remaining source checks to planning and authentication. */
    private SourceCheck checkMetadata(PasswordHash stored) {
        if (!stored.hasExplicitVersion() && policy.versionlessAs().isEmpty())
            return new SourceCheck(null, PasswordPolicyViolation.MISSING_VERSION);
        var p = effective(stored);
        var rejected = violation(p, engine.parameters(), stored.saltLength());
        if (rejected != null) return new SourceCheck(null, rejected);
        if (ENGINE_ACCESS.ring(engine) != null && p.keyId().isEmpty() && !policy.acceptUnpeppered())
            return new SourceCheck(null, PasswordPolicyViolation.MISSING_KEY_ID);
        return new SourceCheck(p, null);
    }

    /**
     * Carries the exact source profile into follow-up work only after authentication succeeds.
     * No credential, password buffer or key is retained.
     *
     * @param verification outcome of the comparison or a preflight refusal
     * @param parameters resolved source parameters for a match, otherwise null
     */
    public record Authentication(Verification verification, @Nullable Argon2Parameters parameters) {
        /** Rejects an outcome that would expose an unauthenticated profile. */
        @SuppressWarnings("DoubleNegation")
        public Authentication {
            if (verification.matches() != (parameters != null))
                throw new IllegalArgumentException("Only a match has authenticated parameters");
        }

        /**
         * Creates a result for a rejected or mismatched credential.
         * @param failure unsuccessful verification
         * @return an outcome without a source profile
         */
        public static Authentication failed(Verification failure) {
            return new Authentication(failure, null);
        }
    }

    /**
     * Checks the supplied bytes and keeps the resolved profile for a successful comparison.
     * @param password input valid for this call only
     * @param stored parsed credential
     * @return the verification and any authenticated parameters
     */
    public Authentication authenticate(MemorySegment password, PasswordHash stored) {
        if (exceedsEncodedLength(stored)) return Authentication.failed(ENCODED_TOO_LONG);
        if (exceedsPasswordLength(Math.toIntExact(password.byteSize()))) return Authentication.failed(PASSWORD_TOO_LONG);
        var check = checkMetadata(stored);
        if (check.violation() == PasswordPolicyViolation.MISSING_KEY_ID)
            return UNKNOWN_KEY;
        if (check.violation() != null) return Authentication.failed(disallowed(check.violation()));
        var p = Objects.requireNonNull(check.parameters());
        Argon2 selected;
        if (ENGINE_ACCESS.ring(engine) == null) {
            selected = p == verificationParameters ? engine : ENGINE_ACCESS.fixed(engine, p);
        } else if (p.keyId().isEmpty()) {
            selected = ENGINE_ACCESS.derive(engine, p, null);
        } else {
            return withKey(p, (low, pool, call, charge) ->
                    MEMORY_ACCESS.admittedVerification(low, pool, call, password, SALTS_ACCESS.apply(stored),
                            stored, stored.tagLength(), TAG_COPY_ACCESS, charge) ? authenticated(p) : MISMATCH)
                    .orElse(UNKNOWN_KEY);
        }
        // Use the stored tag length even when the engine permits variable lengths.
        return MEMORY_ACCESS.verifyTag(selected.lowLevel(), password, SALTS_ACCESS.apply(stored),
                stored, stored.tagLength(), TAG_COPY_ACCESS) ? authenticated(p) : MISMATCH;
    }

    private static byte[] tag(Argon2 selected, MemorySegment password, MemorySegment salt, int length) {
        var out = new byte[length];
        selected.deriveKeyInto(password, salt, MemorySegment.ofArray(out));
        return out;
    }

    private Authentication authenticated(Argon2Parameters source) {
        return source == verificationParameters ? configuredMatch : new Authentication(MATCH, source);
    }

    /** Verifies a credential and applies the configured upgrade policy. */
    public UpgradeResult upgrade(MemorySegment password, PasswordHash stored) {
        return upgrade(password, stored, PasswordEncoding.binary());
    }

    /** Verifies a credential and applies the configured upgrade policy. */
    public UpgradeResult upgrade(MemorySegment password, PasswordHash stored, PasswordEncoding encoding) {
        var result = authenticate(password, stored);
        if (result.parameters() == null) return failedUpgrade(result.verification());
        var plan = plan(stored, result.parameters(), writeParameters(engine.parameters(), true),
                MigrationIntent.NONE, encoding, encoding);
        var decision = matched(plan.assessment());
        if (!plan.assessment().recommended())
            return new UpgradeResult(decision, Optional.empty(), plan.retainsProfile());
        var target = plan.replacementProfile();
        return new UpgradeResult(decision, Optional.of(replace(password, target.parameters(), target.saltLength())),
                plan.retainsProfile());
    }

    /**
     * Resolves the configured fallback only when the record omits its revision.
     * @param stored parsed record
     * @return effective source parameters, reusing the configured profile when possible
     * @throws IllegalArgumentException if a versionless record has no configured fallback
     */
    private Argon2Parameters effective(PasswordHash stored) {
        var p = verificationParameters;
        boolean sameFields = Phc.matchesProfile(stored, p);
        if (!sameFields && stored.hasExplicitVersion()) return stored.parameters();

        var version = (stored.hasExplicitVersion() ? stored.explicitVersion() : policy.versionlessAs())
                .orElseThrow(() -> new IllegalArgumentException("Specify the effective version for a versionless hash"));
        return sameFields && p.version() == version ? p : stored.parameters(version);
    }

    /**
     * Finishes a live verification after releasing any temporary encoding buffer.
     * Failed attempts return before creating an encoding or invoking the rehash policy.
     *
     * @param stored original credential
     * @param result outcome of authenticating the supplied input
     * @param charset original text encoding, or null for binary input
     * @return the verification and, only for a match, its assessment
     */
    public AssessedVerification finishAssessment(PasswordHash stored, Authentication result, @Nullable Charset charset) {
        var source = result.parameters();
        if (source == null) return failedAssessment(result.verification());
        var encoding = charset == null ? PasswordEncoding.binary() : PasswordEncoding.text(charset);
        return matched(assess(stored, source, true, encoding));
    }

    /** Evaluates metadata without counting selection refusals as live authentication attempts. */
    public RehashAssessment assess(PasswordHash stored, PasswordEncoding encoding) {
        return assess(stored, effective(stored), false, encoding);
    }

    /**
     * Assesses metadata without preparing a replacement. Only reuse the configured profile
     * when both the supplied revision and any explicit revision agree with it.
     *
     * @param stored original record, including any omitted revision
     * @param sourceVersion trusted revision established by the source verifier
     * @param encoding trusted input description for both policy encodings
     * @return the policy decision before any write-profile retention
     * @throws IllegalArgumentException if an explicit revision conflicts with the supplied one
     */
    public RehashAssessment assess(PasswordHash stored, Version sourceVersion, PasswordEncoding encoding) {
        Argon2Parameters source;
        if (verificationParameters.version() == sourceVersion && Phc.matchesProfile(stored, verificationParameters)) {
            Phc.checkVersion(stored.explicitVersion().orElse(null), sourceVersion);
            source = verificationParameters;
        } else {
            source = stored.parameters(sourceVersion);
        }
        return assess(stored, source, false, encoding);
    }

    /** Selects the target once, after the source revision has been resolved and checked. */
    private RehashAssessment assess(PasswordHash stored, Argon2Parameters source, boolean live, PasswordEncoding encoding) {
        var target = writeParameters(verificationParameters, live);
        return assessNormalized(stored, source, target, MigrationIntent.NONE, encoding, encoding);
    }

    /** Builds the rehash plan for the selected source and target profiles. */
    public RehashPlan plan(PasswordHash stored, Argon2Parameters source, Argon2Parameters target,
            MigrationIntent intent, PasswordEncoding from, PasswordEncoding to) {
        var configured = comparisonTarget(target);
        var assessment = assessNormalized(stored, source, configured, intent, from, to);
        if (MigrationRules.rotatesWithoutPolicyApproval(assessment)
                && (assessment.wouldDowngrade() || policy.rehashPolicy().isPresent())) {
            // Rotation is mandatory. A veto permits only the key and authorized context changes.
            var retained = source.toBuilder().keyId(target.keyId())
                    .associatedData(target.associatedData()).build();
            int saltLength = stored.saltLength();
            if (saltLength != engine.saltLength() || !retained.equals(configured))
                return PLANS_ACCESS.create(this, assessment, retained, saltLength, true, from, to);
        }
        return PLANS_ACCESS.create(this, assessment, target, engine.saltLength(), false, from, to);
    }

    /** Builds the alternative plan after explicit approval of a cost reduction. */
    public RehashPlan approvedReduction(RehashPlan retained) {
        // A retained rotation with a custom callback means the callback vetoed the target.
        if (policy.rehashPolicy().isPresent()) return retained;
        var selected = retained.replacementProfile().parameters().keyId();
        var target = engine.parameters().toBuilder().keyId(selected).build();
        return PLANS_ACCESS.create(this, retained.assessment(), target, engine.saltLength(), false,
                retained.sourceEncoding(), retained.destinationEncoding());
    }

    /**
     * Reuses the engine's normalized profile for comparisons only. A write-key selection can
     * produce a different target whose metadata must survive normalization.
     *
     * @param target selected write parameters
     * @return parameters with the effective PHC output length
     */
    private Argon2Parameters comparisonTarget(Argon2Parameters target) {
        return target == engine.parameters() ? verificationParameters : Phc.normalizeOutputLength(target);
    }

    /**
     * Compares resolved profiles after write-key selection. Both output lengths are explicit.
     *
     * @param stored original record
     * @param p resolved source parameters
     * @param target normalized comparison target
     * @param intent requested engine and route changes
     * @param from source password encoding
     * @param to destination password encoding
     * @return the assessment for this operation
     */
    private RehashAssessment assessNormalized(PasswordHash stored, Argon2Parameters p, Argon2Parameters target,
            MigrationIntent intent, PasswordEncoding from, PasswordEncoding to) {
        boolean rotate = ENGINE_ACCESS.ring(engine) != null && !target.keyId().equals(stored.keyId());
        var custom = policy.rehashPolicy().orElse(null);
        if (custom == null) {
            boolean charsetChanged = !from.equals(to);
            int saltLength = engine.saltLength();
            if (p == target && stored.hasExplicitVersion() && stored.saltLength() == saltLength
                    && !charsetChanged && !rotate) return UNCHANGED;
            var comparison = ProfileComparison.compare(stored, p, target, saltLength, charsetChanged, rotate);
            var reasons = comparison.reasons();
            var reductions = comparison.reductions();
            return new RehashAssessment(reasons, rotate || (reductions.isEmpty() && !reasons.isEmpty()), reductions);
        }

        var context = new RehashContext(stored, p, target, engine.saltLength(), rotate, intent, from, to);
        var reasons = context.reasons();
        var reductions = context.reductions();
        boolean approved = custom.needsRehash(context);
        return new RehashAssessment(approved ? withApproval(reasons) : reasons, approved || rotate, reductions);
    }

    /** Adds approval to a separate result, leaving the callback's observed reasons immutable. */
    private static Set<RehashReason> withApproval(Set<RehashReason> observed) {
        if (observed.isEmpty()) return Set.of(RehashReason.CUSTOM_POLICY);
        if (observed.size() == 1) return Set.of(observed.iterator().next(), RehashReason.CUSTOM_POLICY);
        var approved = EnumSet.of(RehashReason.CUSTOM_POLICY);
        approved.addAll(observed);
        return approved;
    }
}
