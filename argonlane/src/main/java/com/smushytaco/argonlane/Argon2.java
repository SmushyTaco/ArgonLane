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

package com.smushytaco.argonlane;

import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.exception.*;
import com.smushytaco.argonlane.internal.*;
import com.smushytaco.argonlane.internal.jfr.Events;
import com.smushytaco.argonlane.lowlevel.Argon2LowLevel;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationDeferralReason;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.migration.RehashAssessment;
import com.smushytaco.argonlane.password.*;
import com.smushytaco.argonlane.platform.FailureStage;
import com.smushytaco.argonlane.report.IterationCalibration;
import org.jspecify.annotations.Nullable;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandles;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * Immutable Argon2 engine. Passwords are borrowed. Character input defaults to strict
 * UTF-8 without normalization unless a charset is explicitly supplied. Raw byte
 * verification reports {@link PasswordEncoding#binary()} to rehash policies.
 * Metadata checks default to UTF-8. Supply the binary marker for opaque credentials. For valid text
 * outside the selected charset, verification returns false or {@link VerificationStatus#UNMAPPABLE}.
 * Malformed UTF-16 raises {@link MalformedPasswordException}
 * during encoding. Writes and derivation also reject unmappable input with that exception
 * except where an authenticated write reports a typed encoding deferral.
 * PHC writes copy caller-supplied salts before key selection. For generated salts,
 * input, profile and fixed workspace budget checks precede the random draw.
 * Both paths use the same salt snapshot for derivation and encoding. Callers retain
 * ownership of their input arrays.
 *
 * <p>For PHC verification, including assessment and authenticated rehashing, the
 * {@link VerificationPolicy#maxEncodedLength() PHC length limit} takes precedence
 * over password conversion, password length and stored metadata checks. Text is
 * parsed only if it fits. A {@link PasswordHash} supplies its cached length.
 * An oversized record yields {@link VerificationStatus#DISALLOWED} with
 * {@link PasswordPolicyViolation#ENCODED_LENGTH}
 * or {@code false} for boolean verification, even if the password is malformed.
 *
 * <p>Keyring-backed operations check that the runtime is open before selecting a key ID
 * or opening a secret. A closed runtime raises {@link IllegalStateException}. An already-closed
 * secret returned by a keyring raises {@link PepperProviderException} on reads and ordinary
 * writes. {@link #writeAfterAuthentication(byte[])} reports an unavailable write key instead.
 *
 * <p>For raw derivation, password and salt may overlap. Keep inputs stable and accessible
 * throughout the call. The writable output range and the entire workspace must each be
 * disjoint from both inputs and from one another.
 */
@SuppressWarnings("java:S6539")
public final class Argon2 {
    private static final Access.Memory MEMORY_ACCESS = Access.MEMORY.get(MethodHandles.lookup());

    static {
        Access.ENGINE.bind(MethodHandles.lookup(), new Access.Engine() {
            @Override
            public Passwords passwords(Argon2 engine) {
                return engine.passwords();
            }

            @Override
            public @Nullable PepperKeyring ring(Argon2 engine) {
                return engine.ring;
            }

            @Override
            public Argon2 fixed(Argon2 engine, Argon2Parameters parameters) {
                return engine.forDerivation(parameters, engine.secret);
            }

            @Override
            public Argon2 derive(Argon2 engine, Argon2Parameters parameters, @Nullable Secret key) {
                return engine.forDerivation(parameters, key);
            }

            @Override
            public void checkOpen(Argon2 engine) {
                engine.checkOpen();
            }

            @Override
            public long preflight(Argon2 engine, long salt, long output, boolean fill, boolean supplied, long bytes) {
                return engine.preflight(salt, output, fill, supplied, bytes);
            }

            @Override
            public SensitiveRegion.Account temporaryAccount(Argon2Runtime runtime) {
                return runtime.temporaryAccount();
            }

            @Override
            public void useSecret(Argon2 engine, Consumer<MemorySegment> action) {
                engine.useSecret(action);
            }

            @Override
            public long workspaceChargeBytes(Argon2Runtime runtime, long bytes) {
                return runtime.workspaceChargeBytes(bytes);
            }

            @Override
            public void checkBudget(Argon2Runtime runtime, long bytes, long charge, boolean live) {
                runtime.checkBudget(bytes, charge, live);
            }

            @Override
            public KeyId selectKey(Argon2Runtime runtime, boolean live, Supplier<KeyId> selection) {
                return runtime.selectKey(live, selection);
            }

            @Override
            public Optional<Secret> openKey(Argon2Runtime runtime, Supplier<Optional<Secret>> lookup) {
                return runtime.openKey(lookup);
            }

            @Override
            public Access.Ticket reserve(Argon2Runtime runtime, long bytes, long charge) {
                return runtime.new Reservation(bytes, charge);
            }

            @Override
            public <T> T execute(Argon2Runtime runtime, long bytes, long charge, boolean internal,
                        Access.AdmittedAction<T> action) {
                return runtime.execute(bytes, charge, internal, action);
            }
        });
    }

    private final Argon2Parameters parameters;
    private final int saltLength;
    private final SecureRandom random;
    private final Argon2Runtime runtime;
    private final VerificationPolicy policy;
    private final @Nullable Secret secret;
    private final @Nullable PepperKeyring ring;
    /** Only reusable engines eagerly prepare a normalized verification profile. */
    private final @Nullable Passwords passwords;
    private final Argon2LowLevel direct = MEMORY_ACCESS.lowLevel(this);

    // Construction and configuration

    private Argon2(Builder b, Argon2Parameters parameters) {
        this.parameters = parameters;
        if (b.ring != null && !parameters.keyId().isEmpty())
            throw new IllegalArgumentException("A rotating keyring supplies its own key ID. Call clearKeyId() before building.");
        saltLength = b.saltLength;
        if (Phc.invalidSaltLength(saltLength))
            throw new PasswordPolicyException(PasswordPolicyViolation.SALT_LENGTH);
        random = b.secureRandom == null ? new SecureRandom() : b.secureRandom;
        runtime = b.runtime == null ? Argon2Runtime.shared() : b.runtime;
        policy = b.verificationPolicy == null ? VerificationPolicy.defaults() : b.verificationPolicy;
        secret = requireProtection(b.secret);
        ring = b.ring;
        passwords = new Passwords(this);
    }

    private Argon2(Argon2 parent, Argon2Parameters selected, @Nullable Secret key) {
        parameters = selected;
        saltLength = parent.saltLength;
        random = parent.random;
        runtime = parent.runtime;
        policy = parent.policy;
        secret = requireProtection(key);
        ring = null;
        // Derivation only needs the low-level binding. Never retain borrowed keys in a parent cache.
        passwords = null;
    }

    /**
     * Creates the default Argon2id engine.
     *
     * @return a new engine
     */
    public static Argon2 id() {
        return builder().build();
    }

    /**
     * Creates an Argon2i engine.
     *
     * @return a new engine
     */
    public static Argon2 i() {
        return builder().algorithm(Algorithm.ARGON2I).build();
    }

    /**
     * Creates an Argon2d engine.
     *
     * @return a new engine
     */
    public static Argon2 d() {
        return builder().algorithm(Algorithm.ARGON2D).build();
    }

    /**
     * Builds an engine from algorithm parameters.
     *
     * @param p Argon2 parameters
     * @return a new instance with the supplied data
     */
    public static Argon2 of(Argon2Parameters p) {
        return builder().parameters(p).build();
    }

    /**
     * Starts a new configuration.
     *
     * @return a new configurable builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Returns an independent builder that borrows the same resources.
     *
     * @return a new configurable builder
     */
    public Builder toBuilder() {
        var b =
                builder()
                        .parameters(parameters)
                        .runtime(runtime)
                        .saltLength(saltLength)
                        .secureRandom(random)
                        .verificationPolicy(policy);
        b.secret = secret;
        b.ring = ring;
        return b;
    }

    /**
     * Borrows a pepper. Keep it open while the returned engine is in use.
     *
     * @param value input value
     * @return an engine borrowing the specified resource
     * @throws MemoryLockException if pepper locking is required and the pepper is unlocked
     */
    public Argon2 withSecret(Secret value) {
        return toBuilder().secret(value).build();
    }

    /**
     * Uses the keyring for PHC hashing and verification. Raw operations require an explicit secret.
     * <p>
     * Clear a copied static ID with {@code toBuilder().clearKeyId().keyring(value).build()}.
     *
     * @param value provider of independently owned, open secret copies
     * @return an engine borrowing the specified resource
     * @throws IllegalArgumentException if this engine has a nonempty static key ID
     */
    public Argon2 withKeyring(PepperKeyring value) {
        return toBuilder().keyring(value).build();
    }

    /**
     * Indicates whether hashing uses a fixed secret or a rotating keyring.
     * A key ID by itself is public metadata.
     *
     * @return whether a pepper source is configured
     */
    public boolean usesPepper() {
        return secret != null || ring != null;
    }

    /**
     * Reports whether this engine uses a pepper for the supplied record. A keyring may
     * accept a legacy unpeppered hash without an identifier. A fixed secret always applies.
     * This inspects configuration and metadata only. Authenticate the record first.
     *
     * @param stored original record
     * @return whether successful verification with this engine uses a secret
     */
    public boolean usesPepper(PasswordHash stored) {
        Objects.requireNonNull(stored);
        return secret != null || (ring != null && !stored.keyId().isEmpty());
    }

    /**
     * Returns the immutable algorithm settings.
     *
     * @return the immutable algorithm settings
     */
    public Argon2Parameters parameters() {
        return parameters;
    }

    /**
     * Returns generated salt length.
     *
     * @return generated salt length
     */
    public int saltLength() {
        return saltLength;
    }

    /**
     * Returns the borrowed worker pool.
     *
     * @return the borrowed worker pool
     */
    public Argon2Runtime runtime() {
        return runtime;
    }

    /**
     * Returns the policy applied to PHC records.
     *
     * @return the policy applied to PHC records
     */
    public VerificationPolicy verificationPolicy() {
        return policy;
    }

    /**
     * Returns this engine’s immutable view of direct low-level operations.
     *
     * @return direct memory operations bound to this engine
     */
    public Argon2LowLevel lowLevel() {
        return direct;
    }

    // Password hashing

    /**
     * Generates a fresh salt using the configured length.
     *
     * @return new random salt
     */
    public byte[] generateSalt() {
        return generateSalt(saltLength);
    }

    /**
     * Generates a fresh salt with at least eight bytes.
     *
     * @param length requested number of bytes
     * @return new random salt
     */
    public byte[] generateSalt(int length) {
        if (length < Argon2Limits.MIN_SALT_LENGTH) throw new IllegalArgumentException("Salt too short");
        byte[] salt = new byte[length];
        random.nextBytes(salt);
        return salt;
    }

    /**
     * Checks the configured PHC write profile, runtime budget and encoded size without hashing.
     * A keyring supplies its current public identifier. Raw key derivation has independent limits.
     *
     * @throws IllegalArgumentException if the PHC settings are inconsistent
     * @throws ResourceLimitException if the configured workspace exceeds the runtime budget
     */
    public void validatePasswordHashing() {
        passwords().validateTarget();
    }

    /**
     * Creates a PHC string using a fresh salt.
     *
     * @param password password input, borrowed for the call
     * @return encoded password hash
     */
    public String hash(byte[] password) {
        return hashParsed(password).encode();
    }

    /**
     * Creates a PHC string using a fresh salt.
     *
     * @param password password characters encoded as strict UTF-8
     * @return encoded password hash
     */
    public String hash(char[] password) {
        return hashParsed(password).encode();
    }

    /**
     * Creates a PHC record with a fresh salt. The encoding must be tracked separately.
     * @param password borrowed characters
     * @param charset trusted password encoding, with strict error handling
     * @return encoded record
     */
    public String hash(char[] password, Charset charset) {
        return hashParsed(password, charset).encode();
    }

    /**
     * Encodes a password using the supplied salt.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @return encoded password hash
     */
    public String hash(byte[] password, byte[] salt) {
        return hashParsed(password, salt).encode();
    }

    /**
     * Encodes a password using the supplied salt.
     *
     * @param password password characters encoded as strict UTF-8
     * @param salt salt bytes
     * @return encoded password hash
     */
    public String hash(char[] password, byte[] salt) {
        return hashParsed(password, salt).encode();
    }

    /**
     * Creates a PHC record with an explicit salt and encoding. The PHC text omits the charset.
     * @param password borrowed characters
     * @param charset trusted password encoding, with strict error handling
     * @param salt supplied salt
     * @return encoded record
     */
    public String hash(char[] password, Charset charset, byte[] salt) {
        return hashParsed(password, charset, salt).encode();
    }

    /**
     * Creates a structured password hash using a fresh salt.
     *
     * @param password password input, borrowed for the call
     * @return structured password hash
     */
    public PasswordHash hashParsed(byte[] password) {
        return passwords().hash(MemorySegment.ofArray(password));
    }

    /**
     * Creates a structured password hash using a fresh salt.
     *
     * @param password password characters encoded as strict UTF-8
     * @return structured password hash
     */
    public PasswordHash hashParsed(char[] password) {
        return hashParsed(password, StandardCharsets.UTF_8);
    }

    /**
     * Creates a structured password hash using a fresh salt.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @return structured password hash
     */
    public PasswordHash hashParsed(char[] password, Charset charset) {
        return passwords().encodeForWrite(password, charset, passwords()::hash);
    }

    /**
     * Creates a structured password hash with caller salt.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @return structured password hash
     */
    public PasswordHash hashParsed(byte[] password, byte[] salt) {
        return passwords().hash(MemorySegment.ofArray(password), salt, parameters, false);
    }

    /**
     * Creates a structured password hash with caller salt.
     *
     * @param password password characters encoded as strict UTF-8
     * @param salt salt bytes
     * @return structured password hash
     */
    public PasswordHash hashParsed(char[] password, byte[] salt) {
        return hashParsed(password, StandardCharsets.UTF_8, salt);
    }

    /**
     * Creates a structured password hash with caller salt.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param salt salt bytes
     * @return structured password hash
     */
    public PasswordHash hashParsed(char[] password, Charset charset, byte[] salt) {
        return passwords().encodeForWrite(password, charset, pwd -> passwords().hash(pwd, salt, parameters, false));
    }

    /**
     * Creates a PHC record with per-call settings. With a keyring, an empty key ID
     * selects the current write key. A nonempty ID must match that key.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param p Argon2 parameters
     * @return structured password hash
     */
    public PasswordHash hashCustom(byte[] password, byte[] salt, Argon2Parameters p) {
        return passwords().hash(MemorySegment.ofArray(password), salt, p, true);
    }

    /**
     * Creates a PHC record with per-call settings and UTF-8 input. With a keyring, an
     * empty key ID selects the current write key. A nonempty ID must match that key.
     *
     * @param password password characters encoded as strict UTF-8
     * @param salt salt bytes
     * @param p Argon2 parameters
     * @return structured password hash
     */
    public PasswordHash hashCustom(char[] password, byte[] salt, Argon2Parameters p) {
        return hashCustom(password, StandardCharsets.UTF_8, salt, p);
    }

    /**
     * Creates a PHC record with per-call settings and the specified encoding. With a keyring, an
     * empty key ID selects the current write key. A nonempty ID must match that key.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param salt salt bytes
     * @param p Argon2 parameters
     * @return structured password hash
     */
    public PasswordHash hashCustom(char[] password, Charset charset, byte[] salt, Argon2Parameters p) {
        return passwords().encodeForWrite(password, charset, pwd -> passwords().hash(pwd, salt, p, true));
    }

    // Password verification

    /**
     * Authenticates using stored parameters without consulting migration rules or a write key.
     *
     * @param password password input, borrowed for the call
     * @param encoded stored password representation
     * @return whether the supplied password authenticates
     */
    public boolean verify(byte[] password, String encoded) {
        return verifyDetailed(password, encoded).matches();
    }

    /**
     * Authenticates using stored parameters without consulting migration rules or a write key.
     *
     * @param password password characters encoded as strict UTF-8
     * @param encoded stored password representation
     * @return whether the supplied password authenticates
     */
    public boolean verify(char[] password, String encoded) {
        return verifyDetailed(password, encoded).matches();
    }

    /**
     * Verifies PHC text using the original encoding and the configured byte ceiling.
     * Returns false if the charset cannot represent the password.
     *
     * @param password borrowed characters
     * @param charset trusted original password encoding, with strict error handling
     * @param encoded stored PHC record
     * @return whether the record authenticates
     */
    public boolean verify(char[] password, Charset charset, String encoded) {
        return verifyDetailed(password, charset, encoded).matches();
    }

    /**
     * Authenticates a parsed PHC value without evaluating upgrade rules.
     *
     * @param password password input, borrowed for the call
     * @param parsed structured password hash
     * @return whether the supplied password authenticates
     */
    public boolean verify(byte[] password, PasswordHash parsed) {
        return verifyDetailed(password, parsed).matches();
    }

    /**
     * Authenticates a parsed PHC value without evaluating upgrade rules.
     *
     * @param password password characters encoded as strict UTF-8
     * @param parsed structured password hash
     * @return whether the supplied password authenticates
     */
    public boolean verify(char[] password, PasswordHash parsed) {
        return verifyDetailed(password, parsed).matches();
    }

    /**
     * Verifies a parsed PHC record using the original encoding and the configured byte ceiling.
     * Returns false if the charset cannot represent the password.
     *
     * @param password borrowed characters
     * @param charset trusted original password encoding, with strict error handling
     * @param parsed stored PHC record
     * @return whether the record authenticates
     */
    public boolean verify(char[] password, Charset charset, PasswordHash parsed) {
        return verifyDetailed(password, charset, parsed).matches();
    }

    /**
     * Parses and verifies a PHC value, classifying malformed or excessive inputs.
     * Only the stored read key is needed. No upgrade policy is evaluated.
     *
     * @param password password input, borrowed for the call
     * @param encoded stored password representation
     * @return authentication outcome without migration assessment
     */
    public Verification verifyDetailed(byte[] password, String encoded) {
        var parsed = passwords().parseForVerification(encoded);
        if (parsed == null) return passwords().recordFailure(encoded);
        return verifyDetailed(password, parsed);
    }

    /**
     * Parses and verifies a PHC value, classifying malformed or excessive inputs.
     * Only the stored read key is needed. No upgrade policy is evaluated.
     *
     * @param password password characters encoded as strict UTF-8
     * @param encoded stored password representation
     * @return authentication outcome without migration assessment
     */
    public Verification verifyDetailed(char[] password, String encoded) {
        return verifyDetailed(password, StandardCharsets.UTF_8, encoded);
    }

    /**
     * Parses and verifies a PHC value, classifying malformed or excessive inputs.
     * Only the stored read key is needed. No upgrade policy is evaluated.
     * <p>
     * Reports {@link VerificationStatus#UNMAPPABLE} if the charset cannot represent the password.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param encoded stored password representation
     * @return authentication outcome without migration assessment
     */
    public Verification verifyDetailed(char[] password, Charset charset, String encoded) {
        PasswordBuffers.requireEncodable(charset);
        var parsed = passwords().parseForVerification(encoded);
        if (parsed == null) return passwords().recordFailure(encoded);
        return verifyDetailed(password, charset, parsed);
    }

    /**
     * Authenticates a parsed value without evaluating upgrades.
     *
     * @param password password input, borrowed for the call
     * @param parsed structured password hash
     * @return authentication outcome without migration assessment
     */
    public Verification verifyDetailed(byte[] password, PasswordHash parsed) {
        return passwords().authenticate(MemorySegment.ofArray(password), parsed).verification();
    }

    /**
     * Authenticates a parsed value using UTF-8.
     *
     * @param password password characters encoded as strict UTF-8
     * @param parsed structured password hash
     * @return authentication outcome without migration assessment
     */
    public Verification verifyDetailed(char[] password, PasswordHash parsed) {
        return verifyDetailed(password, StandardCharsets.UTF_8, parsed);
    }

    /**
     * Authenticates a parsed value using the supplied encoding.
     * <p>
     * Reports {@link VerificationStatus#UNMAPPABLE} if the charset cannot represent the password.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param parsed structured password hash
     * @return authentication outcome without migration assessment
     */
    public Verification verifyDetailed(char[] password, Charset charset, PasswordHash parsed) {
        return authenticateText(password, charset, parsed).verification();
    }

    // Rehash assessment

    /**
     * Evaluates stored metadata without authenticating the password.
     *
     * @param encoded stored PHC text
     * @return upgrade recommendation and any downgrade risk
     * @throws IllegalArgumentException if a missing revision has no configured interpretation
     */
    public RehashAssessment assessRehash(String encoded) {
        return assessRehash(PasswordHash.parse(encoded));
    }

    /**
     * Evaluates a parsed record. The keyring and any custom migration policy may be consulted.
     *
     * @param parsed stored PHC record
     * @return upgrade recommendation and any downgrade risk
     * @throws IllegalArgumentException if a missing revision has no configured interpretation
     */
    public RehashAssessment assessRehash(PasswordHash parsed) {
        return passwords().assess(parsed, PasswordEncoding.UTF_8);
    }

    /**
     * Assesses PHC text using a separately established source revision.
     * This metadata check does not authenticate the password.
     * @param encoded stored PHC text
     * @param sourceVersion trusted revision to use if missing or confirm if present
     * @return assessment against this engine's write profile
     * @throws IllegalArgumentException for malformed PHC text or a conflicting revision
     */
    public RehashAssessment assessRehash(String encoded, Version sourceVersion) {
        return assessRehash(PasswordHash.parse(encoded), sourceVersion);
    }

    /**
     * Assesses migration using the revision established by a separate source verifier.
     * The original record, including version absence, remains available to the callback.
     * This cost and key assessment cannot authorize a change of pepper or context.
     * Use {@link PasswordMigration} for cross-engine writes.
     * This operation inspects metadata and performs no authentication.
     *
     * @param parsed original stored record
     * @param sourceVersion effective revision established by the source policy
     * @return assessment against this engine's write profile
     * @throws IllegalArgumentException if an explicit revision conflicts with the supplied one
     */
    public RehashAssessment assessRehash(PasswordHash parsed, Version sourceVersion) {
        return passwords().assess(parsed, sourceVersion, PasswordEncoding.UTF_8);
    }

    /**
     * Evaluates PHC metadata with the same password encoding as a single-charset login.
     * @param encoded stored PHC text
     * @param charset trusted encoding for both reading and writing
     * @return policy assessment without authentication
     * @throws IllegalArgumentException for a decode-only charset or invalid record or revision
     */
    public RehashAssessment assessRehash(String encoded, Charset charset) {
        return assessRehash(PasswordHash.parse(encoded), charset);
    }

    /**
     * Evaluates a parsed record with the supplied encoding in both policy context fields.
     * Use {@link PasswordMigration} for changes of encoding.
     * @param parsed stored credential
     * @param charset trusted encoding for both reading and writing
     * @return policy assessment without authentication
     * @throws IllegalArgumentException for a decode-only charset or unresolved revision
     */
    public RehashAssessment assessRehash(PasswordHash parsed, Charset charset) {
        return assessRehash(parsed, PasswordEncoding.text(charset));
    }

    /**
     * Assesses PHC text using a separately established source revision.
     * This metadata check does not authenticate the password.
     * @param encoded stored PHC text
     * @param sourceVersion trusted revision to use if missing or confirm if present
     * @param charset trusted encoding for reading and writing
     * @return assessment against this engine's write profile
     * @throws IllegalArgumentException for malformed PHC text, a conflicting revision or a decode-only charset
     */
    public RehashAssessment assessRehash(String encoded, Version sourceVersion, Charset charset) {
        return assessRehash(PasswordHash.parse(encoded), sourceVersion, charset);
    }

    /**
     * Evaluates metadata using a separately established revision and a single encoding.
     * @param parsed original stored credential
     * @param sourceVersion effective revision established by the source verifier
     * @param charset trusted encoding for both reading and writing
     * @return policy assessment without authentication
     * @throws IllegalArgumentException for a decode-only charset or conflicting revision
     */
    public RehashAssessment assessRehash(PasswordHash parsed, Version sourceVersion, Charset charset) {
        return assessRehash(parsed, sourceVersion, PasswordEncoding.text(charset));
    }

    /**
     * Assesses stored metadata for an opaque byte or character credential.
     * @param encoded stored PHC text
     * @param encoding trusted input description, also used for the replacement
     * @return policy assessment without authentication
     * @throws IllegalArgumentException for an invalid record or unresolved revision
     */
    public RehashAssessment assessRehash(String encoded, PasswordEncoding encoding) {
        return assessRehash(PasswordHash.parse(encoded), encoding);
    }

    /**
     * Matches the policy context of a byte login with {@link PasswordEncoding#binary()}
     * or a character login with {@link PasswordEncoding#text(Charset)}.
     * @param parsed stored credential
     * @param encoding trusted input description for both sides
     * @return policy assessment without authentication
     * @throws IllegalArgumentException for an unresolved revision
     */
    public RehashAssessment assessRehash(PasswordHash parsed, PasswordEncoding encoding) {
        return passwords().assess(parsed, Objects.requireNonNull(encoding));
    }

    /**
     * Assesses PHC text using a separately established source revision.
     * This metadata check does not authenticate the password.
     * @param encoded stored PHC text
     * @param sourceVersion trusted revision to use if missing or confirm if present
     * @param encoding trusted binary or text encoding for both sides
     * @return assessment against this engine's write profile
     * @throws IllegalArgumentException for malformed PHC text or a conflicting revision
     */
    public RehashAssessment assessRehash(String encoded, Version sourceVersion, PasswordEncoding encoding) {
        return assessRehash(PasswordHash.parse(encoded), sourceVersion, encoding);
    }

    /**
     * Assesses a credential using the original verifier's effective revision.
     * @param parsed stored credential
     * @param sourceVersion revision established separately
     * @param encoding trusted input description for both sides
     * @return policy assessment without authentication
     * @throws IllegalArgumentException if the supplied revision conflicts with the record
     */
    public RehashAssessment assessRehash(PasswordHash parsed, Version sourceVersion, PasswordEncoding encoding) {
        Objects.requireNonNull(encoding);
        return passwords().assess(parsed, sourceVersion, encoding);
    }

    /**
     * Checks hash metadata without authenticating it.
     *
     * @param encoded stored password representation
     * @return whether the stored hash should be upgraded
     * @throws IllegalArgumentException if a missing revision has no configured interpretation
     */
    public boolean needsRehash(String encoded) {
        return needsRehash(PasswordHash.parse(encoded));
    }

    /**
     * Checks hash metadata without authenticating it.
     *
     * @param parsed structured password hash
     * @return whether the stored hash should be upgraded
     * @throws IllegalArgumentException if a missing revision has no configured interpretation
     */
    public boolean needsRehash(PasswordHash parsed) {
        return assessRehash(parsed).recommended();
    }

    /**
     * Checks PHC text using a separately established source revision.
     * This metadata check does not authenticate the password.
     * @param encoded stored PHC text
     * @param sourceVersion trusted revision to use if missing or confirm if present
     * @return whether the policy recommends replacement
     * @throws IllegalArgumentException for malformed PHC text or a conflicting revision
     */
    public boolean needsRehash(String encoded, Version sourceVersion) {
        return assessRehash(encoded, sourceVersion).recommended();
    }

    /**
     * Checks a parsed record using a separately established source revision.
     * This metadata check does not authenticate the password.
     * @param parsed stored PHC record
     * @param sourceVersion trusted revision to use if missing or confirm if present
     * @return whether the policy recommends replacement
     * @throws IllegalArgumentException for a conflicting revision
     */
    public boolean needsRehash(PasswordHash parsed, Version sourceVersion) {
        return assessRehash(parsed, sourceVersion).recommended();
    }

    /**
     * Checks PHC metadata using an explicit password encoding without authenticating.
     * @param encoded stored PHC text
     * @param charset trusted encoding for both reading and writing
     * @return whether the policy recommends replacement
     * @throws IllegalArgumentException for a decode-only charset or invalid record or revision
     */
    public boolean needsRehash(String encoded, Charset charset) {
        return assessRehash(encoded, charset).recommended();
    }

    /**
     * Checks parsed metadata using an explicit password encoding without authenticating.
     * @param parsed stored credential
     * @param charset trusted encoding for both reading and writing
     * @return whether the policy recommends replacement
     * @throws IllegalArgumentException for a decode-only charset or unresolved revision
     */
    public boolean needsRehash(PasswordHash parsed, Charset charset) {
        return assessRehash(parsed, charset).recommended();
    }

    /**
     * Checks PHC text using a separately established source revision.
     * This metadata check does not authenticate the password.
     * @param encoded stored PHC text
     * @param sourceVersion trusted revision to use if missing or confirm if present
     * @param charset trusted encoding for reading and writing
     * @return whether the policy recommends replacement
     * @throws IllegalArgumentException for malformed PHC text, a conflicting revision or a decode-only charset
     */
    public boolean needsRehash(String encoded, Version sourceVersion, Charset charset) {
        return assessRehash(encoded, sourceVersion, charset).recommended();
    }

    /**
     * Checks a parsed record using a separately established source revision.
     * This metadata check does not authenticate the password.
     * @param parsed stored PHC record
     * @param sourceVersion trusted revision to use if missing or confirm if present
     * @param charset trusted encoding for reading and writing
     * @return whether the policy recommends replacement
     * @throws IllegalArgumentException for a conflicting revision or a decode-only charset
     */
    public boolean needsRehash(PasswordHash parsed, Version sourceVersion, Charset charset) {
        return assessRehash(parsed, sourceVersion, charset).recommended();
    }

    /**
     * Checks PHC metadata for binary or text input without authenticating.
     * @param encoded stored PHC text
     * @param encoding trusted input description for both sides
     * @return whether the policy recommends replacement
     * @throws IllegalArgumentException for an invalid record or unresolved revision
     */
    public boolean needsRehash(String encoded, PasswordEncoding encoding) {
        return assessRehash(encoded, encoding).recommended();
    }

    /**
     * Checks parsed metadata for binary or text input without authenticating.
     * @param parsed stored credential
     * @param encoding trusted input description for both sides
     * @return whether the policy recommends replacement
     * @throws IllegalArgumentException for an unresolved revision
     */
    public boolean needsRehash(PasswordHash parsed, PasswordEncoding encoding) {
        return assessRehash(parsed, encoding).recommended();
    }

    /**
     * Checks PHC text using a separately established source revision.
     * This metadata check does not authenticate the password.
     * @param encoded stored PHC text
     * @param sourceVersion trusted revision to use if missing or confirm if present
     * @param encoding trusted binary or text encoding for both sides
     * @return whether the policy recommends replacement
     * @throws IllegalArgumentException for malformed PHC text or a conflicting revision
     */
    public boolean needsRehash(String encoded, Version sourceVersion, PasswordEncoding encoding) {
        return assessRehash(encoded, sourceVersion, encoding).recommended();
    }

    /**
     * Checks a parsed record using a separately established source revision.
     * This metadata check does not authenticate the password.
     * @param parsed stored PHC record
     * @param sourceVersion trusted revision to use if missing or confirm if present
     * @param encoding trusted binary or text encoding for both sides
     * @return whether the policy recommends replacement
     * @throws IllegalArgumentException for a conflicting revision
     */
    public boolean needsRehash(PasswordHash parsed, Version sourceVersion, PasswordEncoding encoding) {
        return assessRehash(parsed, sourceVersion, encoding).recommended();
    }

    // Verification and migration

    /**
     * Authenticates binary input and evaluates migration only after a match.
     * A successful comparison may consult the current write key ID and custom policy.
     *
     * @param password borrowed password bytes
     * @param stored encoded PHC record
     * @return authentication status and, on success, the complete upgrade assessment
     * @throws ResourceLimitException if verification or write-key selection is denied
     */
    public AssessedVerification verifyAndAssess(byte[] password, String stored) {
        var parsed = passwords().parseForVerification(stored);
        if (parsed == null) return Passwords.failedAssessment(passwords().recordFailure(stored));
        return verifyAndAssess(password, parsed);
    }

    /**
     * Authenticates strict UTF-8 input and evaluates migration only after a match.
     * A successful comparison may consult the current write key ID and custom policy.
     *
     * @param password borrowed password characters
     * @param stored encoded PHC record
     * @return authentication status and, on success, the complete upgrade assessment
     * @throws ResourceLimitException if verification or write-key selection is denied
     */
    public AssessedVerification verifyAndAssess(char[] password, String stored) {
        return verifyAndAssess(password, StandardCharsets.UTF_8, stored);
    }

    /**
     * Authenticates strictly encoded text input and evaluates migration only after a match.
     * A successful comparison may consult the current write key ID and custom policy.
     * <p>
     * Reports {@link VerificationStatus#UNMAPPABLE} if the charset cannot represent the password.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param stored encoded PHC record
     * @return authentication status and, on success, the complete upgrade assessment
     * @throws ResourceLimitException if verification or write-key selection is denied
     */
    public AssessedVerification verifyAndAssess(char[] password, Charset charset, String stored) {
        PasswordBuffers.requireEncodable(charset);
        var parsed = passwords().parseForVerification(stored);
        if (parsed == null) return Passwords.failedAssessment(passwords().recordFailure(stored));
        return verifyAndAssess(password, charset, parsed);
    }

    /**
     * Authenticates binary input and evaluates migration only after a match.
     * A successful comparison may consult the current write key ID and custom policy.
     *
     * @param password borrowed password bytes
     * @param stored parsed PHC record
     * @return authentication status and, on success, the complete upgrade assessment
     * @throws ResourceLimitException if verification or write-key selection is denied
     */
    public AssessedVerification verifyAndAssess(byte[] password, PasswordHash stored) {
        var operations = passwords();
        var result = operations.authenticate(MemorySegment.ofArray(password), stored);
        return operations.finishAssessment(stored, result, null);
    }

    /**
     * Authenticates strict UTF-8 input and evaluates migration only after a match.
     * A successful comparison may consult the current write key ID and custom policy.
     *
     * @param password borrowed password characters
     * @param stored parsed PHC record
     * @return authentication status and, on success, the complete upgrade assessment
     * @throws ResourceLimitException if verification or write-key selection is denied
     */
    public AssessedVerification verifyAndAssess(char[] password, PasswordHash stored) {
        return verifyAndAssess(password, StandardCharsets.UTF_8, stored);
    }

    /**
     * Authenticates strictly encoded text input and evaluates migration only after a match.
     * A successful comparison may consult the current write key ID and custom policy.
     * <p>
     * Reports {@link VerificationStatus#UNMAPPABLE} if the charset cannot represent the password.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param stored parsed PHC record
     * @return authentication status and, on success, the complete upgrade assessment
     * @throws ResourceLimitException if verification or write-key selection is denied
     */
    public AssessedVerification verifyAndAssess(char[] password, Charset charset, PasswordHash stored) {
        var result = authenticateText(password, charset, stored);
        return passwords().finishAssessment(stored, result, charset);
    }

    /**
     * Creates a new salted record only when the supplied password authenticates and an upgrade is
     * appropriate.
     *
     * @param password password input, borrowed for the call
     * @param encoded stored password representation
     * @return verification outcome with any authenticated replacement
     */
    public UpgradeResult verifyAndRehash(byte[] password, String encoded) {
        var parsed = passwords().parseForVerification(encoded);
        if (parsed == null) return Passwords.failedUpgrade(passwords().recordFailure(encoded));
        return verifyAndRehash(password, parsed);
    }

    /**
     * Creates a new salted record only when the supplied password authenticates and an upgrade is
     * appropriate.
     *
     * @param password password characters encoded as strict UTF-8
     * @param encoded stored password representation
     * @return verification outcome with any authenticated replacement
     */
    public UpgradeResult verifyAndRehash(char[] password, String encoded) {
        return verifyAndRehash(password, StandardCharsets.UTF_8, encoded);
    }

    /**
     * Creates a new salted record only when the supplied password authenticates and an upgrade is
     * appropriate.
     * <p>
     * The same encoding applies to the replacement. Use {@link PasswordMigration} to change it.
     * <p>
     * Reports {@link VerificationStatus#UNMAPPABLE} if the charset cannot represent the password.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param encoded stored password representation
     * @return verification outcome with any authenticated replacement
     */
    public UpgradeResult verifyAndRehash(char[] password, Charset charset, String encoded) {
        PasswordBuffers.requireEncodable(charset);
        var parsed = passwords().parseForVerification(encoded);
        if (parsed == null) return Passwords.failedUpgrade(passwords().recordFailure(encoded));
        return verifyAndRehash(password, charset, parsed);
    }

    /**
     * Authenticates a parsed hash and creates a fresh replacement only when recommended.
     * Both operations use one private password snapshot, cleared before returning.
     * Key rotation retains the stored profile if the target would lower a protected parameter,
     * unless a custom migration policy explicitly approves the target.
     *
     * @param password borrowed password bytes
     * @param parsed stored PHC record
     * @return verification and any replacement
     */
    public UpgradeResult verifyAndRehash(byte[] password, PasswordHash parsed) {
        if (passwords().exceedsEncodedLength(parsed))
            return Passwords.failedUpgrade(Passwords.ENCODED_TOO_LONG);
        if (passwords().exceedsPasswordLength(password.length))
            return Passwords.failedUpgrade(Passwords.PASSWORD_TOO_LONG);
        // Callbacks can reach the original array between authentication and replacement.
        return Buffers.snapshot(runtime.temporaryAccount(), password, bytes -> passwords().upgrade(bytes, parsed));
    }

    /**
     * Authenticates a parsed hash and creates a fresh replacement only when recommended.
     * Key rotation retains the stored profile if the target would lower a protected parameter,
     * unless a custom migration policy explicitly approves the target.
     *
     * @param password borrowed password characters encoded as strict UTF-8
     * @param parsed stored PHC record
     * @return verification and any replacement
     */
    public UpgradeResult verifyAndRehash(char[] password, PasswordHash parsed) {
        return verifyAndRehash(password, StandardCharsets.UTF_8, parsed);
    }

    /**
     * Authenticates a parsed hash and creates a fresh replacement only when recommended.
     * Key rotation retains the stored profile if the target would lower a protected parameter,
     * unless a custom migration policy explicitly approves the target.
     * <p>
     * The same encoding applies to the replacement. Use {@link PasswordMigration} to change it.
     * <p>
     * Reports {@link VerificationStatus#UNMAPPABLE} if the charset cannot represent the password.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param parsed stored PHC record
     * @return verification and any replacement
     */
    public UpgradeResult verifyAndRehash(char[] password, Charset charset, PasswordHash parsed) {
        return withVerificationInput(password, charset, parsed,
                pwd -> passwords().upgrade(pwd, parsed, PasswordEncoding.text(charset)), UPGRADE_FAILURES);
    }

    /**
     * Writes a replacement for a credential already authenticated by an external verifier.
     * This operation performs no authentication, source profile comparison or persistence.
     * Never grant access based on this result. Use {@link PasswordMigration} for Argon2 sources.
     * The writer selects one key ID and checks its policy and budget before drawing a salt.
     * A refusal by the temporary storage budget, including for the initial snapshot or
     * character encoding, returns an admission deferral. Salt generator exceptions propagate.
     *
     * @param password externally authenticated password bytes, borrowed for the call
     * @return a bare PHC replacement or a typed write deferral
     */
    public PasswordWriteResult writeAfterAuthentication(byte[] password) {
        return passwords().writeVerified(password);
    }

    /**
     * Writes a replacement after external authentication as described by
     * {@link #writeAfterAuthentication(byte[])}. This method does not authenticate the password.
     *
     * @param password externally authenticated characters, encoded as strict UTF-8
     * @return a bare PHC replacement or a typed write deferral
     * @throws IllegalArgumentException if the input contains malformed UTF-16
     */
    public PasswordWriteResult writeAfterAuthentication(char[] password) {
        return writeAfterAuthentication(password, StandardCharsets.UTF_8);
    }

    /**
     * Writes a replacement after external authentication as described by
     * {@link #writeAfterAuthentication(byte[])}. This method does not authenticate the password.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @return a bare PHC replacement or a typed write deferral, including
     *         {@link MigrationDeferralReason#DESTINATION_ENCODING_UNSUPPORTED}
     * @throws IllegalArgumentException if the input contains malformed UTF-16
     */
    public PasswordWriteResult writeAfterAuthentication(char[] password, Charset charset) {
        return passwords().writeVerified(password, charset);
    }

    // Key derivation

    /**
     * Returns raw output. Clear the returned array after use.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param length requested number of bytes
     * @return derived key bytes for the caller to erase
     */
    public byte[] deriveKey(byte[] password, byte[] salt, int length) {
        Objects.requireNonNull(password);
        preflight(salt.length, length, false);
        byte[] out = new byte[length];
        deriveKeyInto(password, salt, out);
        return out;
    }

    /**
     * Returns raw output. Clear the returned array after use.
     *
     * @param password password characters encoded as strict UTF-8
     * @param salt salt bytes
     * @param length requested number of bytes
     * @return derived key bytes for the caller to erase
     */
    public byte[] deriveKey(char[] password, byte[] salt, int length) {
        Objects.requireNonNull(password);
        return deriveKey(password, StandardCharsets.UTF_8, salt, length);
    }

    /**
     * Derives raw bytes using an explicit character encoding. Wipe the returned key after use.
     * @param password borrowed characters
     * @param charset trusted password encoding, with strict error handling
     * @param salt original salt
     * @param length requested byte count
     * @return derived key
     * @throws ArithmeticException if the encoded password exceeds the Java buffer size limit
     */
    public byte[] deriveKey(char[] password, Charset charset, byte[] salt, int length) {
        preflight(salt.length, length, false);
        return encodeRaw(password, charset, bytes -> {
            byte[] out = new byte[length];
            deriveKeyInto(bytes, MemorySegment.ofArray(salt), MemorySegment.ofArray(out));
            return out;
        });
    }

    /**
     * Writes a complete array.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     */
    public void deriveKeyInto(byte[] password, byte[] salt, byte[] out) {
        lowLevel().hashPasswordInto(password, salt, out);
    }

    /**
     * Writes a complete array.
     *
     * @param password password characters encoded as strict UTF-8
     * @param salt salt bytes
     * @param out writable caller-owned destination
     */
    public void deriveKeyInto(char[] password, byte[] salt, byte[] out) {
        deriveKeyInto(password, StandardCharsets.UTF_8, salt, out);
    }

    /**
     * Writes a complete array.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param salt salt bytes
     * @param out writable caller-owned destination
     */
    public void deriveKeyInto(char[] password, Charset charset, byte[] salt, byte[] out) {
        deriveKeyInto(password, charset, salt, MemorySegment.ofArray(out));
    }

    /**
     * Writes a complete array using reusable working memory.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param memory exact-sized workspace or {@link Argon2Workspace#view}, disjoint from inputs and output
     */
    public void deriveKeyInto(byte[] password, byte[] salt, byte[] out, Argon2Workspace memory) {
        lowLevel().hashPasswordIntoWithMemory(password, salt, out, memory);
    }

    /**
     * Writes a complete array using reusable working memory.
     *
     * @param password password characters encoded as strict UTF-8
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param memory exact-sized workspace or {@link Argon2Workspace#view}, disjoint from inputs and output
     */
    public void deriveKeyInto(char[] password, byte[] salt, byte[] out, Argon2Workspace memory) {
        deriveKeyInto(password, StandardCharsets.UTF_8, salt, out, memory);
    }

    /**
     * Writes a complete array using reusable working memory.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param memory exact-sized workspace or {@link Argon2Workspace#view}, disjoint from inputs and output
     */
    public void deriveKeyInto(char[] password, Charset charset, byte[] salt, byte[] out, Argon2Workspace memory) {
        deriveKeyInto(password, charset, salt, MemorySegment.ofArray(out), memory);
    }

    /**
     * Writes the requested range without modifying the surrounding array.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param offset starting byte offset in the destination
     * @param length requested number of bytes
     */
    public void deriveKeyInto(byte[] password, byte[] salt, byte[] out, int offset, int length) {
        deriveKeyInto(password, salt, MemorySegment.ofArray(out).asSlice(offset, length));
    }

    /**
     * Writes the requested range without modifying the surrounding array.
     *
     * @param password password characters encoded as strict UTF-8
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param offset starting byte offset in the destination
     * @param length requested number of bytes
     */
    public void deriveKeyInto(char[] password, byte[] salt, byte[] out, int offset, int length) {
        deriveKeyInto(password, StandardCharsets.UTF_8, salt, out, offset, length);
    }

    /**
     * Writes the requested range without modifying the surrounding array.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param offset starting byte offset in the destination
     * @param length requested number of bytes
     */
    public void deriveKeyInto(char[] password, Charset charset, byte[] salt, byte[] out, int offset, int length) {
        deriveKeyInto(password, charset, salt, MemorySegment.ofArray(out).asSlice(offset, length));
    }

    /**
     * Writes the requested range using reusable working memory.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param offset starting byte offset in the destination
     * @param length requested number of bytes
     * @param memory exact-sized workspace or {@link Argon2Workspace#view}, disjoint from inputs and output
     */
    public void deriveKeyInto(
            byte[] password,
            byte[] salt,
            byte[] out,
            int offset,
            int length,
            Argon2Workspace memory) {
        deriveKeyInto(password, salt, MemorySegment.ofArray(out).asSlice(offset, length), memory);
    }

    /**
     * Writes the requested range using reusable working memory.
     *
     * @param password password characters encoded as strict UTF-8
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param offset starting byte offset in the destination
     * @param length requested number of bytes
     * @param memory exact-sized workspace or {@link Argon2Workspace#view}, disjoint from inputs and output
     */
    public void deriveKeyInto(
            char[] password,
            byte[] salt,
            byte[] out,
            int offset,
            int length,
            Argon2Workspace memory) {
        deriveKeyInto(password, StandardCharsets.UTF_8, salt, out, offset, length, memory);
    }

    /**
     * Writes the requested range using reusable working memory.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param offset starting byte offset in the destination
     * @param length requested number of bytes
     * @param memory exact-sized workspace or {@link Argon2Workspace#view}, disjoint from inputs and output
     */
    public void deriveKeyInto(
            char[] password, Charset charset,
            byte[] salt,
            byte[] out,
            int offset,
            int length,
            Argon2Workspace memory) {
        deriveKeyInto(password, charset, salt, MemorySegment.ofArray(out).asSlice(offset, length), memory);
    }

    /**
     * Writes a segment from binary input.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     */
    public void deriveKeyInto(byte[] password, byte[] salt, MemorySegment out) {
        deriveKeyInto(MemorySegment.ofArray(password), MemorySegment.ofArray(salt), out);
    }

    /**
     * Writes a segment from UTF-8 input.
     *
     * @param password password characters encoded as strict UTF-8
     * @param salt salt bytes
     * @param out writable caller-owned destination
     */
    public void deriveKeyInto(char[] password, byte[] salt, MemorySegment out) {
        deriveKeyInto(password, StandardCharsets.UTF_8, salt, out);
    }

    /**
     * Writes a segment from the specified encoding.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param salt salt bytes
     * @param out writable caller-owned destination
     */
    public void deriveKeyInto(char[] password, Charset charset, byte[] salt, MemorySegment out) {
        deriveCharacters(password, charset, salt, out, null);
    }

    /**
     * Writes a segment from binary input.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param workspace exact-sized workspace or an exclusive {@link Argon2Workspace#view}
     */
    public void deriveKeyInto(
            byte[] password, byte[] salt, MemorySegment out, Argon2Workspace workspace) {
        deriveKeyInto(MemorySegment.ofArray(password), MemorySegment.ofArray(salt), out, workspace);
    }

    /**
     * Writes a segment from UTF-8 input.
     *
     * @param password password characters encoded as strict UTF-8
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param workspace exact-sized workspace or an exclusive {@link Argon2Workspace#view}
     */
    public void deriveKeyInto(
            char[] password, byte[] salt, MemorySegment out, Argon2Workspace workspace) {
        deriveKeyInto(password, StandardCharsets.UTF_8, salt, out, workspace);
    }

    /**
     * Writes a segment from the specified encoding.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param workspace exact-sized workspace or an exclusive {@link Argon2Workspace#view}
     */
    public void deriveKeyInto(
            char[] password, Charset charset, byte[] salt, MemorySegment out, Argon2Workspace workspace) {
        deriveCharacters(password, charset, salt, out, Objects.requireNonNull(workspace));
    }

    /**
     * Writes the remaining range without advancing buffer positions. The input ranges may
     * overlap each other. The output range must be disjoint from both inputs.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     */
    public void deriveKeyInto(ByteBuffer password, ByteBuffer salt, ByteBuffer out) {
        deriveKeyInto(
                MemorySegment.ofBuffer(password),
                MemorySegment.ofBuffer(salt),
                MemorySegment.ofBuffer(out));
    }

    /**
     * Writes the remaining range without advancing buffer positions. The input ranges may
     * overlap each other. The output range must be disjoint from both inputs.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param workspace exact-sized workspace or an exclusive {@link Argon2Workspace#view}
     */
    public void deriveKeyInto(
            ByteBuffer password, ByteBuffer salt, ByteBuffer out, Argon2Workspace workspace) {
        deriveKeyInto(
                MemorySegment.ofBuffer(password),
                MemorySegment.ofBuffer(salt),
                MemorySegment.ofBuffer(out),
                workspace);
    }

    /**
     * Derives into a live writable segment. Password and salt may overlap each other.
     * Keep all segments live and the output disjoint from both inputs.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     */
    public void deriveKeyInto(MemorySegment password, MemorySegment salt, MemorySegment out) {
        lowLevel().hashPasswordInto(password, salt, out);
    }

    /**
     * Derives into a live writable segment. Password and salt may overlap each other.
     * Keep all segments live and the output disjoint from both inputs.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param out writable caller-owned destination
     * @param workspace exact-sized workspace or an exclusive {@link Argon2Workspace#view}
     */
    public void deriveKeyInto(
            MemorySegment password,
            MemorySegment salt,
            MemorySegment out,
            Argon2Workspace workspace) {
        lowLevel().hashPasswordIntoWithMemory(password, salt, out, workspace);
    }

    // Secret derivation

    /**
     * Derives directly into caller-owned storage using the runtime's derived-key policy.
     * Close it to erase the native key and release any sensitive page reservation.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param length requested number of bytes
     * @return derived secret owned by the caller
     * @throws MemoryLockException if a required lock fails
     * @throws ResourceLimitException if the workspace or sensitive page budget is exceeded
     * @throws MemoryAllocationException if native storage cannot be allocated
     */
    public Secret deriveSecret(byte[] password, byte[] salt, int length) {
        Objects.requireNonNull(password);
        preflight(salt.length, length, false);
        return Secret.derive(length, runtime.derivedKeyAccount(), out -> deriveKeyInto(password, salt, out));
    }

    /**
     * Derives directly into caller-owned storage using the runtime's derived-key policy.
     * Close it to erase the native key and release any sensitive page reservation.
     *
     * @param password password characters encoded as strict UTF-8
     * @param salt salt bytes
     * @param length requested number of bytes
     * @return derived secret owned by the caller
     * @throws MemoryLockException if a required lock fails
     * @throws ResourceLimitException if the workspace or sensitive page budget is exceeded
     * @throws MemoryAllocationException if native storage cannot be allocated
     */
    public Secret deriveSecret(char[] password, byte[] salt, int length) {
        return deriveSecret(password, StandardCharsets.UTF_8, salt, length);
    }

    /**
     * Derives directly into caller-owned storage using the runtime's derived-key policy.
     * Close it to erase the native key and release any sensitive page reservation.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param salt salt bytes
     * @param length requested number of bytes
     * @return derived secret owned by the caller
     * @throws MemoryLockException if a required lock fails
     * @throws ResourceLimitException if the workspace or sensitive page budget is exceeded
     * @throws MemoryAllocationException if native storage cannot be allocated
     */
    public Secret deriveSecret(char[] password, Charset charset, byte[] salt, int length) {
        PasswordBuffers.requireEncodable(charset);
        Objects.requireNonNull(password);
        preflight(salt.length, length, false);
        return Secret.derive(length, runtime.derivedKeyAccount(), out -> deriveKeyInto(password, charset, salt, out));
    }

    /**
     * Derives a labeled key. Checks nonblank names and AES, ChaCha20, DES and DESede sizes.
     * Other provider-specific labels are preserved.
     *
     * @param password password input, borrowed for the call
     * @param salt salt bytes
     * @param algorithm requested algorithm
     * @param length requested number of bytes
     * @return derived key with the requested algorithm label
     */
    public SecretKey deriveSecretKey(byte[] password, byte[] salt, String algorithm, int length) {
        checkLabel(algorithm, length);
        return copyKeyAndWipe(deriveKey(password, salt, length), algorithm);
    }

    /**
     * Derives a labeled key. Checks nonblank names and AES, ChaCha20, DES and DESede sizes.
     * Other provider-specific labels are preserved.
     *
     * @param password password characters encoded as strict UTF-8
     * @param salt salt bytes
     * @param algorithm requested algorithm
     * @param length requested number of bytes
     * @return derived key with the requested algorithm label
     */
    @SuppressWarnings("unused")
    public SecretKey deriveSecretKey(char[] password, byte[] salt, String algorithm, int length) {
        return deriveSecretKey(password, StandardCharsets.UTF_8, salt, algorithm, length);
    }

    /**
     * Derives a labeled key. Checks nonblank names and AES, ChaCha20, DES and DESede sizes.
     * Other provider-specific labels are preserved.
     *
     * @param password borrowed, stable password characters
     * @param charset trusted encoding for this operation, with strict error handling
     * @param salt salt bytes
     * @param algorithm requested algorithm
     * @param length requested number of bytes
     * @return derived key with the requested algorithm label
     */
    public SecretKey deriveSecretKey(char[] password, Charset charset, byte[] salt, String algorithm, int length) {
        checkLabel(algorithm, length);
        return copyKeyAndWipe(deriveKey(password, charset, salt, length), algorithm);
    }

    // Raw verification

    /**
     * Verifies a raw tag with the configured parameters and fixed secret, if any.
     * Supply trusted parameters, salt and expected length. As for raw derivation,
     * PHC verification limits do not apply. Invalid lengths and runtime errors propagate.
     * @param password borrowed input bytes
     * @param salt original salt
     * @param expected borrowed raw tag whose size determines the derived length
     * @return whether the complete tag matches
     */
    public boolean verifyRaw(byte[] password, byte[] salt, byte[] expected) {
        preflight(salt.length, expected.length, false);
        return verifyEncoded(MemorySegment.ofArray(password), salt, expected);
    }

    /**
     * Verifies a raw tag using strict UTF-8. See {@link #verifyRaw(byte[], byte[], byte[])}.
     * @param password borrowed characters
     * @param salt original salt
     * @param expected trusted raw tag
     * @return whether the complete tag matches
     */
    public boolean verifyRaw(char[] password, byte[] salt, byte[] expected) {
        return verifyRaw(password, StandardCharsets.UTF_8, salt, expected);
    }

    /**
     * Verifies a raw tag with an explicit encoding. See {@link #verifyRaw(byte[], byte[], byte[])}.
     * Returns false if the charset cannot represent the password.
     *
     * @param password borrowed characters
     * @param charset original password encoding, with strict error handling
     * @param salt original salt
     * @param expected trusted raw tag
     * @return whether the complete tag matches
     * @throws ArithmeticException if the encoded password exceeds the Java buffer size limit
     */
    public boolean verifyRaw(char[] password, Charset charset, byte[] salt, byte[] expected) {
        preflight(salt.length, expected.length, false);
        return Buffers.encoded(runtime.temporaryAccount(), password, charset, Integer.MAX_VALUE,
                bytes -> verifyEncoded(bytes, salt, expected), Buffers::encodingOverflow, () -> false);
    }

    // Iteration calibration

    /**
     * Calibrates from the configured iteration count up to the verification policy ceiling.
     * See {@link #calibrateIterations(Duration, long)} for the measurement procedure.
     * @param target desired positive time per derivation
     * @return recommendation without changing this engine
     */
    public IterationCalibration calibrateIterations(Duration target) {
        return calibrateIterations(target, Math.min(Argon2Limits.MAX_ITERATIONS, policy.maxIterations()));
    }

    /**
     * Measures synthetic raw derivations on this runtime. After one warm-up, each
     * candidate uses three samples. The search starts at the configured pass count
     * and respects the time target, requested and policy iteration ceilings, and
     * encoded PHC length. See {@link IterationCalibration}.{@code limit()}. If the starting
     * count is already too slow the report retains it and flags the missed target.
     * Run offline on an idle runtime. The target is not a timeout. Normal runtime
     * accounting applies. Probes use no real password, salt generator or pepper.
     * Validate the actual write profile separately, especially for a rotating key ID.
     * @param target desired positive time per derivation
     * @param maximum inclusive pass ceiling in the Argon2 range
     * @return measured recommendation without changing this engine
     * @throws IllegalArgumentException for invalid bounds or an invalid probe profile
     */
    public IterationCalibration calibrateIterations(Duration target, long maximum) {
        checkOpen();
        return IterationCalibrator.calibrate(this, target, maximum);
    }

    // Internal helpers

    /**
     * Binds already validated parameters for one password operation. The selected key is
     * borrowed for this call only. A rotating keyring must have been resolved by the caller.
     *
     * @param selected immutable parameters from write preflight or source verification
     * @param key fixed or freshly opened key, or null for an unpeppered operation
     * @return an engine with the resolved parameters and no keyring
     */
    Argon2 forDerivation(Argon2Parameters selected, @Nullable Secret key) {
        if (ring == null && secret == key && parameters.equals(selected)) return this;
        return new Argon2(this, selected, key);
    }

    /** @return the reusable facade, or a call-local one for a derivation engine */
    private Passwords passwords() {
        return passwords != null ? passwords : new Passwords(this);
    }

    private @Nullable Secret requireProtection(@Nullable Secret pepper) {
        if (pepper != null && runtime.pepperMemoryLock() == MemoryLock.REQUIRED && !pepper.isLocked()) {
            if (pepper.isClosed()) throw new IllegalStateException("Secret closed");
            throw Events.failure(new MemoryLockException(FailureStage.ALLOCATE, pepper.memoryLockResult()));
        }
        return pepper;
    }

    private void checkOpen() {
        if (runtime.isClosed()) throw new IllegalStateException("Runtime closed");
        if (secret != null && secret.isClosed()) throw new IllegalStateException("Secret closed");
    }

    /** Rejects invalid requests before allocating output or staging password data. */
    private void preflight(long saltLength, long outputLength, boolean supplied) {
        preflight(saltLength, outputLength, false, supplied, Access.workspaceBytes(parameters));
    }

    /** Checks the lane-rounded workspace requirement and returns its charge before reservation credit. */
    private long preflight(long saltLength, long outputLength, boolean fill, boolean supplied, long bytes) {
        checkOpen();
        if (ring != null) throw new IllegalStateException("Select a secret for raw operations");
        if (saltLength < Argon2Limits.MIN_SALT_LENGTH || saltLength > Argon2Limits.MAX_SALT_LENGTH)
            throw new IllegalArgumentException("Invalid salt length");
        if (!fill) {
            Buffers.checkOutputLength(outputLength);
            if (parameters.outputLength().orElse(outputLength) != outputLength)
                throw new IllegalArgumentException("Incorrect fixed length");
        }
        long charge = supplied ? bytes : runtime.workspaceChargeBytes(bytes);
        runtime.checkBudget(bytes, charge, true);
        return charge;
    }

    /** Copies the derived key into the JCA object and erases the temporary array on every exit. */
    private static SecretKey copyKeyAndWipe(byte[] bytes, String algorithm) {
        try {
            return new SecretKeySpec(bytes, algorithm);
        } finally {
            PasswordBuffers.wipe(bytes);
        }
    }

    private static void checkLabel(String algorithm, int length) {
        if (algorithm.isBlank()) throw new IllegalArgumentException("Blank key algorithm");
        boolean valid = switch (algorithm.toUpperCase(Locale.ROOT)) {
            case "AES", "AESWRAP", "AESWRAPPAD" -> length == 16 || length == 24 || length == 32;
            case "CHACHA20", "CHACHA20-POLY1305" -> length == 32;
            case "DES" -> length == 8;
            case "DESEDE", "TRIPLEDES" -> length == 24;
            default -> true;
        };
        if (!valid) throw new IllegalArgumentException("Invalid key length for algorithm");
    }

    private void useSecret(Consumer<MemorySegment> action) {
        if (ring != null) throw new IllegalStateException("Select a secret for raw operations");
        if (secret == null) action.accept(MemorySegment.NULL);
        else secret.use(action);
    }

    /** Completes input cleanup before the caller can consult the write key or rehash policy. */
    private Passwords.Authentication authenticateText(char[] password, Charset charset, PasswordHash parsed) {
        return withVerificationInput(password, charset, parsed,
                pwd -> passwords().authenticate(pwd, parsed), AUTHENTICATION_FAILURES);
    }

    /**
     * Binds failure factories once without retaining any request data.
     * @param recordTooLong encoded record rejection
     * @param passwordTooLong password byte limit rejection
     * @param unmappable character encoding rejection
     * @param <T> verification or upgrade result
     */
    private record InputFailures<T>(Supplier<T> recordTooLong, Supplier<T> passwordTooLong, Supplier<T> unmappable) {
        /** Maps the three shared input failures into the operation's result type. */
        private InputFailures(Function<Verification, T> map) {
            this(() -> map.apply(Passwords.ENCODED_TOO_LONG), () -> map.apply(Passwords.PASSWORD_TOO_LONG),
                    () -> map.apply(Passwords.UNMAPPABLE));
        }
    }

    private static final InputFailures<Passwords.Authentication> AUTHENTICATION_FAILURES =
            new InputFailures<>(Passwords.Authentication::failed);
    private static final InputFailures<UpgradeResult> UPGRADE_FAILURES = new InputFailures<>(Passwords::failedUpgrade);

    /**
     * Checks the stored length before encoding and confines the password to the operation.
     * Even a rejected record must not hide an invalid charset.
     *
     * @param password caller-owned characters
     * @param charset requested encoding
     * @param parsed parsed source record
     * @param operation verification or upgrade within the temporary buffer lifetime
     * @param rejected maps input failures to the requested result type
     * @param <T> result type
     * @return the operation result or mapped rejection
     */
    private <T> T withVerificationInput(char[] password, Charset charset, PasswordHash parsed,
            Function<MemorySegment, T> operation, InputFailures<T> rejected) {
        if (passwords().exceedsEncodedLength(parsed)) {
            PasswordBuffers.requireEncodable(charset);
            return rejected.recordTooLong().get();
        }
        return Buffers.encoded(runtime.temporaryAccount(), password, charset, policy.maxPasswordSize().toBytes(),
                operation, rejected.passwordTooLong(), rejected.unmappable());
    }

    private boolean verifyEncoded(MemorySegment password, byte[] salt, byte[] expected) {
        var saltView = MemorySegment.ofArray(salt);
        return MEMORY_ACCESS.verifyTag(lowLevel(), password, saltView, expected, expected.length,
                (tag, block, offset) -> MemorySegment.copy(tag, 0, block,
                        ValueLayout.JAVA_BYTE, offset, tag.length));
    }

    /** Checks caller-owned ranges before encoding. Only the ordinary overload can omit scratch. */
    private void deriveCharacters(char[] password, Charset charset, byte[] salt, MemorySegment out,
            @Nullable Argon2Workspace workspace) {
        var saltBytes = MemorySegment.ofArray(salt);
        Buffers.distinct(out, MemorySegment.ofArray(password), saltBytes);
        preflight(salt.length, out.byteSize(), workspace != null);
        encodeRaw(password, charset, pwd -> {
            if (workspace == null) deriveKeyInto(pwd, saltBytes, out);
            else deriveKeyInto(pwd, saltBytes, out, workspace);
            return Boolean.TRUE;
        });
    }

    private <T> T encodeRaw(char[] password, Charset charset, Function<MemorySegment, T> action) {
        return Buffers.encoded(runtime.temporaryAccount(), password, charset, Integer.MAX_VALUE, action,
                Buffers::encodingOverflow, Buffers::malformedPassword);
    }

    // Builder

    /** Mutable configuration for Argon2. */
    public static final class Builder {
        private static final Argon2Parameters DEFAULT_PARAMETERS = Argon2Parameters.builder().build();

        private int saltLength = Argon2Limits.RECOMMENDED_SALT_LENGTH;
        private @Nullable SecureRandom secureRandom;
        private @Nullable Argon2Runtime runtime;
        private @Nullable VerificationPolicy verificationPolicy;
        private @Nullable Secret secret;
        private @Nullable PepperKeyring ring;
        private Argon2Parameters snapshot = DEFAULT_PARAMETERS;
        private Argon2Parameters.@Nullable Builder edits;

        private Builder() {}

        /**
         * Removes the borrowed secret and rotating provider without closing either.
         *
         * @return this builder
         */
        public Builder withoutSecret() {
            secret = null;
            ring = null;
            return this;
        }

        /**
         * Clears the configured public selector. A keyring supplies its own on writes.
         *
         * @return this builder
         */
        public Builder clearKeyId() {
            editParameters().clearKeyId();
            return this;
        }

        /**
         * Clears public associated data.
         *
         * @return this builder
         */
        public Builder clearAssociatedData() {
            editParameters().clearAssociatedData();
            return this;
        }

        /**
         * Replaces the algorithm parameters and generated salt length together.
         *
         * @param value password-hashing profile
         * @return this builder
         */
        public Builder profile(PasswordProfile value) {
            return parameters(value.parameters()).saltLength(value.saltLength());
        }

        /**
         * Sets the generated PHC salt size, from 8 to 48 bytes.
         *
         * @param value salt length setting
         * @return this builder
         */
        public Builder saltLength(int value) {
            saltLength = value;
            return this;
        }

        /**
         * Sets the salt generator. Exceptions from this source propagate unchanged through hashing and migration.
         *
         * @param value secure random setting
         * @return this builder
         */
        public Builder secureRandom(SecureRandom value) {
            secureRandom = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Borrows an execution pool.
         *
         * @param value runtime setting
         * @return this builder
         */
        public Builder runtime(Argon2Runtime value) {
            runtime = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Sets limits on stored hashes.
         *
         * @param value verification policy setting
         * @return this builder
         */
        public Builder verificationPolicy(VerificationPolicy value) {
            verificationPolicy = Objects.requireNonNull(value);
            return this;
        }

        /** Copies the immutable settings only on the first edit after import or build. */
        private Argon2Parameters.Builder editParameters() {
            if (edits == null) edits = snapshot.toBuilder();
            return edits;
        }

        /** Shares a validated snapshot across builds until the next parameter edit. */
        private Argon2Parameters resolvedParameters() {
            if (edits != null) {
                snapshot = edits.build();
                edits = null;
            }
            return snapshot;
        }

        /**
         * Borrows a fixed secret for password hashing and raw operations, replacing any keyring.
         * A runtime with required pepper locking accepts only an already locked secret.
         *
         * @param value caller-owned secret kept open for the engine lifetime
         * @return this builder
         */
        public Builder secret(Secret value) {
            secret = Objects.requireNonNull(value);
            ring = null;
            return this;
        }

        /**
         * Uses a rotating pepper provider for PHC operations, replacing any fixed secret.
         * The provider selects the write ID. Use {@link #clearKeyId()} after copying
         * parameters or a profile with a static ID, before {@link #build()}.
         *
         * @param value provider that returns owned secret copies
         * @return this builder
         */
        public Builder keyring(PepperKeyring value) {
            ring = Objects.requireNonNull(value);
            secret = null;
            return this;
        }

        /**
         * Replaces all algorithm settings, discarding earlier parameter edits.
         * The builder may share the immutable value with engines it builds. Subsequent
         * changes affect only future builds.
         *
         * @param value parameters setting
         * @return this builder
         */
        public Builder parameters(Argon2Parameters value) {
            snapshot = Objects.requireNonNull(value);
            edits = null;
            return this;
        }

        /**
         * Selects the variant.
         *
         * @param value algorithm setting
         * @return this builder
         */
        public Builder algorithm(Algorithm value) {
            editParameters().algorithm(value);
            return this;
        }

        /**
         * Selects the Argon2 revision.
         *
         * @param value version setting
         * @return this builder
         */
        public Builder version(Version value) {
            editParameters().version(value);
            return this;
        }

        /**
         * Sets the number of passes.
         *
         * @param value iterations setting
         * @return this builder
         */
        public Builder iterations(long value) {
            editParameters().iterations(value);
            return this;
        }

        /**
         * Sets logical lanes, independent of workers.
         *
         * @param value parallelism setting
         * @return this builder
         */
        public Builder parallelism(int value) {
            editParameters().parallelism(value);
            return this;
        }

        /**
         * Fixes the output length in bytes.
         *
         * @param value output length setting
         * @return this builder
         */
        public Builder outputLength(long value) {
            editParameters().outputLength(value);
            return this;
        }

        /**
         * Sets a static public key ID. A nonempty ID conflicts with a rotating keyring.
         *
         * @param value key id setting
         * @return this builder
         */
        public Builder keyId(KeyId value) {
            editParameters().keyId(value);
            return this;
        }

        /**
         * Sets public context included in the computation.
         *
         * @param value associated data setting
         * @return this builder
         */
        public Builder associatedData(AssociatedData value) {
            editParameters().associatedData(value);
            return this;
        }

        /**
         * Sets the total requested memory across all lanes in whole KiB.
         *
         * @param value requested size
         * @return this builder
         * @throws ArithmeticException if the size is not a whole number of KiB
         */
        public Builder memory(MemorySize value) {
            editParameters().memory(value);
            return this;
        }

        /**
         * Allows lengths selected by the caller.
         *
         * @return this builder
         */
        public Builder variableOutputLength() {
            editParameters().variableOutputLength();
            return this;
        }

        /**
         * Validates the settings and creates a new instance.
         *
         * @return the configured instance
         * @throws IllegalArgumentException if both a nonempty static key ID and a keyring are configured
         */
        public Argon2 build() {
            return new Argon2(this, resolvedParameters());
        }
    }
}
