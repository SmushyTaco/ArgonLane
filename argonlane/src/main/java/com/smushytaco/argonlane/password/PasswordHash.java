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

import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.internal.Access;
import com.smushytaco.argonlane.internal.Phc;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandles;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

/** A complete PHC record. Call encode explicitly to obtain the sensitive text. */
public final class PasswordHash {
    // Only public revision markers are shared. The full PHC text is never cached.
    private static final String V10_FIELD = "$v=" + Version.V10.number();
    private static final String V13_FIELD = "$v=" + Version.V13.number();

    static {
        Access.RECORDS.bind(MethodHandles.lookup(), (p, salt, tag) -> create(p, salt, tag, true));
        Access.SALTS.bind(MethodHandles.lookup(), stored -> MemorySegment.ofArray(stored.salt).asReadOnly());
        Access.TAG_COPY.bind(MethodHandles.lookup(), (stored, block, offset) ->
                MemorySegment.copy(stored.tag, 0, block, ValueLayout.JAVA_BYTE,
                        offset, stored.tag.length));
    }

    private final Algorithm algorithm;
    private final @Nullable Version version;
    private final Argon2ParameterFields fields;
    private final byte[] salt;
    private final byte[] tag;
    private final int encodedLength;

    private PasswordHash(Algorithm algorithm, @Nullable Version version, Argon2ParameterFields fields,
            byte[] salt, byte[] tag, boolean owned) {
        if (Phc.invalidSaltLength(salt.length) || Phc.invalidTagLength(tag.length)) throw Phc.invalid();
        this.algorithm = algorithm;
        this.version = version;
        this.fields = fields;
        this.salt = owned ? salt : salt.clone();
        this.tag = owned ? tag : tag.clone();
        encodedLength = Phc.encodedLength(algorithm, version, fields, salt.length, tag.length);
    }

    /**
     * Copies and validates a record with an explicit version.
     *
     * @param p Argon2 parameters
     * @param salt salt bytes
     * @param tag tag
     * @return a new instance with the supplied data
     */
    public static PasswordHash of(Argon2Parameters p, byte[] salt, byte[] tag) {
        return create(p, salt, tag, false);
    }

    /** Shares profile validation while keeping caller-owned arrays outside the record. */
    private static PasswordHash create(Argon2Parameters p, byte[] salt, byte[] tag, boolean owned) {
        if (p.outputLength().orElse(tag.length) != tag.length) throw Phc.invalid();
        return new PasswordHash(p.algorithm(), p.version(), p.fields(), salt, tag, owned);
    }

    /**
     * Parses a complete PHC record without allocating algorithm workspace.
     *
     * @param text PHC string
     * @return the decoded value
     */
    public static PasswordHash parse(String text) {
        if (text.length() > Argon2Limits.MAX_PHC_LENGTH) throw Phc.invalid();
        if (!text.startsWith("$argon2")) throw Phc.invalid();
        int algorithmEnd = text.indexOf('$', 7);
        Algorithm algorithm;
        if (algorithmEnd == 9 && text.startsWith("id", 7)) algorithm = Algorithm.ARGON2ID;
        else if (algorithmEnd == 8 && text.charAt(7) == 'i') algorithm = Algorithm.ARGON2I;
        else if (algorithmEnd == 8 && text.charAt(7) == 'd') algorithm = Algorithm.ARGON2D;
        else throw Phc.invalid();
        int start = algorithmEnd + 1;
        Version version = null;
        if (text.startsWith("v=", start)) {
            int end = text.indexOf('$', start);
            if (end < 0) throw Phc.invalid();
            version = Version.fromNumber(Phc.integer(text, start + 2, end));
            start = end + 1;
        }
        int costsEnd = text.indexOf('$', start);
        if (costsEnd < 0) throw Phc.invalid();
        int saltEnd = text.indexOf('$', costsEnd + 1);
        if (saltEnd < 0 || text.indexOf('$', saltEnd + 1) >= 0) throw Phc.invalid();
        return new PasswordHash(algorithm, version, Phc.fields(text, start, costsEnd),
                Phc.decode(text.substring(costsEnd + 1, saltEnd), Argon2Limits.MAX_PHC_SALT_LENGTH),
                Phc.decode(text.substring(saltEnd + 1), Argon2Limits.MAX_PHC_OUTPUT_LENGTH), true);
    }

    /**
     * Returns empty for invalid encodings.
     *
     * @param text PHC string
     * @return the parsed hash, or empty for invalid input
     */
    public static Optional<PasswordHash> tryParse(String text) {
        return Optional.ofNullable(Phc.tryParse(text));
    }

    /**
     * Reads the stored cost and metadata fields without interpreting the revision.
     *
     * @return immutable fields independent of the algorithm, version and tag length
     */
    public Argon2ParameterFields fields() {
        return fields;
    }

    /**
     * Returns the length of the canonical PHC representation, preserving an omitted version.
     *
     * @return character count without allocating an encoded string
     */
    public int encodedLength() {
        return encodedLength;
    }

    /**
     * Returns canonical PHC text, preserving the absence of a version field.
     * Only the fixed version markers are reused across records.
     *
     * @return encoded password hash
     */
    public String encode() {
        String revision = switch (version) {
            case null -> "";
            case V10 -> V10_FIELD;
            case V13 -> V13_FIELD;
        };
        return "$"
                + algorithm.phcName()
                + revision
                + "$"
                + fields.encode()
                + "$"
                + Phc.encode(salt)
                + "$"
                + Phc.encode(tag);
    }

    /**
     * Returns the parameters of a record with an explicit revision.
     * For versionless input use {@link #parameters(Version)} with the source verifier's revision.
     *
     * @return resolved parameters including the actual tag length
     * @throws IllegalArgumentException if the record has no explicit revision
     */
    public Argon2Parameters parameters() {
        if (version == null) throw new IllegalArgumentException("Specify the effective version");
        return parameters(version);
    }

    /**
     * Resolves a missing revision without changing the stored record. An explicit revision
     * must agree with the supplied value.
     *
     * @param effectiveVersion revision established by the source verifier
     * @return resolved parameters including the actual tag length
     * @throws IllegalArgumentException if the supplied revision contradicts the record
     */
    public Argon2Parameters parameters(Version effectiveVersion) {
        Phc.checkVersion(version, effectiveVersion);
        return fields.resolve(algorithm, effectiveVersion, OptionalLong.of(tag.length));
    }

    /**
     * Reads the stored Argon2 variant without resolving the revision.
     *
     * @return stored Argon2 variant
     */
    public Algorithm algorithm() {
        return algorithm;
    }

    /**
     * Reads the number of passes without resolving the revision.
     *
     * @return number of passes
     */
    public long iterations() {
        return fields.iterations();
    }

    /**
     * Reads the number of logical lanes without resolving the revision.
     *
     * @return number of logical lanes
     */
    public int parallelism() {
        return fields.parallelism();
    }

    /**
     * Reads the public context without resolving the revision.
     *
     * @return public context, empty when absent
     */
    public AssociatedData associatedData() {
        return fields.associatedData();
    }

    /**
     * Reads the salt size without copying its bytes.
     *
     * @return stored salt length in bytes
     */
    public int saltLength() {
        return salt.length;
    }

    /**
     * Reads the tag size without copying its bytes.
     *
     * @return stored tag length in bytes
     */
    public int tagLength() {
        return tag.length;
    }

    /**
     * Reads the public pepper selector without resolving the revision.
     *
     * @return stored identifier or an empty identifier when absent
     */
    public KeyId keyId() {
        return fields.keyId();
    }

    /**
     * Returns an independent copy of the salt bytes.
     *
     * @return the salt bytes
     */
    public byte[] salt() {
        return salt.clone();
    }

    /**
     * Returns an independent copy of the authentication tag.
     *
     * @return the authentication tag
     */
    public byte[] tag() {
        return tag.clone();
    }

    /**
     * Returns only the version present in the original PHC record.
     *
     * @return the explicit version, or empty for versionless input
     */
    public Optional<Version> explicitVersion() {
        return Optional.ofNullable(version);
    }

    /**
     * Indicates whether the source text named a version.
     *
     * @return whether the PHC record includes a version field
     */
    public boolean hasExplicitVersion() {
        return version != null;
    }

    /** Compares stored values, including version presence. Use the engine for authentication. */
    @Override
    public boolean equals(@Nullable Object other) {
        return this == other || other instanceof PasswordHash hash
                && algorithm == hash.algorithm && version == hash.version && fields.equals(hash.fields)
                && Arrays.equals(salt, hash.salt)
                && Arrays.equals(tag, hash.tag);
    }

    /** Hashes the same fields used for structural equality. */
    @Override
    public int hashCode() {
        int result = 31 * (31 * algorithm.hashCode() + Objects.hashCode(version)) + fields.hashCode();
        result = 31 * result + Arrays.hashCode(salt);
        return 31 * result + Arrays.hashCode(tag);
    }

    /** Returns a redacted label. */
    @Override
    public String toString() {
        return "PasswordHash[redacted]";
    }

    /**
     * Returns the requested Argon2 memory cost recorded in the PHC fields.
     *
     * @return the requested Argon2 memory cost recorded in the PHC fields
     */
    public MemorySize memory() {
        return fields.memory();
    }
}
