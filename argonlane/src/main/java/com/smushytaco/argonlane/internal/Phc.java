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

import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordHash;
import org.jspecify.annotations.Nullable;

import java.util.Base64;
import java.util.Objects;

/** Strict parser and canonical encoding primitives shared by parameters and password records. */
public final class Phc {
    private static final Base64.Encoder ENCODER = Base64.getEncoder().withoutPadding();
    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    private static final int MEMORY = 1;
    private static final int TIME = 2;
    private static final int LANES = 4;
    private static final int KEY_ID = 8;
    private static final int DATA = 16;
    private static final int REQUIRED = MEMORY | TIME | LANES;

    private Phc() {}

    /**
     * Parses a PHC record without wrapping a successful result in an intermediate container.
     * Only malformed record errors are converted, so policy and migration failures propagate.
     * @param text PHC record
     * @return the parsed record, or null for invalid input
     */
    public static @Nullable PasswordHash tryParse(String text) {
        try {
            return PasswordHash.parse(text);
        } catch (IllegalArgumentException _) {
            return null;
        }
    }

    /**
     * @param length decoded salt length in bytes
     * @return whether the length falls outside the PHC range before application limits are applied
     */
    public static boolean invalidSaltLength(int length) {
        return length < Argon2Limits.MIN_SALT_LENGTH || length > Argon2Limits.MAX_PHC_SALT_LENGTH;
    }

    /**
     * @param length decoded tag length in bytes, before narrowing to an array length
     * @return whether the length falls outside the PHC range before application limits are applied
     */
    public static boolean invalidTagLength(long length) {
        return length < Argon2Limits.MIN_PHC_OUTPUT_LENGTH || length > Argon2Limits.MAX_PHC_OUTPUT_LENGTH;
    }

    /**
     * @param parameters parameters with an optional fixed output length
     * @return the requested length or the default PHC tag length in bytes
     */
    public static long effectiveOutputLength(Argon2Parameters parameters) {
        return parameters.outputLength().orElse(Argon2Parameters.DEFAULT_OUTPUT_LENGTH);
    }

    /**
     * @param parameters parameters to use for password hashing
     * @return the same parameters if fixed, otherwise a copy with the default PHC tag length
     */
    public static Argon2Parameters normalizeOutputLength(Argon2Parameters parameters) {
        return parameters.outputLength().isPresent() ? parameters
                : parameters.toBuilder().outputLength(Argon2Parameters.DEFAULT_OUTPUT_LENGTH).build();
    }

    /**
     * Checks an independently supplied revision without choosing a fallback for a versionless record.
     *
     * @param explicit revision stored in the record, or null when omitted
     * @param effective revision selected by the caller
     * @throws IllegalArgumentException if the record declares another revision
     */
    public static void checkVersion(@Nullable Version explicit, Version effective) {
        Objects.requireNonNull(effective);
        if (explicit != null && explicit != effective)
            throw new IllegalArgumentException("Source revision conflicts with explicit version");
    }

    /**
     * Compares the fixed PHC fields without resolving or allocating another profile.
     * Callers check the source revision separately so they can handle versionless records.
     *
     * @param stored parsed password record
     * @param p candidate parameters
     * @return whether the algorithm, costs, tag length and public metadata match
     */
    public static boolean matchesProfile(PasswordHash stored, Argon2Parameters p) {
        return p.outputLength().orElse(-1) == stored.tagLength()
                && p.algorithm() == stored.algorithm() && p.memory().equals(stored.memory())
                && p.iterations() == stored.iterations() && p.parallelism() == stored.parallelism()
                && p.keyId().equals(stored.keyId()) && p.associatedData().equals(stored.associatedData());
    }

    /**
     * Creates a parse failure without including the offending value.
     *
     * @return a fresh exception
     */
    public static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid Argon2 PHC field");
    }

    /**
     * Counts canonical PHC characters without serializing salt, tag or public metadata.
     *
     * @param algorithm Argon2 variant
     * @param version explicit version, or null for a versionless record
     * @param fields validated costs and metadata
     * @param saltBytes validated salt size
     * @param tagBytes validated tag size
     * @return canonical encoded length including dollar signs
     */
    public static int encodedLength(Algorithm algorithm, @Nullable Version version, Argon2ParameterFields fields,
            int saltBytes, int tagBytes) {
        int revision = version == null ? 0 : 3 + digits(version.number());
        int costs = 8 + digits(fields.memory().toKiB()) + digits(fields.iterations()) + digits(fields.parallelism());
        int key = fields.keyId().isEmpty() ? 0 : 7 + base64Length(fields.keyId().length());
        int data = fields.associatedData().isEmpty() ? 0 : 6 + base64Length(fields.associatedData().length());
        return 4 + algorithm.phcName().length() + revision + costs + key + data
                + base64Length(saltBytes) + base64Length(tagBytes);
    }

    private static int base64Length(int bytes) {
        return (bytes * 4 + 2) / 3;
    }

    private static int digits(long value) {
        int length = 1;
        while (value >= 10) {
            length++;
            value /= 10;
        }
        return length;
    }

    private static long number(String s, int start, int end) {
        if (start >= end || end - start > 10 || s.charAt(start) == '0') throw invalid();
        long n = 0;
        for (int i = start; i < end; i++) {
            int d = s.charAt(i) - '0';
            if (d < 0 || d > 9) throw invalid();
            n = n * 10 + d;
        }
        if (n > 0xffffffffL) throw invalid();
        return n;
    }

    /**
     * Parses a positive decimal field directly from a range of the original text.
     *
     * @param s text containing the field
     * @param start inclusive index of the first digit
     * @param end exclusive end of the digits
     * @return the value as a signed Java integer
     * @throws IllegalArgumentException for invalid bounds, leading zeros, non-digits or overflow
     */
    public static int integer(String s, int start, int end) {
        if (start < 0 || end > s.length()) throw invalid();
        long n = number(s, start, end);
        if (n > Integer.MAX_VALUE) throw invalid();
        return (int) n;
    }

    /**
     * Checks caller-owned PHC metadata before copying it into an immutable value.
     * @param value caller's bytes
     * @param max field length limit in bytes
     * @param field field name for diagnostics
     * @return an independently owned copy
     * @throws IllegalArgumentException if the field exceeds its limit
     */
    public static byte[] copyMetadata(byte[] value, int max, String field) {
        if (value.length > max) throw new IllegalArgumentException(field + " too long");
        return value.clone();
    }

    /**
     * Decodes a canonical unpadded Base64 field.
     *
     * @param value field text
     * @param max decoded length limit in bytes
     * @return freshly decoded bytes owned by the caller
     */
    public static byte[] decode(String value, int max) {
        int length = value.length();
        if (length > base64Length(max)) throw invalid();
        // The basic decoder checks the alphabet but accepts padding and nonzero unused bits.
        if (length != 0) {
            int last = ALPHABET.indexOf(value.charAt(length - 1));
            int remainder = length & 3;
            if (last < 0 || remainder == 1 || (remainder == 2 && (last & 15) != 0)
                    || (remainder == 3 && (last & 3) != 0)) throw invalid();
        }
        return Base64.getDecoder().decode(value);
    }

    /**
     * Encodes a binary PHC field.
     *
     * @param raw field bytes
     * @return unpadded Base64 text
     */
    public static String encode(byte[] raw) {
        return ENCODER.encodeToString(raw);
    }

    /**
     * Validates the shared Argon2 cost bounds independently of the revision.
     *
     * @param memoryKiB requested memory in KiB
     * @param iterations number of passes
     * @param parallelism logical lanes
     */
    public static void checkCosts(long memoryKiB, long iterations, int parallelism) {
        if (parallelism < Argon2Limits.MIN_PARALLELISM
                || parallelism > Argon2Limits.MAX_PARALLELISM
                || memoryKiB < Argon2Limits.MIN_MEMORY_PER_LANE.toKiB() * parallelism
                || memoryKiB > Argon2Limits.MAX_MEMORY.toKiB()
                || iterations < Argon2Limits.MIN_ITERATIONS
                || iterations > Argon2Limits.MAX_ITERATIONS)
            throw new IllegalArgumentException("Invalid Argon2 costs");
    }

    /**
     * Parses the comma-separated PHC parameter field, rejecting duplicates.
     *
     * @param s parameter text without delimiters around the field
     * @return validated costs and any public metadata
     */
    public static Argon2ParameterFields fields(String s) {
        return fields(s, 0, s.length());
    }

    /**
     * Reads a parameter range directly from the surrounding record.
     * @param s record containing the fields
     * @param start inclusive field offset
     * @param end exclusive field offset
     * @return validated parameters
     */
    public static Argon2ParameterFields fields(String s, int start, int end) {
        if (end - start > 256 || start < 0 || end > s.length() || start >= end) throw invalid();
        long memory = 0;
        long iterations = 0;
        int parallelism = 0;
        KeyId id = KeyId.empty();
        AssociatedData data = AssociatedData.empty();
        int seen = 0;
        while (true) {
            int stop = s.indexOf(',', start, end);
            if (stop < 0) stop = end;
            int eq = s.indexOf('=', start, stop);
            if (eq <= start || eq + 1 == stop) throw invalid();
            int field = switch (eq - start) {
                case 1 -> switch (s.charAt(start)) {
                    case 'm' -> MEMORY;
                    case 't' -> TIME;
                    case 'p' -> LANES;
                    default -> throw invalid();
                };
                case 4 -> s.startsWith("data", start) ? DATA : 0;
                case 5 -> s.startsWith("keyid", start) ? KEY_ID : 0;
                default -> throw invalid();
            };
            if (field == 0 || (seen & field) != 0) throw invalid();
            seen |= field;
            switch (field) {
                case MEMORY -> memory = number(s, eq + 1, stop);
                case TIME -> iterations = number(s, eq + 1, stop);
                case LANES -> parallelism = integer(s, eq + 1, stop);
                case KEY_ID -> id = KeyId.fromBase64(s.substring(eq + 1, stop));
                case DATA -> data = AssociatedData.fromBase64(s.substring(eq + 1, stop));
                default -> throw invalid();
            }
            if (stop == end) break;
            start = stop + 1;
        }
        if ((seen & REQUIRED) != REQUIRED) throw invalid();
        return new Argon2ParameterFields(MemorySize.ofKiB(memory), iterations, parallelism, id, data);
    }
}
