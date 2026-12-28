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

package com.smushytaco.argonlane.spring;

import com.smushytaco.argonlane.internal.migration.bridge.MigrationResults;
import com.smushytaco.argonlane.internal.migration.bridge.PasswordText;
import com.smushytaco.argonlane.migration.MigrationDeferralReason;
import com.smushytaco.argonlane.migration.MigrationPolicy;
import com.smushytaco.argonlane.migration.MigrationResult;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.password.PasswordProfile;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Routes explicitly registered Spring IDs and, optionally, unprefixed Argon2 records.
 * The selected route limits the encoded payload length, excluding the Spring ID.
 * Oversized records are rejected before examining the supplied password.
 */
public final class ArgonLaneEncoders {
    private static final int MAX_ID_LENGTH = 96;
    private static final Pattern ENCODER_ID = Pattern.compile("[a-zA-Z0-9@._-]{1," + MAX_ID_LENGTH + "}");

    private ArgonLaneEncoders() {}

    /**
     * Starts a migration using the supplied Argon2 encoder for new writes.
     *
     * @param encoder password encoder
     * @return this builder
     */
    public static Builder delegating(ArgonLanePasswordEncoder encoder) {
        return new Builder(encoder);
    }

    /** Registration is explicit. Unrecognized identifiers never fall through to another encoder. */
    public static final class Builder {
        private final Map<String, Registration> routes = new HashMap<>();
        private final ArgonLanePasswordEncoder argon;
        private String id = "argonlane";
        private @Nullable Source bare;
        private boolean upgradeLegacyIds;
        private MigrationPolicy migration = MigrationPolicy.defaults();

        /**
         * Sets default permissions for ArgonLane routes without an explicit policy.
         * Route overrides replace the entire default, independent of registration order.
         * Opaque third-party encoders remain the application's responsibility.
         *
         * @param value migration permissions
         * @return this builder
         */
        public Builder migrationPolicy(MigrationPolicy value) {
            migration = Objects.requireNonNull(value);
            return this;
        }

        private Builder(ArgonLanePasswordEncoder encoder) {
            argon = Objects.requireNonNull(encoder);
        }

        /**
         * Requests migration of accepted bare hashes and same-engine aliases to the write ID
         * after login. Separately wrapped instances of the same engine count as aliases.
         * A stronger stored profile still requires an explicit migration policy.
         *
         * @param value whether to upgrade even if only the identifier differs
         * @return this builder
         */
        public Builder upgradeLegacyIds(boolean value) {
            upgradeLegacyIds = value;
            return this;
        }

        private static String checked(String id) {
            if (!ENCODER_ID.matcher(id).matches())
                throw new IllegalArgumentException("Invalid encoder ID");
            return id;
        }

        /**
         * Selects the identifier used for new Argon2 writes.
         *
         * @param value write id setting
         * @return this builder
         */
        public Builder writeId(String value) {
            id = checked(value);
            return this;
        }

        /**
         * Registers both historical Spring identifiers using Spring's UTF-8 encoding,
         * independently of the writer's charset.
         *
         * @return this builder
         * @throws IllegalArgumentException if either ID is already registered, leaving both unchanged
         */
        public Builder springArgon2Aliases() {
            return springArgon2Aliases(StandardCharsets.UTF_8);
        }

        /**
         * Registers both historical Spring identifiers with a trusted original encoding.
         * Use only for records known to have been created using this encoding.
         * The writer retains its configured charset.
         *
         * @param charset original encoding shared by the two aliases
         * @return this builder
         * @throws IllegalArgumentException for duplicate routes or a decode-only charset
         */
        public Builder springArgon2Aliases(Charset charset) {
            String original = "argon2";
            String versioned = "argon2@SpringSecurity_v5_8";
            if (routes.containsKey(original) || routes.containsKey(versioned))
                throw new IllegalArgumentException("Duplicate encoder ID");
            var source = new Source(ArgonLanePasswordVerifier.of(argon.verifier().engine(), charset), null);
            routes.put(original, source);
            routes.put(versioned, source);
            return this;
        }

        /**
         * Accepts bare PHC records through the writer's verifier and default permissions.
         * Replaces any previously configured bare route.
         *
         * @return this builder
         */
        public Builder acceptBareArgon2() {
            return acceptBareArgon2(argon.verifier());
        }

        /**
         * Selects the sole verifier for bare Argon2 PHC records, using the default permissions.
         * Replaces any previous bare route. A failed verification never falls through to the writer.
         *
         * @param verifier borrowed source verifier
         * @return this builder
         */
        public Builder acceptBareArgon2(ArgonLanePasswordVerifier verifier) {
            bare = new Source(Objects.requireNonNull(verifier), null);
            return this;
        }

        /**
         * Selects the sole verifier for bare Argon2 PHC records with explicit permissions.
         * Replaces any previous bare route. Successful migrations use the configured write ID.
         *
         * @param verifier borrowed source verifier
         * @param policy complete permissions for this route, replacing the defaults
         * @return this builder
         */
        public Builder acceptBareArgon2(ArgonLanePasswordVerifier verifier, MigrationPolicy policy) {
            bare = new Source(Objects.requireNonNull(verifier), Objects.requireNonNull(policy));
            return this;
        }

        /**
         * Adds a distinct legacy validation route. For unknown source limits or a tighter
         * destination limit, use {@link ArgonLanePasswordMigrator#verifyAndMigrate} to migrate.
         * <p>
         * Third-party encoders default to 4096 UTF-16 units each for password and stored payload.
         * Register each underlying encoder directly to preserve its migration checks.
         *
         * @param name registered name
         * @param encoder password encoder
         * @return this builder
         * @throws IllegalArgumentException for nested ArgonLane migrators, invalid IDs or duplicate IDs
         */
        public Builder register(String name, PasswordEncoder encoder) {
            if (encoder instanceof ArgonLanePasswordMigrator)
                throw new IllegalArgumentException("Register the underlying encoders directly instead of nesting migrators");
            if (encoder instanceof ArgonLanePasswordEncoder source) return register(name, source.verifier());
            return register(name, encoder, 4096, 4096);
        }

        /**
         * Bounds a third-party route independently of the destination, before copying or delegation.
         * These size limits do not bound the encoder's own computation or embedded cost parameters.
         *
         * @param name registered identifier
         * @param encoder third-party verifier
         * @param maxPasswordChars positive maximum password length in UTF-16 units
         * @param maxEncodedLength positive maximum payload length excluding the identifier prefix
         * @return this builder
         * @throws IllegalArgumentException for invalid limits or IDs, duplicate IDs or ArgonLane encoders
         */
        public Builder register(String name, PasswordEncoder encoder, int maxPasswordChars, int maxEncodedLength) {
            if (encoder instanceof ArgonLanePasswordMigrator || encoder instanceof ArgonLanePasswordEncoder)
                throw new IllegalArgumentException("Use an ArgonLane verification route");
            if (maxPasswordChars < 1 || maxEncodedLength < 1)
                throw new IllegalArgumentException("Route limits must be positive");
            return add(name, new Legacy(Objects.requireNonNull(encoder), maxPasswordChars, maxEncodedLength));
        }

        /**
         * Adds a verification-only legacy route. Only historical key lookups are
         * required on the source, even when a replacement is generated.
         *
         * @param name registered encoder ID
         * @param verifier borrowed source verifier
         * @return this builder
         * @throws IllegalArgumentException for invalid or duplicate IDs
         */
        public Builder register(String name, ArgonLanePasswordVerifier verifier) {
            return add(name, new Source(Objects.requireNonNull(verifier), null));
        }

        /**
         * Registers an ArgonLane encoder using permissions specific to this route.
         * This policy replaces the default, including permissions set to false.
         *
         * @param name registered encoder ID
         * @param encoder source encoder used only for verification
         * @param policy complete permission set for this source
         * @return this builder
         * @throws IllegalArgumentException for invalid or duplicate IDs
         */
        public Builder register(String name, ArgonLanePasswordEncoder encoder, MigrationPolicy policy) {
            return register(name, encoder.verifier(), policy);
        }

        /**
         * Registers a verification-only source with its own complete migration policy.
         * The source needs no current write key. The router default is ignored for this ID.
         *
         * @param name registered encoder ID
         * @param verifier borrowed source verifier
         * @param policy complete permission set for this source
         * @return this builder
         * @throws IllegalArgumentException for invalid or duplicate IDs
         */
        public Builder register(String name, ArgonLanePasswordVerifier verifier, MigrationPolicy policy) {
            return add(name, new Source(Objects.requireNonNull(verifier), Objects.requireNonNull(policy)));
        }

        private Builder add(String name, Registration route) {
            if (routes.putIfAbsent(checked(name), route) != null)
                throw new IllegalArgumentException("Duplicate encoder ID");
            return this;
        }

        /**
         * Freezes the routing table. A registration under the write ID must use the
         * writer's exact engine instance, charset and effective migration permissions.
         * Each ArgonLane route retains its immutable migration configuration. Key selection
         * and upgrade decisions still run against the current keyring on each request.
         *
         * @return the configured instance
         * @throws IllegalArgumentException if the write ID has a conflicting source or policy
         */
        public ArgonLanePasswordMigrator build() {
            var existing = routes.get(id);
            if (existing != null && (!(existing instanceof Source source)
                    || source.verifier.engine() != argon.verifier().engine()
                    || !source.verifier.charset().equals(argon.charset())
                    || !source.permissions(migration).equals(migration)))
                throw new IllegalArgumentException("Write ID conflict");
            var map = new HashMap<String, Route>();
            map.put(id, bind(new Source(argon.verifier(), null), false));
            routes.forEach((name, registration) -> {
                if (!name.equals(id)) {
                    map.put(name, switch (registration) {
                        case Legacy legacy -> legacy;
                        case Source source -> bind(source, true);
                    });
                }
            });
            return new Router(argon, "{" + id + "}", Map.copyOf(map), bare == null ? null : bind(bare, true));
        }

        /** Resolves the final defaults and route identity once, without opening a key. */
        private ArgonRoute bind(Source source, boolean legacyId) {
            var reader = source.verifier;
            var writer = argon.verifier().engine();
            boolean changed = legacyId && (reader.engine() != writer || upgradeLegacyIds);
            var plan = PasswordMigration.builder().source(reader.engine()).destination(writer)
                    .policy(source.permissions(migration)).routeChanged(changed)
                    .sourceEncoding(reader.encoding()).destinationEncoding(argon.encoding()).build();
            return new ArgonRoute(reader, plan);
        }
    }

    private sealed interface Registration permits Source, Legacy {}

    private sealed interface Route permits ArgonRoute, Legacy {
        int maxEncodedLength();
        boolean matches(CharSequence raw, String stored);
    }

    private record Legacy(PasswordEncoder encoder, int maxPasswordChars, int maxEncodedLength) implements Registration, Route {
        @Override
        public boolean matches(CharSequence raw, String stored) {
            return raw.length() <= maxPasswordChars && encoder.matches(raw, stored);
        }
    }

    private record Source(ArgonLanePasswordVerifier verifier, @Nullable MigrationPolicy policy) implements Registration {
        MigrationPolicy permissions(MigrationPolicy defaults) {
            return Objects.requireNonNullElse(policy, defaults);
        }
    }

    private record ArgonRoute(ArgonLanePasswordVerifier verifier, PasswordMigration migration) implements Route {
        @Override
        public int maxEncodedLength() {
            return verifier.engine().verificationPolicy().maxEncodedLength();
        }

        @Override
        public boolean matches(CharSequence raw, String stored) {
            return verifier.matches(raw, stored);
        }
    }

    private record Router(
            ArgonLanePasswordEncoder argon,
            String writePrefix,
            Map<String, Route> routes,
            @Nullable ArgonRoute bare)
            implements ArgonLanePasswordMigrator {
        private record Entry(Route encoder, String payload) {}

        private @Nullable Entry route(@Nullable String value) {
            if (value == null) return null;
            Route encoder;
            int start;
            if (value.startsWith("{")) {
                // Bound the ID scan before creating any substring.
                int end = value.indexOf('}', 1, Math.min(MAX_ID_LENGTH + 2, value.length()));
                if (end < 2) return null;
                encoder = routes.get(value.substring(1, end));
                start = end + 1;
            } else {
                if (!value.startsWith("$argon2")) return null;
                encoder = bare;
                start = 0;
            }
            if (encoder == null || value.length() - start > encoder.maxEncodedLength()) return null;
            return new Entry(encoder, value.substring(start));
        }

        @Override
        public @Nullable String encode(@Nullable CharSequence raw) {
            return raw == null ? null : prefix(Objects.requireNonNull(argon.encode(raw)));
        }

        @Override
        public boolean matches(@Nullable CharSequence raw, @Nullable String stored) {
            var entry = route(stored);
            return entry != null
                    && raw != null
                    && !raw.isEmpty()
                    && entry.encoder.matches(raw, entry.payload);
        }

        @Override
        public boolean upgradeEncoding(@Nullable String stored) {
            var entry = route(stored);
            return entry != null && entry.encoder instanceof ArgonRoute source
                    && source.migration.canUpgradeAutomatically(entry.payload);
        }

        @Override
        public AuthenticationProvider authenticationProvider(UserDetailsService users,
                PasswordUpdateService updates, PasswordProfile timingProfile, MigrationListener listener) {
            return new MigrationProvider(users, argon.verifier().missingUserCheck(timingProfile),
                    this, updates, listener);
        }

        @Override
        public MigrationResult verifyAndMigrate(@Nullable CharSequence password, @Nullable String stored) {
            var entry = route(stored);
            if (entry == null || password == null || password.isEmpty()) return MigrationResult.failed();
            int length = password.length();
            if (entry.encoder instanceof ArgonRoute(ArgonLanePasswordVerifier verifier, PasswordMigration migration)) {
                if (!verifier.checkCopySize(password, length).isUnderflow())
                    return MigrationResult.failed();
                return ArgonLanePasswordVerifier.withCopy(password, length, copy -> {
                    var result = PasswordText.verifyAndMigrate(migration, copy, entry.payload);
                    return MigrationResults.prefixed(result, writePrefix);
                });
            }
            if (entry.encoder instanceof Legacy legacy && length > legacy.maxPasswordChars)
                return MigrationResult.failed();
            // The legacy route bounds the character copy. Keep the cheap UTF-8 check
            // and leave custom destination encoders untouched until after authentication.
            if (argon.charset() == StandardCharsets.UTF_8
                    && length > argon.verifier().engine().verificationPolicy().maxPasswordSize().toBytes())
                return entry.encoder.matches(password, entry.payload)
                        ? MigrationResult.deferred(MigrationDeferralReason.PASSWORD_TOO_LONG) : MigrationResult.failed();
            return ArgonLanePasswordVerifier.withCopy(password, length, copy -> {
                if (!entry.encoder.matches(CharBuffer.wrap(copy).asReadOnlyBuffer(), entry.payload))
                    return MigrationResult.failed();
                if (!PasswordText.wellFormed(copy)) return MigrationResult.deferred(MigrationDeferralReason.INVALID_TEXT);
                return migrateLegacy(copy);
            });
        }

        private MigrationResult migrateLegacy(char[] password) {
            var write = argon.verifier().engine().writeAfterAuthentication(password, argon.charset());
            return MigrationResults.legacy(write, writePrefix);
        }

        private String prefix(String hash) {
            return writePrefix + hash;
        }
    }
}
