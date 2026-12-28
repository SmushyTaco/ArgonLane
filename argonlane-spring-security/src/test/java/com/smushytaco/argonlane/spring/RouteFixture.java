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

import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.password.PepperKeyring;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

/** Supplies test credentials and routing helpers for Spring migrations. */
@NullMarked
final class RouteFixture {
    private RouteFixture() {}

    static final String PREFIX = "{argonlane}";

    @SuppressWarnings("java:S6665")
    static final class Keys implements PepperKeyring {
        int index = 1;
        int reads;
        boolean advance;
        boolean offline;
        boolean wide;

        @Override public KeyId currentKeyId() {
            reads++;
            if (offline) throw new IllegalStateException("Unavailable");
            var key = KeyId.of(wide ? new byte[8] : new byte[] {(byte) index});
            if (advance) index++;
            return key;
        }

        @Override public Optional<Secret> open(KeyId id) {
            return Optional.of(Secret.copyOf(id.bytes()));
        }
    }

    static UsernamePasswordAuthenticationToken token(String user) {
        return UsernamePasswordAuthenticationToken.unauthenticated(user, "test");
    }

    static PasswordEncoder legacyVerifier() {
        return new PasswordEncoder() {
            @Override public String encode(@Nullable CharSequence raw) { throw new AssertionError("Read only"); }
            @Override public boolean matches(@Nullable CharSequence raw, @Nullable String hash) {
                return raw != null && "test".contentEquals(raw) && "legacy".equals(hash);
            }
        };
    }
}
