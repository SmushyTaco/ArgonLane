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

import com.smushytaco.argonlane.exception.MalformedPasswordException;
import com.smushytaco.argonlane.migration.MigrationDeferralReason;
import com.smushytaco.argonlane.migration.MigrationResult;
import com.smushytaco.argonlane.password.PasswordProfile;
import com.smushytaco.argonlane.spring.exception.StaleCredentialException;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * A Spring encoder with an explicit login-time migration operation. Ordinary Spring upgrades
 * are conservative when the writer cannot accept every credential supported by a source.
 */
public interface ArgonLanePasswordMigrator extends PasswordEncoder {
    /**
     * Creates a login provider with conditional migration and Spring account checks.
     * A changed credential terminates this attempt with {@link StaleCredentialException}. Expected migration deferrals leave the
     * original credential intact and allow authentication.
     *
     * @param users account lookup service
     * @param updates atomic credential update service
     * @param timingProfile trusted profile for synthetic work on unknown usernames
     * @return thread-safe provider for username and password authentication
     */
    default AuthenticationProvider authenticationProvider(UserDetailsService users,
            PasswordUpdateService updates, PasswordProfile timingProfile) {
        return authenticationProvider(users, updates, timingProfile, _ -> {});
    }

    /**
     * Creates a provider that also reports outcomes after successful account checks and
     * any required update. A refused update causes {@link StaleCredentialException}.
     * Listener failures cannot undo a login. Storage failures propagate.
     *
     * @param users account lookup service
     * @param updates atomic credential update service
     * @param timingProfile trusted profile for missing users, subject to the writer's limits
     * @param listener observer receiving no user identifiers or credential material
     * @return thread-safe provider for username and password authentication
     */
    AuthenticationProvider authenticationProvider(UserDetailsService users, PasswordUpdateService updates,
            PasswordProfile timingProfile, MigrationListener listener);

    /**
     * Authenticates against the original route before attempting a replacement. A destination
     * limit, policy refusal, unavailable write key or admission rejection can defer migration.
     * This includes a temporary budget refusal when encoding the replacement after authentication.
     * Malformed UTF-16 fails Argon2 authentication. After successful third-party authentication
     * it defers the write with {@link MigrationDeferralReason#INVALID_TEXT}.
     * Read failures, unexpected operational errors and exceptions from the salt generator
     * or rehash policy propagate unchanged, including
     * {@link MalformedPasswordException} from a callback.
     * No database write is performed.
     *
     * @param password candidate password
     * @param stored stored credential including its route prefix, if any
     * @return authentication outcome and optional tagged replacement or deferral reason
     */
    MigrationResult verifyAndMigrate(@Nullable CharSequence password, @Nullable String stored);
}
