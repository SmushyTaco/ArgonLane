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

import com.smushytaco.argonlane.migration.MigrationReport;
import com.smushytaco.argonlane.migration.MigrationResult;
import com.smushytaco.argonlane.spring.exception.StaleCredentialException;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;

import java.util.Objects;
import java.util.function.Consumer;

/** Carries a verified result through Spring's post-authentication checks without rehashing. */
final class MigrationProvider extends ArgonLanePasswordVerifier.Provider {
    private record Verified(String original, MigrationResult result) {}

    private static final class Attempt {
        private @Nullable Verified verified;
    }

    private final ScopedValue<Attempt> attempt = ScopedValue.newInstance();
    private final ArgonLanePasswordMigrator migrator;
    private final PasswordUpdateService updates;
    private final MigrationListener listener;

    MigrationProvider(UserDetailsService users, Consumer<@Nullable CharSequence> missingUserCheck,
            ArgonLanePasswordMigrator migrator, PasswordUpdateService updates, MigrationListener listener) {
        super(users, missingUserCheck);
        this.migrator = migrator;
        this.updates = Objects.requireNonNull(updates);
        this.listener = Objects.requireNonNull(listener);
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        return ScopedValue.where(attempt, new Attempt()).call(() -> super.authenticate(authentication));
    }

    @Override
    protected void additionalAuthenticationChecks(UserDetails user, UsernamePasswordAuthenticationToken token) {
        String original = user.getPassword();
        var result = migrator.verifyAndMigrate(credential(token), original);
        if (original == null || !result.authenticated()) throw new BadCredentialsException("Bad credentials");
        attempt.get().verified = new Verified(original, result);
    }

    @Override
    protected Authentication createSuccessAuthentication(Object principal, Authentication authentication,
            UserDetails user) {
        var verified = Objects.requireNonNull(attempt.get().verified);
        var result = verified.result();
        var success = super.createSuccessAuthentication(principal, authentication, user);
        if (result.replacement().isPresent()) {
            boolean stored = updates.replaceIfUnchanged(user, verified.original(), result.replacement().orElseThrow());
            getUserCache().removeUserFromCache(user.getUsername());
            if (!stored) throw new StaleCredentialException();
        }
        try {
            listener.onMigration(MigrationReport.from(result));
        } catch (RuntimeException _) {
            // An observer cannot roll back a committed credential update.
        }
        return success;
    }
}
