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

package consumer;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.boot.ArgonLaneAutoConfiguration;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.password.PasswordProfile;
import com.smushytaco.argonlane.spring.ArgonLaneEncoders;
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder;
import com.smushytaco.argonlane.spring.ArgonLanePasswordMigrator;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/** Exercises the staged starter and its transitive Spring dependencies without project substitution. */
public final class Main {
    private static final String EXPECTED_PREFIX = "{argonlane}";

    private Main() {}

    /**
     * Starts a minimal Spring context and checks both migration and verification.
     *
     */
    @SuppressWarnings("java:S1192")
    static void main() {
        try (var context = new AnnotationConfigApplicationContext()) {
            context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("test", Map.of(
                    "argonlane.enabled", "true",
                    "argonlane.password-encoder.mode", "delegating",
                    "argonlane.password-encoder.memory", "1MiB",
                    "argonlane.password-encoder.accept-bare-argon2", "true",
                    "argonlane.password-encoder.upgrade-legacy-ids", "true")));
            context.register(ArgonLaneAutoConfiguration.class);
            context.refresh();
            var engine = context.getBean(Argon2.class);
            var router = context.getBean(ArgonLanePasswordMigrator.class);
            var legacy = new BCryptPasswordEncoder();
            var writer = ArgonLanePasswordEncoder.of(engine);
            var bridge = ArgonLaneEncoders.delegating(writer)
                    .register("bcrypt", legacy).build();
            var old = "{bcrypt}" + legacy.encode("example");
            var migrated = bridge.verifyAndMigrate("example", old);
            if (bridge.verifyAndMigrate("wrong", old).authenticated()
                    || migrated.assessment().isPresent() || migrated.status() != MigrationStatus.MIGRATED
                    || !router.matches("example", migrated.replacement().orElseThrow()))
                throw new AssertionError("External migration failed");
            var hash = engine.hashParsed("example".toCharArray());
            var result = router.verifyAndMigrate("example", hash.encode());
            if (result.status() != MigrationStatus.MIGRATED || !result.assessment().orElseThrow().routeChanged()
                    || !router.matches("example", result.replacement().orElseThrow()))
                throw new AssertionError("Spring migration failed");
            var storedHash = new AtomicReference<>(hash.encode());
            var notice = new AtomicReference<MigrationStatus>();
            var migrating = router.authenticationProvider(
                    name -> User.withUsername(name).password(storedHash.get()).roles("USER").build(),
                    (_, original, replacement) -> storedHash.compareAndSet(original, replacement),
                    PasswordProfile.from(engine), report -> {
                        if (report.deferralReason().isPresent() || report.violation().isPresent()
                                || report.admissionFailure().isPresent())
                            throw new AssertionError("Unexpected deferral");
                        if (!result.assessment().equals(report.assessment()))
                            throw new AssertionError("Lost the route comparison");
                        if (!report.assessment().orElseThrow().migrationIntent().routeChangeRequested())
                            throw new AssertionError("Missing route request");
                        notice.set(report.status());
                    });
            var migrationAuth = migrating.authenticate(UsernamePasswordAuthenticationToken
                    .unauthenticated("user", "example"));
            if (migrationAuth == null || !migrationAuth.isAuthenticated()
                    || notice.get() != MigrationStatus.MIGRATED
                    || !router.matches("example", storedHash.get()) || !storedHash.get().startsWith(EXPECTED_PREFIX))
                throw new AssertionError("Migration provider failed");
            var provider = writer.verifier().authenticationProvider(
                    name -> User.withUsername(name).password(hash.encode()).roles("USER").build(),
                    PasswordProfile.from(hash));
            var token = UsernamePasswordAuthenticationToken.unauthenticated("user", "example");
            var verificationAuth = provider.authenticate(token);
            if (verificationAuth == null || !verificationAuth.isAuthenticated())
                throw new AssertionError("Verification failed");
        }
    }
}
