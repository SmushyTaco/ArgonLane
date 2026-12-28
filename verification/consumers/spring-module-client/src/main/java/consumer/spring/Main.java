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

package consumer.spring;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.boot.ArgonLaneAutoConfiguration;
import com.smushytaco.argonlane.migration.MigrationReport;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.password.PasswordProfile;
import com.smushytaco.argonlane.spring.ArgonLanePasswordMigrator;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.Banner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.User;

import java.util.concurrent.atomic.AtomicReference;

/** Exercises Spring Boot startup, authentication and credential replacement on the module path. */
public final class Main {
    private Main() {}

    /**
     * Checks where the running JVM actually resolved a module.
     *
     * @param name JPMS module name
     * @param scheme expected URI scheme for the linked image or an external JAR
     */
    private static void requireLocation(String name, String scheme) {
        var module = ModuleLayer.boot().configuration().findModule(name).orElseThrow();
        var location = module.reference().location().orElseThrow();
        if (!scheme.equals(location.getScheme()))
            throw new AssertionError("Expected " + name + " from " + scheme + ", found " + location);
    }

    /**
     * Starts a non-web application and migrates a bare PHC credential at login.
     *
     * @param args pass {@code --hybrid} to verify the linked image and external modules
     */
    @SuppressWarnings("java:S1192")
    static void main(String[] args) {
        if (!Main.class.getModule().isNamed() || !ArgonLanePasswordMigrator.class.getModule().isNamed())
            throw new AssertionError("Spring consumer must run on the module path");
        var core = Argon2.class.getModule();
        String rules = "com.smushytaco.argonlane.internal.migration";
        var spring = ArgonLanePasswordMigrator.class.getModule();
        if (MigrationReport.class.getModule() != core || core.isExported(rules, spring)
                || !core.isExported(rules + ".bridge", spring)
                || core.isExported(rules + ".bridge", Main.class.getModule()))
            throw new AssertionError("Only the migration bridge should be exported to Spring");
        if (args.length == 1 && args[0].equals("--hybrid")) {
            requireLocation("com.smushytaco.argonlane", "jrt");
            requireLocation("com.smushytaco.argonlane.spring", "file");
            requireLocation("com.smushytaco.argonlane.boot", "file");
            requireLocation("com.smushytaco.argonlane.starter", "file");
            requireLocation("spring.boot", "file");
            requireLocation("consumer.spring", "file");
        }
        var app = new SpringApplication(ArgonLaneAutoConfiguration.class);
        app.setWebApplicationType(WebApplicationType.NONE);
        app.setBannerMode(Banner.Mode.OFF);
        app.setLogStartupInfo(false);
        try (var context = app.run("--argonlane.enabled=true",
                "--argonlane.runtime.worker-threads=automatic",
                "--argonlane.runtime.worker-scheduling=automatic",
                "--argonlane.runtime.max-concurrent-operations=automatic",
                "--argonlane.runtime.workspace-pooling=automatic",
                "--argonlane.runtime.max-cached-workspaces=automatic",
                "--argonlane.password-encoder.mode=delegating",
                "--argonlane.password-encoder.memory=1MiB + 1KiB",
                "--argonlane.verification.max-memory=2 * 513KiB",
                "--argonlane.password-encoder.accept-bare-argon2=true",
                "--argonlane.password-encoder.upgrade-legacy-ids=true")) {
            var engine = context.getBean(Argon2.class);
            if (engine.parameters().memory().toKiBExact() != 1025 || engine.verificationPolicy().maxMemory().toKiBExact() != 1026)
                throw new AssertionError("Spring Boot lost KiB precision on the module path");
            var migrator = context.getBean(ArgonLanePasswordMigrator.class);
            var stored = new AtomicReference<>(engine.hash("example".toCharArray()));
            var report = new AtomicReference<@Nullable MigrationReport>();
            var provider = migrator.authenticationProvider(
                    name -> User.withUsername(name).password(stored.get()).roles("USER").build(),
                    (_, original, replacement) -> stored.compareAndSet(original, replacement),
                    PasswordProfile.from(engine), report::set);
            var token = UsernamePasswordAuthenticationToken.unauthenticated("user", "example");
            var authentication = provider.authenticate(token);
            var outcome = report.get();
            if (outcome == null || outcome.status() != MigrationStatus.MIGRATED)
                throw new AssertionError("Missing Spring migration report");
            if (authentication == null || !authentication.isAuthenticated()
                    || !stored.get().startsWith("{argonlane}")
                    || !migrator.matches("example", stored.get()))
                throw new AssertionError("Modular Spring authentication or migration failed");
        }
    }
}
