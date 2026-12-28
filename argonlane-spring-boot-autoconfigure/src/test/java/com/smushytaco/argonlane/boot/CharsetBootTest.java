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

package com.smushytaco.argonlane.boot;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.spring.ArgonLanePasswordMigrator;
import com.smushytaco.argonlane.spring.ArgonLanePasswordVerifier;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Objects;

import static java.nio.charset.StandardCharsets.*;
import static org.junit.jupiter.api.Assertions.*;

/** Tests property binding for managed and application-provided engines. */
@NullMarked
class CharsetBootTest {
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ArgonLaneAutoConfiguration.class))
            .withPropertyValues("argonlane.enabled=true", "argonlane.password-encoder.memory=1MiB");
    private final String text = "café";

    @Test
    void verificationByteLimitUsesTheConfiguredCharset() {
        runner.withPropertyValues("argonlane.charset=ISO-8859-1", "argonlane.password-encoder.mode=direct",
                "argonlane.verification.max-password-size=4B").run(ctx -> {
            var encoder = ctx.getBean(PasswordEncoder.class);
            var stored = Objects.requireNonNull(encoder.encode(text));
            assertTrue(encoder.matches(text, stored));
            var engine = ctx.getBean(Argon2.class);
            assertTrue(engine.verify(text.getBytes(ISO_8859_1), stored));
            assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH,
                    engine.verifyDetailed(text.toCharArray(), UTF_8, stored).violation().orElseThrow());
        });
    }

    @Test
    void directAndVerifierOnlyUseTheConfiguredEncoding() {
        var latin = runner.withPropertyValues("argonlane.charset=ISO-8859-1");
        latin.withPropertyValues("argonlane.password-encoder.mode=direct").run(ctx -> {
            var encoder = ctx.getBean(PasswordEncoder.class);
            var engine = ctx.getBean(Argon2.class);
            var stored = Objects.requireNonNull(encoder.encode(text));
            assertTrue(encoder.matches(text, stored));
            assertTrue(engine.verify(text.toCharArray(), ISO_8859_1, stored));
            assertFalse(engine.verify(text.toCharArray(), stored));
        });
        latin.withPropertyValues("argonlane.password-encoder.mode=verifier-only").run(ctx -> {
            var verifier = ctx.getBean(ArgonLanePasswordVerifier.class);
            assertTrue(verifier.matches(text, ctx.getBean(Argon2.class).hash(text.toCharArray(), ISO_8859_1)));
        });
    }

    @Test
    void explicitWriterAndLegacyVerifierKeepIndependentCharsets() {
        var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).build();
        runner.withBean(Argon2.class, () -> engine)
                .withBean(ArgonLaneEncoderCustomizer.class, () -> routes ->
                        routes.register("old", ArgonLanePasswordVerifier.of(engine, ISO_8859_1)))
                .withPropertyValues("argonlane.password-encoder.mode=delegating", "argonlane.charset=UTF-16BE")
                .run(ctx -> {
                    var router = ctx.getBean(ArgonLanePasswordMigrator.class);
                    var stored = "{old}" + engine.hash(text.toCharArray(), ISO_8859_1);
                    var next = router.verifyAndMigrate(text, stored).replacement().orElseThrow();
                    assertTrue(router.matches(text, next));
                    assertTrue(engine.verify(text.toCharArray(), UTF_16BE, next.substring("{argonlane}".length())));
                });
    }

    @Test
    void aliasesDefaultToUtf8IndependentlyOfWriterAndSupportExplicitOverrides() {
        var delegated = runner.withPropertyValues("argonlane.password-encoder.mode=delegating",
                "argonlane.password-encoder.spring-argon2-aliases=true", "argonlane.charset=UTF-16BE");
        delegated.run(ctx -> {
            var router = ctx.getBean(ArgonLanePasswordMigrator.class);
            var engine = ctx.getBean(Argon2.class);
            var stored = "{argon2}" + engine.hash(text.toCharArray());
            var next = router.verifyAndMigrate(text, stored).replacement().orElseThrow();
            assertTrue(engine.verify(text.toCharArray(), UTF_16BE, next.substring("{argonlane}".length())));
        });
        delegated.withPropertyValues("argonlane.password-encoder.spring-argon2-charset=ISO-8859-1").run(ctx -> {
            var router = ctx.getBean(ArgonLanePasswordMigrator.class);
            var engine = ctx.getBean(Argon2.class);
            var prefix = "{argon2@SpringSecurity_v5_8}";
            assertTrue(router.matches(text, prefix + engine.hash(text.toCharArray(), ISO_8859_1)));
            assertFalse(router.matches(text, prefix + engine.hash(text.toCharArray())));
        });
    }

    @Test
    void decodeOnlyConfigurationsFailDuringBinding() {
        var delegate = runner.withPropertyValues("argonlane.password-encoder.mode=delegating",
                "argonlane.password-encoder.spring-argon2-aliases=true");
        for (String key : new String[]{"argonlane.charset", "argonlane.password-encoder.spring-argon2-charset"}) {
            delegate.withPropertyValues(key + "=ISO-2022-CN").run(ctx -> {
                Throwable cause = Objects.requireNonNull(ctx.getStartupFailure());
                while (cause.getCause() != null) cause = cause.getCause();
                assertInstanceOf(IllegalArgumentException.class, cause);
                assertEquals("Password charset must support encoding", cause.getMessage());
            });
        }
    }
}
