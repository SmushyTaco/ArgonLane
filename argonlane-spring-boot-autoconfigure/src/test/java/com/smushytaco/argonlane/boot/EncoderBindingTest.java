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
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.AssociatedData;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationPolicy;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder;
import com.smushytaco.argonlane.spring.ArgonLanePasswordVerifier;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/** Verifies encoder and verification-only modes with application overrides. */
@NullMarked
class EncoderBindingTest {
    private final ApplicationContextRunner runner = BootFixture.contextRunner();

    @Test
    void invalidEncodedCeilingFailsAtStartup() {
        runner.withPropertyValues("argonlane.enabled=true", "argonlane.verification.max-encoded-length=12")
                .run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void verifierOnlyVerifiesWithoutAWriteKeyOrAnAdmissibleWriteProfile() {
        var id = KeyId.of(new byte[] {1});
        var keys = new PepperKeyring() {
            @Override public KeyId currentKeyId() { throw new AssertionError("Requested write key"); }
            @Override public Optional<Secret> open(KeyId requested) {
                return Optional.of(Secret.copyOf(requested.bytes()));
            }
        };
        try (var secret = Secret.copyOf(id.bytes())) {
            var stored = Argon2.builder().memory(MemorySize.ofKiB(64)).keyId(id).secret(secret).build()
                    .hash("test".toCharArray());
            runner.withPropertyValues("argonlane.enabled=true", "argonlane.password-encoder.mode=verifier-only",
                            "argonlane.verification.max-memory=1MiB")
                    .withBean(PepperKeyring.class, () -> keys)
                    .run(ctx -> {
                        var adapter = ctx.getBean(ArgonLanePasswordVerifier.class);
                        assertThat(ctx).doesNotHaveBean(PasswordEncoder.class);
                        assertThat(adapter.matches("test", stored)).isTrue();
                    });
        }
    }

    @Test
    void verifierOnlyUsesRelaxedEnumBindingInEveryCondition() {
        for (String spelling : List.of("verifier-only", "VERIFIER_ONLY", "verifierOnly")) {
            runner.withPropertyValues("argonlane.enabled=true", "argonlane.password-encoder.mode=" + spelling)
                    .run(ctx -> {
                        assertThat(ctx).hasSingleBean(ArgonLanePasswordVerifier.class);
                        assertThat(ctx).doesNotHaveBean(PasswordEncoder.class);
                    });
        }
    }

    @Test
    void anEncoderOverrideDoesNotDisableWriteValidation() {
        var override = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofKiB(64)).build();
        for (var mode : List.of("direct", "delegating", "none")) {
            runner.withPropertyValues("argonlane.enabled=true", "argonlane.password-encoder.mode=" + mode,
                            "argonlane.verification.max-encoded-length=12")
                    .withBean(PasswordEncoder.class, () -> override)
                    .run(ctx -> assertThat(ctx).hasFailed());
        }
    }

    @Test
    void defaultAllowlistsFollowConfiguredVariantAndRevision() {
        var configured = runner.withPropertyValues("argonlane.enabled=true",
                "argonlane.password-encoder.memory=1MiB", "argonlane.password-encoder.mode=direct",
                "argonlane.password-encoder.algorithm=ARGON2I", "argonlane.password-encoder.version=V10");
        configured.run(ctx -> {
            var encoder = ctx.getBean(PasswordEncoder.class);
            var hash = encoder.encode("test");
            assertThat(hash).startsWith("$argon2i$v=16$");
            assertThat(encoder.matches("test", hash)).isTrue();
        });
        configured.withPropertyValues("argonlane.verification.allowed-versions=V13")
                .run(ctx -> assertThat(ctx).hasFailed());
        configured.withPropertyValues("argonlane.verification.allowed-algorithms=ARGON2ID")
                .run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void migrationBeanOnlyEnablesTheApprovedRouteChanges() {
        var old = ArgonLanePasswordEncoder.builder().memory(MemorySize.ofMiB(1))
                .associatedData(AssociatedData.of(new byte[] {1})).build();
        var stored = "{old}" + old.encode("test");
        var configured = runner.withPropertyValues("argonlane.enabled=true",
                        "argonlane.password-encoder.mode=delegating", "argonlane.password-encoder.memory=1MiB")
                .withBean(ArgonLaneEncoderCustomizer.class, () -> routes -> routes.register("old", old));
        configured.run(ctx -> {
            var encoder = ctx.getBean(PasswordEncoder.class);
            assertThat(encoder.matches("test", stored)).isTrue();
            assertThat(encoder.upgradeEncoding(stored)).isFalse();
        });
        configured.withBean(MigrationPolicy.class,
                        () -> MigrationPolicy.builder().allowAssociatedDataChange(true).build())
                .run(ctx -> assertThat(ctx.getBean(PasswordEncoder.class).upgradeEncoding(stored)).isTrue());
    }

    @Test
    void writeKeyIsSelectedExactlyOncePerManagedWriterAtStartup() {
        var calls = new AtomicInteger();
        var ring = new PepperKeyring() {
            @Override public KeyId currentKeyId() {
                calls.incrementAndGet();
                return KeyId.of(new byte[] {1});
            }
            @Override public Optional<Secret> open(KeyId id) {
                throw new AssertionError("Startup must not read secret bytes");
            }
        };
        for (String mode : List.of("none", "direct", "delegating", "verifier-only")) {
            calls.set(0);
            runner.withPropertyValues("argonlane.enabled=true", "argonlane.password-encoder.mode=" + mode)
                    .withBean(PepperKeyring.class, () -> ring)
                    .run(ctx -> {
                        assertThat(ctx).hasSingleBean(Argon2.class);
                        assertThat(calls.get()).isEqualTo("verifier-only".equals(mode) ? 0 : 1);
                    });
        }
    }

    @Test
    void verifierOnlyControlsAdapterRegistrationAndLeavesTheEngineAvailable() {
        runner.withPropertyValues("argonlane.enabled=true", "argonlane.password-encoder.mode=verifier-only",
                "argonlane.password-encoder.memory=1MiB").run(ctx -> {
            assertThat(ctx.getBean(ArgonLaneProperties.class).passwordEncoder().mode())
                    .isEqualTo(ArgonLaneProperties.Mode.VERIFIER_ONLY);
            assertThat(ctx).doesNotHaveBean(PasswordEncoder.class);
            var engine = ctx.getBean(Argon2.class);
            var verifier = ctx.getBean(ArgonLanePasswordVerifier.class);
            var password = "sample".toCharArray();
            assertThat(verifier.matches("sample", engine.hash(password))).isTrue();
            var previous = engine.toBuilder().memory(MemorySize.ofKiB(64)).build().hashParsed(password);
            var upgraded = engine.verifyAndRehash(password, previous).replacement().orElseThrow();
            assertThat(verifier.matches("sample", upgraded.encode())).isTrue();
        });
    }
}
