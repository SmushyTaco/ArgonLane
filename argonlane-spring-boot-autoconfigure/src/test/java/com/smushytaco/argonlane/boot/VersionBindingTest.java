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
import com.smushytaco.argonlane.config.Algorithm;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.config.WorkerScheduling;
import com.smushytaco.argonlane.memory.MemoryLock;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.env.YamlPropertySourceLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.io.ByteArrayResource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** Verifies name-based enum binding from property strings and typed YAML scalars. */
@NullMarked
class VersionBindingTest {
    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ArgonLaneAutoConfiguration.class))
            .withPropertyValues("argonlane.enabled=true");

    @Test
    void defaultsKeepTheCurrentRevisionAndRejectMissingVersions() {
        runner.run(context -> {
            var properties = context.getBean(ArgonLaneProperties.class);
            assertThat(properties.passwordEncoder().version()).isSameAs(Version.V13);
            assertThat(properties.verification().allowedVersions()).isEmpty();
            assertThat(properties.verification().versionlessAs()).isNull();
        });
    }

    @Test
    void propertiesAndYamlBindTheSameRevisionNames() throws IOException {
        var properties = runner.withPropertyValues("argonlane.password-encoder.version=V13",
                "argonlane.verification.allowed-versions=V10,V13", "argonlane.verification.versionless-as=V10");
        var yaml = yaml("""
                argonlane:
                  password-encoder:
                    version: V13
                  verification:
                    allowed-versions: [V10, V13]
                    versionless-as: V10
                """);
        for (var source : List.of(properties, yaml)) {
            source.run(context -> {
                assertThat(context).hasNotFailed();
                var settings = context.getBean(ArgonLaneProperties.class);
                assertThat(settings.passwordEncoder().version()).isSameAs(Version.V13);
                assertThat(settings.verification().allowedVersions()).containsExactlyInAnyOrder(Version.V10, Version.V13);
                assertThat(settings.verification().versionlessAs()).isSameAs(Version.V10);
                var engine = context.getBean(Argon2.class);
                assertThat(engine.parameters().version()).isSameAs(Version.V13);
                assertThat(engine.verificationPolicy().allowedVersions()).containsExactlyInAnyOrder(Version.V10, Version.V13);
                assertThat(engine.verificationPolicy().versionlessAs()).contains(Version.V10);
            });
        }
    }

    @Test
    void rejectsPhcNumbersOrdinalsAndNonNames() throws IOException {
        for (var key : List.of("argonlane.password-encoder.version", "argonlane.verification.versionless-as",
                "argonlane.verification.allowed-versions")) {
            boolean collection = key.endsWith("allowed-versions");
            for (var invalid : List.of("16", "19", "0", "1", "v13", "V1.3")) {
                String value = collection ? "V13," + invalid : invalid;
                rejects(runner.withPropertyValues(key + "=" + value), key, invalid);
                rejects(yaml(key + ": " + (collection ? "[" + value + "]" : value)), key, invalid);
            }
        }
    }

    @Test
    void enumNamesSupportSpringSpellingInYamlAndProperties() throws IOException {
        var properties = runner.withPropertyValues("argonlane.password-encoder.mode=verifier-only",
                "argonlane.password-encoder.algorithm=argon2id",
                "argonlane.verification.allowed-algorithms=ARGON2I,argon2id",
                "argonlane.runtime.worker-scheduling=shared",
                "argonlane.runtime.workspace-memory-lock=best-effort",
                "argonlane.runtime.temporary-memory-lock=BEST_EFFORT",
                "argonlane.runtime.pepper-memory-lock=required",
                "argonlane.runtime.derived-key-memory-lock=off");
        var yaml = yaml("""
                argonlane:
                  password-encoder:
                    mode: verifier-only
                    algorithm: argon2id
                  verification:
                    allowed-algorithms: [ARGON2I, argon2id]
                  runtime:
                    worker-scheduling: shared
                    workspace-memory-lock: best-effort
                    temporary-memory-lock: BEST_EFFORT
                    pepper-memory-lock: required
                    derived-key-memory-lock: off
                """);
        for (var source : List.of(properties, yaml)) {
            source.run(context -> {
                assertThat(context).hasNotFailed();
                var settings = context.getBean(ArgonLaneProperties.class);
                assertThat(settings.passwordEncoder().mode()).isEqualTo(ArgonLaneProperties.Mode.VERIFIER_ONLY);
                assertThat(settings.passwordEncoder().algorithm()).isEqualTo(Algorithm.ARGON2ID);
                assertThat(settings.verification().allowedAlgorithms())
                        .containsExactlyInAnyOrder(Algorithm.ARGON2I, Algorithm.ARGON2ID);
                var runtime = settings.runtime();
                assertThat(runtime.workerScheduling()).isEqualTo(WorkerScheduling.SHARED);
                assertThat(runtime.workspaceMemoryLock()).isEqualTo(MemoryLock.BEST_EFFORT);
                assertThat(runtime.temporaryMemoryLock()).isEqualTo(MemoryLock.BEST_EFFORT);
                assertThat(runtime.pepperMemoryLock()).isEqualTo(MemoryLock.REQUIRED);
                assertThat(runtime.derivedKeyMemoryLock()).isEqualTo(MemoryLock.OFF);
            });
        }
    }

    @Test
    void rejectsOrdinalsAcrossAllOtherEnumSettings() throws IOException {
        for (var key : List.of("argonlane.password-encoder.mode", "argonlane.password-encoder.algorithm",
                "argonlane.verification.allowed-algorithms", "argonlane.runtime.worker-scheduling",
                "argonlane.runtime.workspace-memory-lock", "argonlane.runtime.temporary-memory-lock",
                "argonlane.runtime.pepper-memory-lock", "argonlane.runtime.derived-key-memory-lock")) {
            boolean collection = key.endsWith("allowed-algorithms");
            for (var ordinal : List.of("0", "1")) {
                String value = collection ? "argon2id," + ordinal : ordinal;
                rejects(runner.withPropertyValues(key + "=" + value), key, ordinal);
                rejects(yaml(key + ": " + (collection ? "[" + value + "]" : value)), key, ordinal);
            }
        }
    }

    private static void rejects(ApplicationContextRunner source, String key, String invalid) {
        source.run(context -> {
            assertThat(context).as("%s must reject %s", key, invalid).hasFailed();
            assertThat(context.getStartupFailure()).hasStackTraceContaining(key);
        });
    }

    private ApplicationContextRunner yaml(String text) throws IOException {
        var resource = new ByteArrayResource(text.getBytes(StandardCharsets.UTF_8));
        var source = new YamlPropertySourceLoader().load("versions", resource).getFirst();
        return runner.withInitializer(context -> context.getEnvironment().getPropertySources().addFirst(source));
    }
}
