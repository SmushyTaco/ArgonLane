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
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.Argon2Limits;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/** Checks auto-configuration, bean overrides and ownership on shutdown. */
@NullMarked
class AutoConfigurationTest {
    private final ApplicationContextRunner runner = BootFixture.contextRunner();

    @AutoConfiguration(after = ArgonLaneAutoConfiguration.class)
    @SuppressWarnings("java:S6665")
    static class LaterMetrics {
        @Bean(destroyMethod = "")
        SimpleMeterRegistry lateRegistry() {
            return new SimpleMeterRegistry();
        }
    }

    /** Boot's binding defaults must follow both presets, including lock-dependent byte charges. */
    @Test
    void boundDefaultsFollowJavaPresets() {
        for (boolean sustained : new boolean[]{false, true}) {
            for (var lock : MemoryLock.values()) {
                try (var expected = Argon2Runtime.builder().sustainedLoad(sustained).workspaceMemoryLock(lock).build()) {
                    runner.withPropertyValues("argonlane.enabled=true",
                            "argonlane.runtime.sustained-load=" + sustained,
                            "argonlane.runtime.workspace-memory-lock=" + lock.name()).run(context -> {
                        var actual = context.getBean(Argon2Runtime.class);
                        assertThat(actual.workerThreads()).isEqualTo(expected.workerThreads());
                        assertThat(actual.workerScheduling()).isEqualTo(expected.workerScheduling());
                        assertThat(actual.maxConcurrentOperations()).isEqualTo(expected.maxConcurrentOperations());
                        assertThat(actual.workspacePooling()).isEqualTo(expected.workspacePooling());
                        assertThat(actual.maxCachedWorkspaces()).isEqualTo(expected.maxCachedWorkspaces());
                        assertThat(actual.maxCachedMemory()).isEqualTo(expected.maxCachedMemory());
                        assertThat(actual.workspaceMemoryBudget()).isEqualTo(expected.workspaceMemoryBudget());
                        var engine = context.getBean(Argon2.class);
                        assertThat(engine.parameters().memory()).isEqualTo(Argon2Parameters.DEFAULT_MEMORY);
                        assertThat(engine.verificationPolicy().maxMemory()).isEqualTo(Argon2Limits.DEFAULT_MAX_MEMORY);
                        assertThat(engine.verificationPolicy().maxPasswordSize()).isEqualTo(Argon2Limits.DEFAULT_MAX_PASSWORD_SIZE);
                    });
                }
            }
        }
    }

    @Test
    void mvcAndReactiveContextsUseTheBorrowedRuntime() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
            var config = AutoConfigurations.of(ArgonLaneAutoConfiguration.class);
            String[] properties = {
                "argonlane.enabled=true", "argonlane.password-encoder.mode=direct"
            };
            new WebApplicationContextRunner()
                    .withConfiguration(config)
                    .withPropertyValues(properties)
                    .withBean(Argon2Runtime.class, () -> runtime)
                    .run(
                            ctx -> {
                                assertThat(ctx).hasSingleBean(PasswordEncoder.class);
                                assertThat(ctx.getBean(Argon2.class).runtime()).isSameAs(runtime);
                            });
            new ReactiveWebApplicationContextRunner()
                    .withConfiguration(config)
                    .withPropertyValues(properties)
                    .run(ctx -> assertThat(ctx).hasSingleBean(PasswordEncoder.class));
        }
    }

    @Test
    void optInAndOverrides() {
        runner.run(ctx -> assertThat(ctx).doesNotHaveBean(Argon2.class));
        var enabled =
                runner.withPropertyValues(
                        "argonlane.enabled=true", "argonlane.password-encoder.memory=1MiB");
        enabled.run(
                ctx ->
                        assertThat(ctx)
                                .hasSingleBean(Argon2.class)
                                .doesNotHaveBean(PasswordEncoder.class));
        var existing = ArgonLanePasswordEncoder.defaults();
        enabled.withPropertyValues("argonlane.password-encoder.mode=direct")
                .withBean(PasswordEncoder.class, () -> existing)
                .run(ctx -> assertThat(ctx.getBean(PasswordEncoder.class)).isSameAs(existing));
        enabled.withPropertyValues(
                        "argonlane.password-encoder.mode=delegating",
                        "argonlane.metrics.enabled=true")
                .withBean(SimpleMeterRegistry.class, SimpleMeterRegistry::new)
                .run(
                        ctx -> {
                            var encoder = ctx.getBean(PasswordEncoder.class);
                            var hash = encoder.encode("abc");
                            assertThat(hash).startsWith("{argonlane}$argon2id$v=19$m=1024");
                            assertThat(encoder.matches("abc", hash)).isTrue();
                            assertThat(
                                            ctx.getBean(SimpleMeterRegistry.class)
                                                    .get("argonlane.duration")
                                                    .timer()
                                                    .count())
                                    .isEqualTo(2);
                        });
        enabled.withPropertyValues("argonlane.password-encoder.parallelism=50")
                .run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void migrationAndMetricsCoexistWithCustomObservers() {
        var count = new AtomicInteger();
        runner.withPropertyValues("argonlane.enabled=true", "argonlane.metrics.enabled=true",
                        "argonlane.password-encoder.memory=1MiB",
                        "argonlane.password-encoder.mode=delegating",
                        "argonlane.password-encoder.accept-bare-argon2=true",
                        "argonlane.password-encoder.upgrade-legacy-ids=true",
                        "argonlane.verification.versionless-as=V13",
                        "argonlane.verification.accept-unpeppered=true")
                .withBean(SimpleMeterRegistry.class, SimpleMeterRegistry::new)
                .withBean(Argon2Listener.class, () -> new Argon2Listener() {
                    @Override public void onCompleted(OperationReport report) { count.incrementAndGet(); }
                })
                .run(ctx -> {
                    var engine = ctx.getBean(Argon2.class);
                    assertThat(engine.verificationPolicy().acceptUnpeppered()).isTrue();
                    assertThat(engine.verificationPolicy().versionlessAs()).contains(Version.V13);
                    var encoder = ctx.getBean(PasswordEncoder.class);
                    var bare = engine.hash("test".toCharArray());
                    assertThat(encoder.upgradeEncoding(bare)).isTrue();
                    assertThat(encoder.matches("test", bare.replace("$v=19", ""))).isTrue();
                    assertThat(count.get()).isEqualTo(2);
                    assertThat(ctx.getBean(SimpleMeterRegistry.class).get("argonlane.duration")
                            .timer().count()).isEqualTo(2);
                });
    }

    @Test
    void suppliedEngineOwnsItsRuntimeAndMetricsFollowItsLifetime() {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).runtime(runtime).build();
            var registry = new SimpleMeterRegistry();
            runner.withPropertyValues("argonlane.enabled=true", "argonlane.metrics.enabled=true")
                    .withBean(Argon2.class, () -> engine)
                    .withBean(SimpleMeterRegistry.class, () -> registry, b -> b.setDestroyMethodName(""))
                    .run(ctx -> {
                        assertThat(ctx).doesNotHaveBean(Argon2Runtime.class);
                        assertThat(ctx.getBean(Argon2.class)).isSameAs(engine);
                        try (var workspace = runtime.allocateWorkspace(engine.parameters())) {
                            assertThat(registry.get("argonlane.memory.bytes").gauge().value())
                                    .isEqualTo((double) workspace.size().toBytes());
                            assertThat(registry.get("argonlane.memory.charged.bytes").gauge().value())
                                    .isEqualTo((double) workspace.allocationSize().toBytes());
                        }
                        engine.hash("test".toCharArray());
                        assertThat(registry.get("argonlane.duration").timer().count()).isEqualTo(1);
                    });
            assertThat(runtime.isClosed()).isFalse();
            engine.hash("test".toCharArray());
            assertThat(registry.get("argonlane.duration").timer().count()).isEqualTo(1);
            assertThat(registry.get("argonlane.total").timer().count()).isOne();
            registry.close();
        }
    }

    /** Closing the context must leave a new application gauge registered under the original meter ID. */
    @Test
    void shutdownKeepsApplicationReplacementWithTheSameMeterId() {
        var registry = new SimpleMeterRegistry();
        try {
            var replacement = new AtomicReference<@Nullable Gauge>();
            runner.withPropertyValues("argonlane.enabled=true", "argonlane.metrics.enabled=true")
                    .withBean(SimpleMeterRegistry.class, () -> registry, b -> b.setDestroyMethodName(""))
                    .run(ctx -> {
                        assertThat(ctx).hasNotFailed();
                        var original = registry.get("argonlane.active").gauge();
                        assertThat(registry.remove(original)).isSameAs(original);
                        var application = Gauge.builder("argonlane.active", () -> 42.0).register(registry);
                        assertThat(application).isNotSameAs(original);
                        assertThat(application.getId()).isEqualTo(original.getId());
                        replacement.set(application);
                    });
            var retained = registry.get("argonlane.active").gauge();
            assertThat(retained).isSameAs(replacement.get());
            assertThat(retained.value()).isEqualTo(42.0);
            assertThat(registry.find("argonlane.queued").gauge()).isNull();
        } finally {
            registry.close();
        }
    }

    @Test
    void lateAutoConfigurationRecordsOnceAndReleasesTheBorrowedRuntime() {
        try (var runtime = Argon2Runtime.builder().build()) {
            var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).runtime(runtime).build();
            var captured = new AtomicReference<@Nullable SimpleMeterRegistry>();
            runner.withPropertyValues("argonlane.enabled=true", "argonlane.metrics.enabled=true")
                    .withBean(Argon2.class, () -> engine)
                    .withConfiguration(AutoConfigurations.of(LaterMetrics.class))
                    .run(ctx -> {
                        var registry = ctx.getBean(SimpleMeterRegistry.class);
                        captured.set(registry);
                        engine.hash("test".toCharArray());
                        assertThat(registry.get("argonlane.active").gauge().value()).isZero();
                        assertThat(registry.get("argonlane.memory.bytes").gauge().value()).isZero();
                        assertThat(registry.get("argonlane.duration").timer().count()).isOne();
                        assertThat(registry.get("argonlane.admission").timer().count()).isOne();
                        assertThat(registry.get("argonlane.release").timer().count()).isOne();
                        assertThat(registry.get("argonlane.queued").gauge().value()).isZero();
                        assertThat(registry.find("argonlane.queue").timer()).isNull();
                    });
            var registry = Objects.requireNonNull(captured.get());
            try {
                engine.hash("test".toCharArray());
                assertThat(registry.find("argonlane.active").gauge()).isNull();
                assertThat(registry.find("argonlane.memory.bytes").gauge()).isNull();
                assertThat(registry.find("argonlane.memory.charged.bytes").gauge()).isNull();
                assertThat(registry.get("argonlane.duration").timer().count()).isOne();
            } finally {
                registry.close();
            }
        }
    }

    @Test
    void enabledMetricsAreOptionalWithoutARegistry() {
        runner.withPropertyValues("argonlane.enabled=true", "argonlane.metrics.enabled=true",
                        "argonlane.password-encoder.memory=1MiB")
                .run(ctx -> {
                    assertThat(ctx).doesNotHaveBean(SimpleMeterRegistry.class);
                    var engine = ctx.getBean(Argon2.class);
                    assertThat(engine.hash("test".toCharArray())).startsWith("$argon2");
                });
    }
}
