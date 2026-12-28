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
import com.smushytaco.argonlane.config.WorkerScheduling;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static com.smushytaco.argonlane.memory.Automatic.AUTOMATIC;
import static org.assertj.core.api.Assertions.assertThat;

/** Binds worker presets, cache settings and runtime overrides. */
@NullMarked
class RuntimeBindingTest {
    private final ApplicationContextRunner runner = BootFixture.contextRunner();

    @Test
    void bootUsesTheCoreWorkerDefaultUnlessExplicitlyConfigured() {
        var enabled = runner.withPropertyValues("argonlane.enabled=true");
        enabled.run(ctx -> {
            assertThat(ctx.getBean(ArgonLaneProperties.class).runtime().workerThreads()).isNull();
            assertThat(ctx.getBean(Argon2Runtime.class).workerThreads()).isEqualTo(Argon2Runtime.defaultWorkerThreads());
        });
        enabled.withPropertyValues("argonlane.runtime.worker-threads=3").run(ctx ->
                assertThat(ctx.getBean(Argon2Runtime.class).workerThreads()).isEqualTo(3));
        enabled.withPropertyValues("argonlane.runtime.worker-threads=0").run(ctx ->
                assertThat(ctx).hasFailed());
    }

    /** Bind automatic sizing through Boot without overriding an explicit worker budget. */
    @Test
    void sustainedLoadUsesTheRuntimePreset() {
        var preset = runner.withPropertyValues("argonlane.enabled=true", "argonlane.runtime.sustained-load=true");
        preset.run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.workerThreads()).isEqualTo(Argon2Runtime.sustainedLoadWorkerThreads());
            assertThat(runtime.maxConcurrentOperations()).isEqualTo(Argon2Runtime.sustainedLoadSlots(runtime.workerThreads()));
        });
        preset.withPropertyValues("argonlane.runtime.worker-threads=8").run(ctx ->
                assertThat(ctx.getBean(Argon2Runtime.class).maxConcurrentOperations()).isEqualTo(4));
    }

    @Test
    void automaticBindsToAllEightPresetSettings() {
        var settings = runner.withPropertyValues("argonlane.enabled=true",
                "argonlane.runtime.worker-threads=AUTOMATIC",
                "argonlane.runtime.worker-scheduling=Automatic",
                "argonlane.runtime.max-concurrent-operations=automatic",
                "argonlane.runtime.workspace-pooling=automatic",
                "argonlane.runtime.max-cached-workspaces=automatic",
                "argonlane.runtime.max-cached-memory=automatic",
                "argonlane.runtime.workspace-memory-budget=automatic",
                "argonlane.runtime.memory-lock-allowance=automatic");
        var defaults = runner.withPropertyValues("argonlane.enabled=true");
        for (var scenario : List.of(defaults, settings)) {
            for (boolean sustained : new boolean[]{false, true}) {
                scenario.withPropertyValues("argonlane.runtime.sustained-load=" + sustained).run(ctx -> {
                    assertThat(ctx).hasNotFailed();
                    var bound = ctx.getBean(ArgonLaneProperties.class).runtime();
                    assertThat(bound.workerThreads()).isNull();
                    assertThat(bound.workerScheduling()).isNull();
                    assertThat(bound.maxConcurrentOperations()).isNull();
                    assertThat(bound.workspacePooling()).isNull();
                    assertThat(bound.maxCachedWorkspaces()).isNull();
                    assertThat(bound.workspaceMemoryBudget()).isSameAs(AUTOMATIC);
                    assertThat(bound.maxCachedMemory()).isSameAs(AUTOMATIC);
                    assertThat(bound.memoryLockAllowance()).isSameAs(AUTOMATIC);
                    var runtime = ctx.getBean(Argon2Runtime.class);
                    try (var expected = Argon2Runtime.builder().sustainedLoad(sustained).build()) {
                        assertThat(runtime.workerThreads()).isEqualTo(expected.workerThreads());
                        assertThat(runtime.workerScheduling()).isEqualTo(expected.workerScheduling());
                        assertThat(runtime.maxConcurrentOperations()).isEqualTo(expected.maxConcurrentOperations());
                        assertThat(runtime.workspacePooling()).isEqualTo(expected.workspacePooling());
                        assertThat(runtime.maxCachedWorkspaces()).isEqualTo(expected.maxCachedWorkspaces());
                        assertThat(runtime.maxCachedMemory()).isEqualTo(expected.maxCachedMemory());
                        assertThat(runtime.workspaceMemoryBudget()).isEqualTo(expected.workspaceMemoryBudget());
                        assertThat(runtime.memoryLockAllowance()).isSameAs(AUTOMATIC);
                    }
                });
            }
        }
    }

    @Test
    void automaticIsRestrictedToPresetSettings() {
        var enabled = runner.withPropertyValues("argonlane.enabled=true");
        for (var invalid : new String[]{"workspace-pooling=sometimes", "worker-threads=unlimited",
                "worker-scheduling=auto", "max-cached-workspaces=1.5", "max-concurrent-operations=automatic + 1",
                "max-queued-operations=automatic", "sustained-load=automatic", "adjust-memory-lock-limits=automatic"}) {
            enabled.withPropertyValues("argonlane.runtime." + invalid).run(ctx -> assertThat(ctx).hasFailed());
        }
    }

    @Test
    void bootResolvesAutomaticAndUnlimitedSettingsAndCapsTheCombinedRequest() {
        var enabled = runner.withPropertyValues("argonlane.enabled=true", "argonlane.runtime.sustained-load=true",
                "argonlane.runtime.workspace-memory-lock=best-effort",
                "argonlane.runtime.pepper-memory-lock=best-effort",
                "argonlane.runtime.adjust-memory-lock-limits=true");
        enabled.withPropertyValues("argonlane.runtime.workspace-memory-budget=unlimited",
                "argonlane.runtime.max-cached-memory=Automatic",
                "argonlane.runtime.memory-lock-allowance=64 KiB + 4 KiB").run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.workspaceMemoryBudget()).isSameAs(MemorySize.UNLIMITED);
            assertThat(runtime.maxCachedMemorySetting()).isSameAs(MemorySize.AUTOMATIC);
            assertThat(runtime.maxCachedMemory()).isSameAs(MemorySize.UNLIMITED);
            assertThat(runtime.memoryLockDiagnostics().requestedAllowance()).isEqualTo(MemorySize.ofKiB(68));
        });
        enabled.withPropertyValues("argonlane.runtime.workspace-memory-budget=automatic",
                "argonlane.runtime.max-cached-memory=unlimited",
                "argonlane.runtime.memory-lock-allowance=automatic").run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            var expected = Argon2Runtime.sustainedLoadWorkspaceMemoryBudget(MemoryLock.BEST_EFFORT);
            assertThat(runtime.workspaceMemoryBudget()).isEqualTo(expected);
            assertThat(runtime.workspaceMemoryBudgetSetting()).isSameAs(MemorySize.AUTOMATIC);
            assertThat(runtime.maxCachedMemory()).isSameAs(MemorySize.UNLIMITED);
            assertThat(runtime.memoryLockAllowance()).isSameAs(MemorySize.AUTOMATIC);
            assertThat(runtime.memoryLockDiagnostics().requestedAllowance()).isEqualTo(expected.plus(MemorySize.ofMiB(1)));
        });
        enabled.withPropertyValues("argonlane.runtime.workspace-memory-budget=unlimited")
                .run(ctx -> assertThat(ctx).hasFailed());
    }

    /** Missing settings follow the runtime preset and an explicit false must stay false. */
    @Test
    void runtimeBindsAutomaticAndExplicitCacheSettings() {
        var base = runner.withPropertyValues("argonlane.enabled=true", "argonlane.runtime.worker-threads=4",
                "argonlane.runtime.workspace-memory-budget=101MiB");
        base.run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.workspacePooling()).isFalse();
            assertThat(runtime.workspaceIdleTimeout()).isEqualTo(Argon2Runtime.DEFAULT_WORKSPACE_IDLE_TIMEOUT);
        });
        var preset = base.withPropertyValues("argonlane.runtime.sustained-load=true",
                "argonlane.runtime.max-concurrent-operations=1");
        preset.withPropertyValues("argonlane.runtime.workspace-idle-timeout=250ms").run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.workspacePooling()).isTrue();
            assertThat(runtime.maxCachedWorkspaces()).isOne();
            assertThat(runtime.maxCachedMemory()).isEqualTo(MemorySize.ofMiB(101));
            assertThat(runtime.workspaceIdleTimeout()).isEqualTo(Duration.ofMillis(250));
        });
        preset.withPropertyValues("argonlane.runtime.workspace-pooling=false",
                "argonlane.runtime.max-cached-workspaces=3", "argonlane.runtime.max-cached-memory=9MiB",
                "argonlane.runtime.workspace-idle-timeout=0s").run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.workspacePooling()).isFalse();
            assertThat(runtime.maxCachedWorkspaces()).isEqualTo(3);
            assertThat(runtime.maxCachedMemory()).isEqualTo(MemorySize.ofMiB(9));
            assertThat(runtime.workspaceIdleTimeout()).isEqualTo(Duration.ZERO);
        });
        preset.withPropertyValues("argonlane.runtime.workspace-idle-timeout=-1s")
                .run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void sustainedLoadRespectsExplicitSettings() {
        var enabled = runner.withPropertyValues("argonlane.enabled=true", "argonlane.runtime.worker-threads=3",
                "argonlane.runtime.sustained-load=true");
        enabled.run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.workerScheduling()).isEqualTo(WorkerScheduling.ISOLATED);
            assertThat(runtime.maxConcurrentOperations()).isEqualTo(3);
        });
        enabled.withPropertyValues("argonlane.runtime.worker-scheduling=shared",
                "argonlane.runtime.max-concurrent-operations=1").run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.workerScheduling()).isEqualTo(WorkerScheduling.SHARED);
            assertThat(runtime.maxConcurrentOperations()).isOne();
        });
    }

    @Test
    void privateWorkspaceSettingsAndGauges() {
        runner.withPropertyValues("argonlane.enabled=true", "argonlane.metrics.enabled=true",
                "argonlane.password-encoder.memory=1MiB", "argonlane.runtime.workspace-pooling=true",
                "argonlane.runtime.worker-scheduling=isolated", "argonlane.runtime.worker-threads=4",
                "argonlane.runtime.max-concurrent-operations=2", "argonlane.runtime.max-cached-workspaces=1", "argonlane.runtime.max-cached-memory=2MiB")
                .withBean(SimpleMeterRegistry.class, SimpleMeterRegistry::new)
                .run(ctx -> {
                    var engine = ctx.getBean(Argon2.class);
                    var runtime = ctx.getBean(Argon2Runtime.class);
                    assertThat(runtime.workspacePooling()).isTrue();
                    assertThat(runtime.workerScheduling())
                            .isEqualTo(WorkerScheduling.ISOLATED);
                    assertThat(runtime.maxCachedWorkspaces()).isEqualTo(1);
                    assertThat(runtime.maxCachedMemory()).isEqualTo(MemorySize.ofMiB(2));
                    var password = "example".toCharArray();
                    assertThat(engine.verify(password, engine.hash(password))).isTrue();
                    var meters = ctx.getBean(SimpleMeterRegistry.class);
                    assertThat(meters.get("argonlane.cache.unused").gauge().value()).isZero();
                    assertThat(meters.get("argonlane.cache.hits").gauge().value()).isEqualTo(1);
                    assertThat(meters.get("argonlane.cache.idle").gauge().value()).isEqualTo(1);
                });
    }

    /** Boot settings retain automatic sizing across runtime copies. */
    @Test
    void automaticSlotsFollowWorkerChangesAfterBootBinding() {
        runner.withPropertyValues("argonlane.enabled=true", "argonlane.runtime.sustained-load=true",
                "argonlane.runtime.worker-threads=6").run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.maxConcurrentOperations()).isEqualTo(2);
            try (var resized = runtime.toBuilder().workerThreads(8).build()) {
                assertThat(resized.maxConcurrentOperations()).isEqualTo(4);
                assertThat(resized.maxCachedWorkspaces()).isEqualTo(4);
            }
        });
    }

    @Test
    void copiedBootRuntimeCanResumeAutomaticSizing() {
        runner.withPropertyValues("argonlane.enabled=true", "argonlane.runtime.sustained-load=true",
                "argonlane.runtime.worker-threads=6", "argonlane.runtime.max-concurrent-operations=1",
                "argonlane.runtime.max-cached-workspaces=1", "argonlane.runtime.max-cached-memory=7MiB")
                .run(ctx -> {
                    var original = ctx.getBean(Argon2Runtime.class);
                    try (var copy = original.toBuilder().maxConcurrentOperations(AUTOMATIC)
                            .maxCachedWorkspaces(AUTOMATIC).maxCachedMemory(AUTOMATIC).build()) {
                        assertThat(copy.maxConcurrentOperations()).isEqualTo(2);
                        assertThat(copy.maxCachedWorkspaces()).isEqualTo(2);
                        assertThat(copy.maxCachedMemory()).isEqualTo(MemorySize.ofBytes(268_435_708L));
                    }
                    assertThat(original.maxConcurrentOperations()).isOne();
                    assertThat(original.maxCachedMemory()).isEqualTo(MemorySize.ofMiB(7));
                });
    }

    /** Bound runtime options use the core range checks even when workspace pooling is off. */
    @Test
    void invalidRuntimeConversionsReportTheSetting() {
        var base = runner.withPropertyValues("argonlane.enabled=true", "argonlane.runtime.sustained-load=false");
        var settings = Map.of(
                "workspace-memory-budget=0B", "workspaceMemoryBudget",
                "max-cached-memory=0B", "maxCachedMemory",
                "admission-timeout=PT9223372036.854775808S", "admissionTimeout",
                "workspace-idle-timeout=PT9223372036.854775808S", "workspaceIdleTimeout");
        settings.forEach((property, name) -> base.withPropertyValues("argonlane.runtime." + property).run(ctx -> {
            assertThat(ctx).hasFailed();
            assertThat(ctx.getStartupFailure()).hasRootCauseInstanceOf(IllegalArgumentException.class)
                    .hasStackTraceContaining(name + " must be");
        }));
    }
}
