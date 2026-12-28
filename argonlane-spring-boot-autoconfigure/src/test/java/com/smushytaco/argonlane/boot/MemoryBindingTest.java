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
import com.smushytaco.argonlane.memory.*;
import com.smushytaco.argonlane.platform.MemoryLockStatus;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.springframework.boot.json.JsonParserFactory;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/** Exercises memory expressions, lock policies and exact budgets through Boot binding. */
@NullMarked
class MemoryBindingTest {
    private final ApplicationContextRunner runner = BootFixture.contextRunner();

    /** Boot only requests process limits for explicit opt-in with an active lock policy. */
    @Test
    void budgetsAcceptUnlimitedAndFiniteExpressionsInTheSameRuntime() {
        runner.withPropertyValues("argonlane.enabled=true",
                "argonlane.runtime.sensitive-memory-budget=UNLIMITED",
                "argonlane.runtime.temporary-memory-budget=2 * 128 KiB",
                "argonlane.runtime.pepper-memory-budget=64 KiB",
                "argonlane.runtime.derived-key-memory-budget=unlimited",
                "argonlane.runtime.memory-lock-allowance=2 MiB",
                "argonlane.runtime.derived-key-memory-lock=best-effort",
                "argonlane.runtime.adjust-memory-lock-limits=true").run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.sensitiveMemoryBudget()).isSameAs(MemorySize.UNLIMITED);
            assertThat(runtime.temporaryMemoryBudget()).isEqualTo(MemorySize.ofKiB(256));
            assertThat(runtime.pepperMemoryBudget()).isEqualTo(MemorySize.ofKiB(64));
            assertThat(runtime.derivedKeyMemoryBudget()).isSameAs(MemorySize.UNLIMITED);
            assertThat(runtime.memoryLockAllowance()).isEqualTo(MemorySize.ofMiB(2));
            assertThat(runtime.memoryLockDiagnostics().requestedAllowance()).isEqualTo(MemorySize.ofMiB(2));
        });
    }

    @Test
    void bootRejectsUnlimitedFiniteSettingsAndUnboundedAdjustment() {
        var enabled = runner.withPropertyValues("argonlane.enabled=true");
        for (var invalid : new String[]{"workspace-memory-budget=unlimited + 1B", "max-cached-memory=automatic + 1B",
                "memory-lock-allowance=unlimited", "temporary-memory-budget=0 B",
                "derived-key-memory-budget=unlimited + 1B", "sensitive-memory-budget=automatic",
                "memory-budget=1 MiB", "sensitive-memory-lock-allowance=1 MiB"}) {
            enabled.withPropertyValues("argonlane.runtime." + invalid).run(ctx -> assertThat(ctx).hasFailed());
        }
        enabled.withPropertyValues("argonlane.runtime.sensitive-memory-budget=unlimited",
                "argonlane.runtime.adjust-memory-lock-limits=true",
                "argonlane.runtime.pepper-memory-lock=best-effort").run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void sensitiveSettingsBindSeparatelyFromWorkspaceSettings() {
        runner.withPropertyValues("argonlane.enabled=true",
                "argonlane.runtime.temporary-memory-lock=off",
                "argonlane.runtime.pepper-memory-lock=best-effort",
                "argonlane.runtime.derived-key-memory-lock=required",
                "argonlane.runtime.sensitive-memory-budget=1 MiB + 4 KiB").run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.temporaryMemoryLock()).isEqualTo(MemoryLock.OFF);
            assertThat(runtime.pepperMemoryLock()).isEqualTo(MemoryLock.BEST_EFFORT);
            assertThat(runtime.derivedKeyMemoryLock()).isEqualTo(MemoryLock.REQUIRED);
            assertThat(runtime.workspaceMemoryLock()).isEqualTo(MemoryLock.OFF);
            assertThat(runtime.sensitiveMemoryBudget()).isEqualTo(MemorySize.parse("1024 KiB + 4 KiB"));
            try (var secret = runtime.copySecret(new byte[]{1})) {
                assertThat(secret.memoryLockResult().status()).isNotEqualTo(MemoryLockStatus.NOT_REQUESTED);
            }
            assertThat(runtime.sensitiveMemoryStats().reservedMemory().toBytes()).isZero();
            assertThat(runtime.pepperMemoryStats()).isEqualTo(runtime.sensitiveMemoryStats());
        });
    }

    @Test
    void temporaryLocksCanBeEnabledAloneAndOldCombinedPropertyIsRejected() {
        var enabled = runner.withPropertyValues("argonlane.enabled=true");
        enabled.withPropertyValues("argonlane.runtime.temporary-memory-lock=required").run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.temporaryMemoryLock()).isEqualTo(MemoryLock.REQUIRED);
            assertThat(runtime.pepperMemoryLock()).isEqualTo(MemoryLock.OFF);
            assertThat(runtime.derivedKeyMemoryLock()).isEqualTo(MemoryLock.OFF);
        });
        enabled.withPropertyValues("argonlane.runtime.sensitive-memory-lock=required")
                .run(ctx -> assertThat(ctx).hasFailed());
    }

    @Test
    void lockLimitAdjustmentIsOptIn() {
        var base = runner.withPropertyValues("argonlane.enabled=true");
        base.withPropertyValues("argonlane.runtime.workspace-memory-lock=best-effort").run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.adjustMemoryLockLimits()).isFalse();
            assertThat(runtime.memoryLockDiagnostics().requestedAllowance().isZero()).isTrue();
            assertThat(runtime.memoryLockAdjustment().status()).isEqualTo(MemoryLockStatus.NOT_REQUESTED);
        });
        var adjusted = base.withPropertyValues("argonlane.runtime.adjust-memory-lock-limits=true");
        adjusted.run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.adjustMemoryLockLimits()).isTrue();
            assertThat(runtime.memoryLockAdjustment().status()).isEqualTo(MemoryLockStatus.NOT_REQUESTED);
        });
        adjusted.withPropertyValues("argonlane.runtime.workspace-memory-lock=required",
                "argonlane.runtime.workspace-memory-budget=65 MiB").run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.adjustMemoryLockLimits()).isTrue();
            assertThat(runtime.workspaceMemoryBudget()).isEqualTo(MemorySize.ofBytes(65L << 20));
            var report = runtime.memoryLockDiagnostics();
            assertThat(report.requestedAllowance()).isEqualTo(runtime.workspaceMemoryBudget());
            assertThat(report.adjustment()).isEqualTo(runtime.memoryLockAdjustment());
            assertThat(report.limits()).isPresent();
            assertThat(runtime.memoryLockAdjustment().status()).isNotEqualTo(MemoryLockStatus.NOT_REQUESTED);
        });
    }

    /** Automatic ordinary budgets include page alignment even for best-effort locking. */
    @Test
    void ordinaryBudgetRespectsLockModeAndExplicitCap() {
        for (var lock : List.of("best-effort", "required")) {
            var locked = runner.withPropertyValues("argonlane.enabled=true", "argonlane.runtime.workspace-memory-lock=" + lock);
            locked.run(ctx -> {
                var runtime = ctx.getBean(Argon2Runtime.class);
                assertThat(runtime.workspaceMemoryBudget()).isEqualTo(MemorySize.ofBytes(268_566_526L));
                assertThat(runtime.maxCachedMemory()).isEqualTo(MemorySize.ofBytes(134_348_798L));
            });
            locked.withPropertyValues("argonlane.runtime.workspace-memory-budget=256MiB").run(ctx ->
                    assertThat(ctx.getBean(Argon2Runtime.class).workspaceMemoryBudget()).isEqualTo(MemorySize.ofMiB(256)));
        }
    }

    /** Binding must preserve an explicit 256 MiB cap and allow omitted budgets to follow the preset. */
    @Test
    void workspaceMemoryBudgetFollowsPresetOnlyWhenOmitted() {
        var base = runner.withPropertyValues("argonlane.enabled=true");
        base.run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.workspaceMemoryBudget()).isEqualTo(MemorySize.ofBytes(268_435_582L));
            assertThat(runtime.maxCachedMemory()).isEqualTo(MemorySize.ofBytes(134_217_854L));
        });
        var preset = base.withPropertyValues("argonlane.runtime.sustained-load=true");
        preset.run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.workspaceMemoryBudget()).isEqualTo(MemorySize.ofBytes(268_435_708L));
            assertThat(runtime.maxCachedMemory()).isEqualTo(runtime.workspaceMemoryBudget());
        });
        preset.withPropertyValues("argonlane.runtime.workspace-memory-lock=best-effort").run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.workspaceMemoryBudget()).isEqualTo(MemorySize.ofBytes(268_697_596L));
            assertThat(runtime.maxCachedMemory()).isEqualTo(runtime.workspaceMemoryBudget());
        });
        preset.withPropertyValues("argonlane.runtime.workspace-memory-budget=256MiB").run(ctx -> {
            var runtime = ctx.getBean(Argon2Runtime.class);
            assertThat(runtime.workspaceMemoryBudget()).isEqualTo(MemorySize.ofMiB(256));
            assertThat(runtime.maxCachedMemory()).isEqualTo(MemorySize.ofMiB(256));
        });
    }

    @Test
    void exactKibCostsAndVerificationCeilingsSurviveBinding() {
        runner.withPropertyValues("argonlane.enabled=true", "argonlane.password-encoder.mode=direct",
                "argonlane.password-encoder.memory=1025KiB", "argonlane.verification.max-memory=1026KiB")
                .run(ctx -> {
                    var engine = ctx.getBean(Argon2.class);
                    var writer = ctx.getBean(PasswordEncoder.class);
                    assertThat(engine.parameters().memory().toKiBExact()).isEqualTo(1025);
                    assertThat(engine.verificationPolicy().maxMemory().toKiBExact()).isEqualTo(1026);
                    var encoded = writer.encode("sample");
                    assertThat(encoded).contains("m=1025,");
                    assertThat(writer.matches("sample", encoded)).isTrue();
                    var source = Argon2.builder().memory(MemorySize.ofKiB(1026)).build();
                    var chars = "sample".toCharArray();
                    assertThat(writer.matches("sample", source.hash(chars))).isTrue();
                    assertThat(writer.matches("sample", source.toBuilder().memory(MemorySize.ofKiB(1027)).build().hash(chars))).isFalse();
                });
    }

    @Test
    void omittedAndMixedMemoryUnitsResolveIndependently() {
        var enabled = runner.withPropertyValues("argonlane.enabled=true");
        enabled.run(ctx -> {
            var engine = ctx.getBean(Argon2.class);
            assertThat(engine.parameters().memory()).isEqualTo(Argon2Parameters.DEFAULT_MEMORY);
            assertThat(engine.verificationPolicy().maxMemory()).isEqualTo(Argon2Limits.DEFAULT_MAX_MEMORY);
            assertThat(engine.verificationPolicy().maxPasswordSize()).isEqualTo(Argon2Limits.DEFAULT_MAX_PASSWORD_SIZE);
        });
        enabled.withPropertyValues("argonlane.password-encoder.memory=1MiB",
                "argonlane.verification.max-memory=1025KiB").run(ctx -> {
            var engine = ctx.getBean(Argon2.class);
            assertThat(engine.parameters().memory().toKiBExact()).isEqualTo(1024);
            assertThat(engine.verificationPolicy().maxMemory().toKiBExact()).isEqualTo(1025);
        });
        enabled.withPropertyValues("argonlane.password-encoder.memory=2047KiB",
                "argonlane.verification.max-memory=2MiB").run(ctx -> {
            var engine = ctx.getBean(Argon2.class);
            assertThat(engine.parameters().memory().toKiBExact()).isEqualTo(2047);
            assertThat(engine.verificationPolicy().maxMemory().toKiBExact()).isEqualTo(2048);
        });
    }

    @Test
    void sizesRequireUnitsAndCostsMustBeWholeKibibytes() {
        var enabled = runner.withPropertyValues("argonlane.enabled=true");
        for (var property : List.of("password-encoder.memory=0KiB", "verification.max-memory=-1KiB",
                "password-encoder.memory=1025B", "verification.max-memory=1MB",
                "password-encoder.memory=64", "runtime.workspace-memory-budget=257", "runtime.max-cached-memory=1.5MiB",
                "runtime.workspace-memory-budget=8796093022208MiB", "verification.max-password-size=4",
                "password-encoder.memory-mib=64", "verification.max-memory-kib=131072",
                "verification.max-password-bytes=4096", "runtime.workspace-memory-budget-mib=256", "runtime.max-cached-memory-mib=1")) {
            enabled.withPropertyValues("argonlane." + property).run(ctx -> assertThat(ctx).hasFailed());
        }
    }

    /** Distinct sizes expose swapped bindings even when page locking is disabled. */
    @Test
    @SuppressWarnings("resource")
    void compoundSizesBindToEveryMemorySetting() {
        runner.withPropertyValues("argonlane.enabled=true", "argonlane.runtime.sustained-load=true",
                "argonlane.runtime.workspace-memory-budget=(64MiB + 63B) * 4",
                "argonlane.runtime.max-cached-memory=2 * (64MiB + 63B)",
                "argonlane.runtime.sensitive-memory-budget=1MiB + 512KiB",
                "argonlane.runtime.temporary-memory-budget=2 * 128KiB",
                "argonlane.runtime.pepper-memory-budget=1MiB / 16",
                "argonlane.runtime.derived-key-memory-budget=512KiB - 128KiB",
                "argonlane.runtime.memory-lock-allowance=2MiB + 4KiB",
                "argonlane.password-encoder.memory=63MiB + 1024KiB",
                "argonlane.verification.max-memory=1GiB / 8",
                "argonlane.verification.max-password-size=5KB - 904B").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            var engine = ctx.getBean(Argon2.class);
            var runtime = engine.runtime();
            var charge = runtime.workspaceCharge(engine.parameters());
            assertThat(charge.toBytes()).isEqualTo(67_108_927L);
            assertThat(runtime.workspaceMemoryBudget()).isEqualTo(charge.multipliedBy(4));
            assertThat(runtime.maxCachedMemory()).isEqualTo(charge.multipliedBy(2));
            assertThat(runtime.sensitiveMemoryBudget()).isEqualTo(MemorySize.ofKiB(1536));
            assertThat(runtime.temporaryMemoryBudget()).isEqualTo(MemorySize.ofKiB(256));
            assertThat(runtime.pepperMemoryBudget()).isEqualTo(MemorySize.ofKiB(64));
            assertThat(runtime.derivedKeyMemoryBudget()).isEqualTo(MemorySize.ofKiB(384));
            assertThat(runtime.memoryLockAllowance()).isEqualTo(MemorySize.ofKiB(2052));
            assertThat(engine.parameters().memory().toKiBExact()).isEqualTo(65_536L);
            assertThat(engine.verificationPolicy().maxMemory().toKiBExact()).isEqualTo(131_072L);
            assertThat(engine.verificationPolicy().maxPasswordSize().toBytes()).isEqualTo(4096L);
        });
    }

    @Test
    void invalidExpressionsAndNonKiBCostsFailBinding() {
        var enabled = runner.withPropertyValues("argonlane.enabled=true");
        for (var property : List.of("password-encoder.memory=64MiB + 1B", "verification.max-memory=1KiB / 2",
                "runtime.workspace-memory-budget=64MiB * 2MiB", "runtime.max-cached-memory=8MiB / 3",
                "verification.max-password-size=4KiB + 1", "runtime.workspace-memory-budget=4EiB * 2")) {
            enabled.withPropertyValues("argonlane." + property).run(ctx -> assertThat(ctx).hasFailed());
        }
    }

    @Test
    @SuppressWarnings("resource")
    void bytePreciseSizesBindAlongsideBinaryAndDecimalUnits() {
        runner.withPropertyValues("argonlane.enabled=true", "argonlane.runtime.sustained-load=true",
                "argonlane.runtime.workspace-memory-budget=268435708 B", "argonlane.runtime.max-cached-memory=100MB",
                "argonlane.password-encoder.memory=64 MiB", "argonlane.verification.max-memory=1GiB",
                "argonlane.verification.max-password-size=2KiB").run(ctx -> {
            assertThat(ctx).hasNotFailed();
            var engine = ctx.getBean(Argon2.class);
            assertThat(engine.runtime().workspaceMemoryBudget()).isEqualTo(MemorySize.ofBytes(268435708L));
            assertThat(engine.runtime().maxCachedMemory()).isEqualTo(MemorySize.ofBytes(100000000L));
            assertThat(engine.parameters().memory().toMiBExact()).isEqualTo(64L);
            assertThat(engine.verificationPolicy().maxMemory().toGiBExact()).isEqualTo(1L);
            assertThat(engine.verificationPolicy().maxPasswordSize().toBytes()).isEqualTo(2048L);
        });
    }

    /**
     * Reads ArgonLane metadata from the same classpath used by the application context.
     *
     * @return generated metadata documents for ArgonLane
     * @throws IOException if a metadata resource cannot be read
     */
    private static List<Map<?, ?>> argonLaneMetadata() throws IOException {
        var documents = new ArrayList<Map<?, ?>>();
        var resources = MemoryBindingTest.class.getClassLoader().getResources("META-INF/spring-configuration-metadata.json");
        while (resources.hasMoreElements()) {
            try (var stream = resources.nextElement().openStream()) {
                var json = new String(stream.readAllBytes(), StandardCharsets.UTF_8);
                if (json.contains("\"argonlane.")) documents.add(JsonParserFactory.getJsonParser().parseMap(json));
            }
        }
        return documents;
    }

    /** Checks the guide's property and type columns independently of its configuration examples. */
    @Test
    void guideDocumentsEveryMemorySettingWithItsBindingType() throws IOException {
        var sizeTypes = Set.of(MemorySize.class.getName(), MemoryBudget.class.getName(),
                MemoryBudgetSetting.class.getName(), MemoryLockAllowance.class.getName());
        var expected = new HashMap<String, String>();
        for (var metadata : argonLaneMetadata()) {
            if (!(metadata.get("properties") instanceof List<?> properties)) continue;
            for (var entry : properties) {
                if (entry instanceof Map<?, ?> property && property.get("name") instanceof String name
                        && name.startsWith("argonlane.") && property.get("type") instanceof String type
                        && sizeTypes.contains(type)) {
                    expected.put(name, type.substring(type.lastIndexOf('.') + 1));
                }
            }
        }
        assertThat(expected).as("Generated Spring Boot size properties").isNotEmpty();

        var row = Pattern.compile("^\\|\\s*`(argonlane\\.[\\w.-]+)`\\s*\\|\\s*`(\\w+)`\\s*\\|", Pattern.MULTILINE);
        var documented = new HashMap<String, String>();
        try (var guide = Objects.requireNonNull(MemoryBindingTest.class.getResourceAsStream("/docs/spring-boot.md"))) {
            var rows = row.matcher(new String(guide.readAllBytes(), StandardCharsets.UTF_8));
            while (rows.find()) {
                assertThat(documented).as("Duplicate size setting in docs/spring-boot.md").doesNotContainKey(rows.group(1));
                documented.put(rows.group(1), rows.group(2));
            }
        }
        assertThat(documented).as("Size settings in docs/spring-boot.md").containsExactlyInAnyOrderEntriesOf(expected);
    }

    @Test
    void generatedPropertyHelpExplainsAutomaticSizingAndExplicitMemoryUnits() throws IOException {
        var descriptions = new HashMap<String, String>();
        var hints = new HashMap<String, List<?>>();
        for (var metadata : argonLaneMetadata()) {
            if (metadata.get("hints") instanceof List<?> entries) {
                for (var entry : entries) {
                    if (entry instanceof Map<?, ?> hint && hint.get("name") instanceof String name
                            && hint.get("values") instanceof List<?> values)
                        hints.put(name, values);
                }
            }
            if (metadata.get("properties") instanceof List<?> properties) {
                for (var entry : properties) {
                    if (entry instanceof Map<?, ?> property && property.get("name") instanceof String name
                            && property.get("description") instanceof String description)
                        descriptions.put(name, description);
                }
            }
        }
        for (var key : List.of("worker-threads", "worker-scheduling", "max-concurrent-operations",
                "workspace-pooling", "max-cached-workspaces", "workspace-memory-budget", "max-cached-memory",
                "memory-lock-allowance")) {
            assertThat(descriptions.get("argonlane.runtime." + key)).as(key).containsIgnoringCase("automatic");
        }
        for (var key : List.of("worker-threads", "worker-scheduling", "max-concurrent-operations",
                "workspace-pooling", "max-cached-workspaces")) {
            assertThat(hints.get("argonlane.runtime." + key)).as(key)
                    .anyMatch(value -> value instanceof Map<?, ?> hint && "automatic".equals(hint.get("value")));
        }
        for (var key : List.of("password-encoder.version", "verification.allowed-versions", "verification.versionless-as")) {
            var names = hints.get("argonlane." + key).stream()
                    .map(value -> String.valueOf(((Map<?, ?>) value).get("value"))).toList();
            assertThat(names).as(key).containsExactlyInAnyOrder("V10", "V13");
        }
        var enumHints = Map.of(
                "password-encoder.mode", List.of("none", "direct", "delegating", "verifier-only"),
                "password-encoder.algorithm", List.of("argon2d", "argon2i", "argon2id"),
                "verification.allowed-algorithms", List.of("argon2d", "argon2i", "argon2id"));
        enumHints.forEach((key, values) -> assertThat(hints).as(key)
                .containsEntry("argonlane." + key, values.stream().map(name -> Map.of("value", name)).toList()));
        for (var key : List.of("workspace", "temporary", "pepper", "derived-key")) {
            assertThat(hints).as(key)
                    .containsEntry("argonlane.runtime." + key + "-memory-lock",
                            List.of(Map.of("value", "off"), Map.of("value", "best-effort"), Map.of("value", "required")));
        }
        assertThat(descriptions.get("argonlane.runtime.worker-threads"))
                .contains("four", "eight").doesNotContain("{@");
        assertThat(descriptions.get("argonlane.password-encoder.memory")).contains("64 MiB", "KiB");
        assertThat(descriptions.get("argonlane.verification.max-memory")).contains("128 MiB", "KiB");
        assertThat(descriptions.get("argonlane.runtime.workspace-memory-budget"))
                .contains("(128MiB + 63B) * 2", "(64MiB + 63B) * 4");
        assertThat(descriptions.get("argonlane.runtime.max-cached-memory")).contains("(64MiB + 63B) * 2");
        assertThat(descriptions.get("argonlane.verification.max-password-size")).contains("password size");
    }
}
