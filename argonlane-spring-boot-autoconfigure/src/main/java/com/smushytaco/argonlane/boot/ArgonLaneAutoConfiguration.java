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
import com.smushytaco.argonlane.boot.ArgonLaneProperties.Mode;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.memory.MemoryBudget;
import com.smushytaco.argonlane.memory.MemoryBudgetSetting;
import com.smushytaco.argonlane.memory.MemoryLockAllowance;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.MigrationPolicy;
import com.smushytaco.argonlane.migration.RehashPolicy;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.spring.ArgonLaneEncoders;
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder;
import com.smushytaco.argonlane.spring.ArgonLanePasswordMigrator;
import com.smushytaco.argonlane.spring.ArgonLanePasswordVerifier;
import io.micrometer.core.instrument.MeterRegistry;
import org.jspecify.annotations.Nullable;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.ConfigurationPropertiesBinding;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.annotation.*;
import org.springframework.core.convert.converter.Converter;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.security.SecureRandom;
import java.util.Objects;

/** Opt-in configuration for a bounded runtime, engine and optional Spring password encoder. */
@AutoConfiguration
@ConditionalOnProperty(prefix = "argonlane", name = "enabled", havingValue = "true")
@EnableConfigurationProperties(ArgonLaneProperties.class)
public class ArgonLaneAutoConfiguration {
    /** Creates a configuration instance. */
    public ArgonLaneAutoConfiguration() {}

    /** Accepts automatic and unlimited for workspace and cache ceilings. */
    @Bean
    @ConfigurationPropertiesBinding
    static MemoryBudgetSettingConverter argonLaneMemoryBudgetSettingConverter() {
        return new MemoryBudgetSettingConverter();
    }

    /** Preserves the target interface for Spring's conversion service. */
    static final class MemoryBudgetSettingConverter implements Converter<String, MemoryBudgetSetting> {
        @Override
        public MemoryBudgetSetting convert(String source) {
            return MemoryBudgetSetting.parse(source);
        }
    }

    /** Allows a finite or automatic cap for the combined lock request. */
    @Bean
    @ConfigurationPropertiesBinding
    static MemoryLockAllowanceConverter argonLaneMemoryLockAllowanceConverter() {
        return new MemoryLockAllowanceConverter();
    }

    /** Preserves the target interface for Spring's conversion service. */
    static final class MemoryLockAllowanceConverter implements Converter<String, MemoryLockAllowance> {
        @Override
        public MemoryLockAllowance convert(String source) {
            return MemoryLockAllowance.parse(source);
        }
    }

    /** Binds only budget settings, keeping finite size conversion separate. */
    @Bean
    @ConfigurationPropertiesBinding
    static MemoryBudgetConverter argonLaneMemoryBudgetConverter() {
        return new MemoryBudgetConverter();
    }

    /** Preserves the target interface for Spring's conversion service. */
    static final class MemoryBudgetConverter implements Converter<String, MemoryBudget> {
        @Override
        public MemoryBudget convert(String source) {
            return MemoryBudget.parse(source);
        }
    }

    /** Uses the core size grammar for configuration properties, including constructor defaults. */
    @Bean
    @ConfigurationPropertiesBinding
    static MemorySizeConverter argonLaneMemorySizeConverter() {
        return new MemorySizeConverter();
    }

    /** Retains both generic types for Spring's conversion service. */
    static final class MemorySizeConverter implements Converter<String, MemorySize> {
        @Override
        public MemorySize convert(String source) {
            return MemorySize.parse(source);
        }
    }

    @Bean(destroyMethod = "close")
    @ConditionalOnMissingBean({Argon2Runtime.class, Argon2.class})
    Argon2Runtime argonLaneRuntime(
            ArgonLaneProperties properties, ObjectProvider<Argon2Listener> observer) {
        var p = properties.runtime();
        var b =
                Argon2Runtime.builder()
                        .maxQueuedOperations(p.maxQueuedOperations())
                        .admissionTimeout(p.admissionTimeout())
                        .workspaceIdleTimeout(p.workspaceIdleTimeout())
                        .workspaceMemoryBudget(p.workspaceMemoryBudget())
                        .maxCachedMemory(p.maxCachedMemory())
                        .memoryLockAllowance(p.memoryLockAllowance())
                        .workspaceMemoryLock(p.workspaceMemoryLock())
                        .temporaryMemoryLock(p.temporaryMemoryLock())
                        .pepperMemoryLock(p.pepperMemoryLock())
                        .derivedKeyMemoryLock(p.derivedKeyMemoryLock())
                        .adjustMemoryLockLimits(p.adjustMemoryLockLimits());
        var sensitive = p.sensitiveMemoryBudget();
        if (sensitive != null) b.sensitiveMemoryBudget(sensitive);
        var temporary = p.temporaryMemoryBudget();
        if (temporary != null) b.temporaryMemoryBudget(temporary);
        var pepper = p.pepperMemoryBudget();
        if (pepper != null) b.pepperMemoryBudget(pepper);
        var derivedKey = p.derivedKeyMemoryBudget();
        if (derivedKey != null) b.derivedKeyMemoryBudget(derivedKey);
        b.sustainedLoad(p.sustainedLoad());
        var workers = p.workerThreads();
        if (workers != null) b.workerThreads(workers);
        var mode = p.workerScheduling();
        if (mode != null) b.workerScheduling(mode);
        var slots = p.maxConcurrentOperations();
        if (slots != null) b.maxConcurrentOperations(slots);
        var pooling = p.workspacePooling();
        if (pooling != null) b.workspacePooling(pooling);
        var count = p.maxCachedWorkspaces();
        if (count != null) b.maxCachedWorkspaces(count);
        var listeners = observer.orderedStream().toArray(Argon2Listener[]::new);
        // Leaving the builder untouched avoids constructing reports when nobody observes them.
        if (listeners.length == 1) b.listener(listeners[0]);
        else if (listeners.length > 1) b.listener(Argon2Listener.combine(listeners));
        return b.build();
    }

    // A managed writer validates once, even if a custom PasswordEncoder replaces the adapter.
    record ManagedEngine(Argon2 engine, @Nullable ArgonLanePasswordEncoder writer) {}

    @Bean
    @ConditionalOnMissingBean(Argon2.class)
    ManagedEngine argonLaneManagedEngine(
            ArgonLaneProperties properties,
            Argon2Runtime runtime,
            ObjectProvider<PepperKeyring> keys,
            ObjectProvider<SecureRandom> random,
            ObjectProvider<RehashPolicy> upgrades) {
        var p = properties.passwordEncoder();
        var v = properties.verification();
        var policy =
                VerificationPolicy.builder()
                        .allowedAlgorithms(v.allowedAlgorithms())
                        .allowedVersions(v.allowedVersions())
                        .maxMemory(v.maxMemory())
                        .maxIterations(v.maxIterations())
                        .maxParallelism(v.maxParallelism())
                        .maxEncodedLength(v.maxEncodedLength())
                        .maxSaltLength(v.maxSaltLength())
                        .maxTagLength(v.maxTagLength())
                        .maxPasswordSize(v.maxPasswordSize())
                        .acceptUnpeppered(v.acceptUnpeppered());
        if (v.versionlessAs() != null) policy.versionlessAs(v.versionlessAs());
        upgrades.ifAvailable(policy::rehashPolicy);
        var b =
                Argon2.builder()
                        .algorithm(p.algorithm())
                        .version(p.version())
                        .runtime(runtime)
                        .memory(p.memory())
                        .iterations(p.iterations())
                        .parallelism(p.parallelism())
                        .saltLength(p.saltLength())
                        .outputLength(p.outputLength())
                        .verificationPolicy(policy.build());
        random.ifAvailable(b::secureRandom);
        keys.ifAvailable(b::keyring);
        var engine = b.build();
        return new ManagedEngine(engine, p.mode() == Mode.VERIFIER_ONLY ? null : ArgonLanePasswordEncoder.of(engine, properties.charset()));
    }

    @Bean
    @ConditionalOnMissingBean
    Argon2 argonLaneEngine(ManagedEngine managed) {
        return managed.engine();
    }

    private static ArgonLanePasswordEncoder writer(Argon2 engine, ObjectProvider<ManagedEngine> managed,
            ArgonLaneProperties properties) {
        var config = managed.getIfAvailable();
        if (config != null && config.engine() == engine)
            return Objects.requireNonNull(config.writer());
        return ArgonLanePasswordEncoder.of(engine, properties.charset());
    }

    private abstract static class EncoderMode implements Condition {
        private final Mode expected;

        EncoderMode(Mode expected) {
            this.expected = expected;
        }

        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            return Binder.get(context.getEnvironment())
                    .bind("argonlane.password-encoder.mode", Mode.class).orElse(Mode.NONE) == expected;
        }
    }

    static final class VerifierOnly extends EncoderMode {
        VerifierOnly() { super(Mode.VERIFIER_ONLY); }
    }

    static final class Direct extends EncoderMode {
        Direct() { super(Mode.DIRECT); }
    }

    static final class Delegating extends EncoderMode {
        Delegating() { super(Mode.DELEGATING); }
    }

    @Bean
    @ConditionalOnMissingBean
    @Conditional(VerifierOnly.class)
    ArgonLanePasswordVerifier argonLanePasswordVerifier(Argon2 engine, ArgonLaneProperties properties) {
        return ArgonLanePasswordVerifier.of(engine, properties.charset());
    }

    @Bean
    @ConditionalOnMissingBean(PasswordEncoder.class)
    @Conditional(Direct.class)
    ArgonLanePasswordEncoder directEncoder(Argon2 engine, ObjectProvider<ManagedEngine> managed,
            ArgonLaneProperties properties) {
        return writer(engine, managed, properties);
    }

    @Bean
    @ConditionalOnMissingBean(PasswordEncoder.class)
    @Conditional(Delegating.class)
    ArgonLanePasswordMigrator delegatingEncoder(
            Argon2 engine,
            ObjectProvider<ManagedEngine> managed,
            ArgonLaneProperties properties,
            ObjectProvider<MigrationPolicy> migrations,
            ObjectProvider<ArgonLaneEncoderCustomizer> customizers) {
        var p = properties.passwordEncoder();
        var b =
                ArgonLaneEncoders.delegating(writer(engine, managed, properties))
                        .writeId(p.writeId())
                        .upgradeLegacyIds(p.upgradeLegacyIds());
        if (p.springArgon2Aliases()) b.springArgon2Aliases(p.springArgon2Charset());
        if (p.acceptBareArgon2()) b.acceptBareArgon2();
        migrations.ifAvailable(b::migrationPolicy);
        customizers.orderedStream().forEach(c -> c.customize(b));
        return b.build();
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "io.micrometer.core.instrument.MeterRegistry")
    @ConditionalOnProperty(prefix = "argonlane.metrics", name = "enabled", havingValue = "true")
    static class Metrics {
        @Bean(destroyMethod = "close")
        RuntimeMetrics argonLaneMetrics(
                ObjectProvider<MeterRegistry> registries, Argon2 engine) {
            return new RuntimeMetrics(registries, engine.runtime());
        }
    }
}
