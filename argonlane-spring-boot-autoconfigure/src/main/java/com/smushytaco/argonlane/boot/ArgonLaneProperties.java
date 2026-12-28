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

import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.*;
import com.smushytaco.argonlane.memory.*;
import com.smushytaco.argonlane.password.PasswordBuffers;
import org.jspecify.annotations.Nullable;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.boot.convert.ApplicationConversionService;
import org.springframework.core.convert.ConversionException;

import java.nio.charset.Charset;
import java.time.Duration;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Typed ArgonLane properties. Never place credentials in configuration.
 * Size settings accept literals and expressions through {@link MemorySize#parse(String)}.
 * Workspace and cache budgets allow automatic or unlimited. The combined lock allowance accepts
 * automatic or a positive finite size. Sensitive budgets additionally accept {@code unlimited} through {@link MemoryBudget#parse(String)}.
 * Costs and verification ceilings must evaluate to whole KiB.
 * Configure enums by name. Versions require V10 or V13. Other enum settings
 * support Spring spelling such as best-effort. Numeric ordinals are rejected.
 *
 * @param charset password encoding for Spring adapters, defaulting to UTF-8
 * @param enabled enables auto-configuration
 * @param passwordEncoder write parameters and registration strategy
 * @param runtime native worker and admission limits
 * @param verification trusted ceilings for stored hashes
 * @param metrics optional instrumentation
 */
@ConfigurationProperties(prefix = "argonlane", ignoreUnknownFields = false)
public record ArgonLaneProperties(
        @DefaultValue("false") boolean enabled,
        @DefaultValue("UTF-8") Charset charset,
        @DefaultValue PasswordEncoderSettings passwordEncoder,
        @DefaultValue RuntimeSettings runtime,
        @DefaultValue VerificationSettings verification,
        @DefaultValue MetricsSettings metrics) {
    /** Checks the adapter encoding before creating any managed resources. */
    public ArgonLaneProperties {
        PasswordBuffers.requireEncodable(charset);
    }

    /** Keeps configuration names separate from numeric revisions in encoded hashes. */
    private static Version revision(String name, String property) {
        try {
            return Version.valueOf(name.strip());
        } catch (IllegalArgumentException invalid) {
            throw new IllegalArgumentException("argonlane." + property + " requires V10 or V13", invalid);
        }
    }

    /** Convert text only, so numeric YAML scalars cannot select constants by ordinal. */
    private static <E extends Enum<E>> E enumName(String text, Class<E> type, String property) {
        String message = "argonlane." + property + " requires a " + type.getSimpleName() + " name";
        E value;
        try {
            value = ApplicationConversionService.getSharedInstance().convert(text.strip(), type);
        } catch (ConversionException invalid) {
            throw new IllegalArgumentException(message, invalid);
        }
        if (value == null) throw new IllegalArgumentException(message);
        return value;
    }

    /** Spring password encoder registration. */
    public enum Mode {
        /** Provide only an engine. */
        NONE,
        /** Write bare Argon2 hashes. */
        DIRECT,
        /** Write tagged hashes and enable registered migration routes. */
        DELEGATING,
        /**
         * Registers only a verification adapter for Spring Security. The injectable Argon2
         * engine retains its hashing and upgrade APIs. No write profile is validated at startup.
         */
        VERIFIER_ONLY
    }

    /**
     * Password Encoder Settings.
     *
     * @param mode encoder registration mode by name
     * @param algorithm Argon2 variant by name
     * @param version Argon2 revision by enum name (V10 or V13), defaulting to V13
     * @param memory Requested memory in whole KiB. Defaults to 64 MiB.
     * @param iterations iterations
     * @param parallelism parallelism
     * @param saltLength salt length
     * @param outputLength output length
     * @param writeId write id
     * @param springArgon2Aliases enable both historical Spring Argon2 identifiers
     * @param springArgon2Charset trusted encoding for those aliases, independently defaulting to UTF-8
     * @param acceptBareArgon2 accept bare argon2
     * @param upgradeLegacyIds migrate aliases and bare hashes to the configured write ID
     */
    public record PasswordEncoderSettings(
            Mode mode,
            Algorithm algorithm,
            Version version,
            MemorySize memory,
            long iterations,
            int parallelism,
            int saltLength,
            int outputLength,
            String writeId,
            boolean springArgon2Aliases,
            Charset springArgon2Charset,
            boolean acceptBareArgon2,
            boolean upgradeLegacyIds) {
        /** Validates the historical charset and requires a whole KiB cost. */
        public PasswordEncoderSettings {
            Objects.requireNonNull(version, "version");
            PasswordBuffers.requireEncodable(springArgon2Charset);
            if (memory.toKiBExact() == 0) throw new IllegalArgumentException("Memory cost must be positive");
        }

        /** Bind names as text so Spring cannot fall back to enum ordinals for numeric YAML values. */
        @ConstructorBinding
        @SuppressWarnings("unused")
        PasswordEncoderSettings(
                @DefaultValue("NONE") String mode,
                @DefaultValue("ARGON2ID") String algorithm,
                @DefaultValue("V13") String version,
                @DefaultValue("64MiB") MemorySize memory,
                @DefaultValue(Argon2Parameters.DEFAULT_ITERATIONS + "") long iterations,
                @DefaultValue(Argon2Parameters.DEFAULT_PARALLELISM + "") int parallelism,
                @DefaultValue(Argon2Limits.RECOMMENDED_SALT_LENGTH + "") int saltLength,
                @DefaultValue(Argon2Parameters.DEFAULT_OUTPUT_LENGTH + "") int outputLength,
                @DefaultValue("argonlane") String writeId,
                @DefaultValue("false") boolean springArgon2Aliases,
                @DefaultValue("UTF-8") Charset springArgon2Charset,
                @DefaultValue("false") boolean acceptBareArgon2,
                @DefaultValue("false") boolean upgradeLegacyIds) {
            this(enumName(mode, Mode.class, "password-encoder.mode"),
                    enumName(algorithm, Algorithm.class, "password-encoder.algorithm"),
                    revision(version, "password-encoder.version"), memory, iterations, parallelism,
                    saltLength, outputLength, writeId, springArgon2Aliases, springArgon2Charset,
                    acceptBareArgon2, upgradeLegacyIds);
        }
    }

    /**
     * Runtime settings. Spring binds omitted and explicit {@code automatic} scalar overrides
     * to null. The workspace budget, cache byte limit and lock allowance instead retain
     * {@link Automatic#AUTOMATIC} until runtime resolution.
     *
     * @param workerThreads Worker count or automatic (null for preset selection).
     *     Defaults to the JVM's available processors capped at four.
     *     Sustained load uses eight workers when at least eight processors are available.
     * @param workerScheduling shared, isolated or automatic (null for preset selection).
     *     {@link WorkerScheduling#ISOLATED} divides workers evenly among operation slots.
     *     All groups share the workspace budget and idle groups cannot lend workers.
     * @param sustainedLoad prefer isolated workers with a slot count based on the worker count
     * @param maxConcurrentOperations active operation limit or automatic (null for preset selection)
     * @param workspaceMemoryBudget Positive workspace budget, unlimited or automatic. With locking off the ordinary default is (128MiB + 63B) * 2
     *                     and sustained load uses (64MiB + 63B) * 4. Automatic sizing follows workspace-memory-lock.
     * @param maxQueuedOperations max queued operations
     * @param admissionTimeout nonnegative wait representable in nanoseconds, zero permits immediate admission only
     * @param workspacePooling workspace reuse flag or automatic (null for preset selection)
     * @param maxCachedWorkspaces idle count or automatic (null for preset selection)
     * @param maxCachedMemory Positive idle limit, unlimited or automatic. Defaults to two aligned default workspaces, (64MiB + 63B) * 2
     *                        with locking off, or the total memory budget under sustained load.
     * @param workspaceIdleTimeout nonnegative idle lifetime representable in nanoseconds, zero disables expiration
     * @param workspaceMemoryLock page lock policy for owned workspaces
     * @param temporaryMemoryLock independent page policy for temporary password encodings, snapshots and native staging buffers
     * @param pepperMemoryLock independent page policy for runtime-managed pepper copies
     * @param derivedKeyMemoryLock independent page policy for native keys returned by deriveSecret
     * @param sensitiveMemoryBudget aggregate page charge limit, defaulting to 1 MiB
     * @param temporaryMemoryBudget separate temporary page ceiling, unlimited by default
     * @param pepperMemoryBudget separate managed pepper ceiling, unlimited by default
     * @param derivedKeyMemoryBudget separate native derived secret ceiling, unlimited by default
     * @param memoryLockAllowance combined OS request cap, automatic by default, or a positive finite size
     * @param adjustMemoryLockLimits opt into process-wide lock limit changes with page locking
     */
    public record RuntimeSettings(
            @Nullable Integer workerThreads,
            @Nullable WorkerScheduling workerScheduling,
            boolean sustainedLoad,
            @Nullable Integer maxConcurrentOperations,
            MemoryBudgetSetting workspaceMemoryBudget,
            int maxQueuedOperations,
            Duration admissionTimeout,
            @Nullable Boolean workspacePooling,
            @Nullable Integer maxCachedWorkspaces,
            MemoryBudgetSetting maxCachedMemory,
            Duration workspaceIdleTimeout,
            MemoryLock workspaceMemoryLock,
            MemoryLock temporaryMemoryLock,
            MemoryLock pepperMemoryLock,
            MemoryLock derivedKeyMemoryLock,
            @Nullable MemoryBudget sensitiveMemoryBudget,
            @Nullable MemoryBudget temporaryMemoryBudget,
            @Nullable MemoryBudget pepperMemoryBudget,
            @Nullable MemoryBudget derivedKeyMemoryBudget,
            MemoryLockAllowance memoryLockAllowance,
            boolean adjustMemoryLockLimits) {
        /**
         * Bind scalar overrides as text first. Returning null directly from a converter would
         * make strict binding treat an explicitly supplied automatic token as an unknown key.
         */
        @ConstructorBinding
        @SuppressWarnings("unused")
        RuntimeSettings(
                @DefaultValue("automatic") String workerThreads,
                @DefaultValue("automatic") String workerScheduling,
                @DefaultValue("false") boolean sustainedLoad,
                @DefaultValue("automatic") String maxConcurrentOperations,
                @DefaultValue("automatic") MemoryBudgetSetting workspaceMemoryBudget,
                @DefaultValue(Argon2Runtime.DEFAULT_QUEUE_CAPACITY + "") int maxQueuedOperations,
                @DefaultValue(Argon2Runtime.DEFAULT_TIMEOUT_MILLIS + "ms") Duration admissionTimeout,
                @DefaultValue("automatic") String workspacePooling,
                @DefaultValue("automatic") String maxCachedWorkspaces,
                @DefaultValue("automatic") MemoryBudgetSetting maxCachedMemory,
                @DefaultValue("60s") Duration workspaceIdleTimeout,
                @DefaultValue("OFF") String workspaceMemoryLock,
                @DefaultValue("OFF") String temporaryMemoryLock,
                @DefaultValue("OFF") String pepperMemoryLock,
                @DefaultValue("OFF") String derivedKeyMemoryLock,
                @Nullable MemoryBudget sensitiveMemoryBudget,
                @Nullable MemoryBudget temporaryMemoryBudget,
                @Nullable MemoryBudget pepperMemoryBudget,
                @Nullable MemoryBudget derivedKeyMemoryBudget,
                @DefaultValue("automatic") MemoryLockAllowance memoryLockAllowance,
                @DefaultValue("false") boolean adjustMemoryLockLimits) {
            this(parseOverride(workerThreads, Integer.class),
                    "automatic".equalsIgnoreCase(workerScheduling.strip()) ? null
                            : enumName(workerScheduling, WorkerScheduling.class, "runtime.worker-scheduling"),
                    sustainedLoad, parseOverride(maxConcurrentOperations, Integer.class), workspaceMemoryBudget,
                    maxQueuedOperations, admissionTimeout, parseOverride(workspacePooling, Boolean.class),
                    parseOverride(maxCachedWorkspaces, Integer.class), maxCachedMemory, workspaceIdleTimeout,
                    enumName(workspaceMemoryLock, MemoryLock.class, "runtime.workspace-memory-lock"),
                    enumName(temporaryMemoryLock, MemoryLock.class, "runtime.temporary-memory-lock"),
                    enumName(pepperMemoryLock, MemoryLock.class, "runtime.pepper-memory-lock"),
                    enumName(derivedKeyMemoryLock, MemoryLock.class, "runtime.derived-key-memory-lock"),
                    sensitiveMemoryBudget, temporaryMemoryBudget, pepperMemoryBudget, derivedKeyMemoryBudget,
                    memoryLockAllowance, adjustMemoryLockLimits);
        }

        private static <T> @Nullable T parseOverride(String text, Class<T> type) {
            String value = text.strip();
            if ("automatic".equalsIgnoreCase(value)) return null;
            if (value.isEmpty()) throw new IllegalArgumentException("Expected an explicit value or automatic");
            return ApplicationConversionService.getSharedInstance().convert(value, type);
        }
    }

    /**
     * Verification Settings.
     *
     * @param allowedAlgorithms allowed algorithms, empty to use the engine variant
     * @param allowedVersions allowed revision names, empty to use the engine revision
     * @param maxMemory Verification ceiling in whole KiB. Defaults to 128 MiB.
     * @param maxIterations max iterations
     * @param maxParallelism max parallelism
     * @param maxEncodedLength Maximum PHC length in characters. Verification checks this before password conversion.
     * @param maxSaltLength max salt length
     * @param maxTagLength max tag length
     * @param maxPasswordSize Maximum encoded password size for PHC writes and verification. Text uses the selected charset
     *                         (UTF-8 by default). The core counts byte arrays directly.
     * @param versionlessAs assumed revision for versionless records, or null to reject
     * @param acceptUnpeppered whether to allow migration of records without a pepper ID
     */
    public record VerificationSettings(
            Set<Algorithm> allowedAlgorithms,
            Set<Version> allowedVersions,
            MemorySize maxMemory,
            long maxIterations,
            int maxParallelism,
            int maxEncodedLength,
            int maxSaltLength,
            int maxTagLength,
            MemorySize maxPasswordSize,
            @Nullable Version versionlessAs,
            boolean acceptUnpeppered) {
        /** Checks the memory ceiling and freezes the supplied allowlists. */
        public VerificationSettings {
            if (maxMemory.toKiBExact() == 0) throw new IllegalArgumentException("Memory ceiling must be positive");
            allowedAlgorithms = Set.copyOf(allowedAlgorithms);
            allowedVersions = Set.copyOf(allowedVersions);
        }

        /** Bind names as text so Spring cannot fall back to enum ordinals for numeric YAML values. */
        @ConstructorBinding
        @SuppressWarnings("unused")
        VerificationSettings(
                @DefaultValue Set<String> allowedAlgorithms,
                @DefaultValue Set<String> allowedVersions,
                @DefaultValue("128MiB") MemorySize maxMemory,
                @DefaultValue(Argon2Limits.DEFAULT_MAX_ITERATIONS + "") long maxIterations,
                @DefaultValue(Argon2Limits.DEFAULT_MAX_PARALLELISM + "") int maxParallelism,
                @DefaultValue(Argon2Limits.MAX_PHC_LENGTH + "") int maxEncodedLength,
                @DefaultValue(Argon2Limits.MAX_PHC_SALT_LENGTH + "") int maxSaltLength,
                @DefaultValue(Argon2Limits.MAX_PHC_OUTPUT_LENGTH + "") int maxTagLength,
                @DefaultValue("4KiB") MemorySize maxPasswordSize,
                @Nullable String versionlessAs,
                @DefaultValue("false") boolean acceptUnpeppered) {
            this(allowedAlgorithms.stream()
                            .map(name -> enumName(name, Algorithm.class, "verification.allowed-algorithms"))
                            .collect(Collectors.toUnmodifiableSet()),
                    allowedVersions.stream()
                            .map(name -> revision(name, "verification.allowed-versions"))
                            .collect(Collectors.toUnmodifiableSet()),
                    maxMemory, maxIterations, maxParallelism, maxEncodedLength, maxSaltLength, maxTagLength,
                    maxPasswordSize, versionlessAs == null ? null : revision(versionlessAs, "verification.versionless-as"),
                    acceptUnpeppered);
        }
    }

    /**
     * Metrics Settings.
     *
     * @param enabled enabled
     */
    public record MetricsSettings(@DefaultValue("false") boolean enabled) {}
}
