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

package com.smushytaco.argonlane.bench.password;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.bench.support.BenchmarkChecks;
import com.smushytaco.argonlane.bench.support.BenchmarkKeyring;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.config.AssociatedData;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.password.Verification;
import com.smushytaco.argonlane.password.VerificationStatus;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.spring.ArgonLanePasswordEncoder;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;

import static java.util.Objects.requireNonNull;

/**
 * Isolates parsed-record allocations and the cache boundary using synthetic, low-cost fixtures.
 * Use the GC profiler for allocation counts and four clients to contend for the two slots.
 * These small profiles are for benchmarking only.
 */
@NullMarked
@State(Scope.Benchmark)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class ParsedVerificationBenchmark {
    /** A small allocation fixture or a workspace just over the aligned 1 MiB cache boundary. */
    @Param({"64", "1024"})
    public int memoryKiB;

    /** Idle ceiling as a size expression, or auto for two aligned workspaces. */
    @Param({"1MiB", "auto"})
    public String cacheSize = "auto";

    /** Whether each operation must open a fresh pepper handle. */
    @Param({"false", "true"})
    public boolean keyed;

    /** Native workers in the shared pool. */
    @Param("2") public int workers;

    /** Passes encoded in the stored record. */
    @Param("1") public int passes;

    /** Lanes encoded in the stored record. */
    @Param("1") public int lanes;

    /** Register a listener that consumes the full report, or leave observation disabled. */
    @Param("false") public boolean observed;

    /** Supply associated data instead of an empty native input. */
    @Param("false") public boolean context;

    /** Verify a stored record whose cost and output length differ from the active write profile. */
    @Param("false") public boolean historical;

    /** Revision of the stored record. The current write profile always uses Argon2 v1.3. */
    @Param("V13") public Version revision = Version.V13;

    /** Omit the stored revision and supply its known value through the verification policy. */
    @Param("false") public boolean versionless;

    /** Salt length used for both parsed and encoded records, in bytes. */
    @Param("16") public int saltBytes = 16;

    /** Stored tag length in bytes. Non-default lengths require an explicit output length. */
    @Param("32") public int tagBytes = 32;

    /** Pin the writer's tag length explicitly instead of using the variable-length default. */
    @Param("false") public boolean fixed;

    @SuppressWarnings("java:S3077")
    private volatile @Nullable OperationReport last;
    @SuppressWarnings({"FieldMayBeFinal", "java:S2933"})
    private String inputText = "synthetic benchmark input";
    private final byte[] input = inputText.getBytes(StandardCharsets.UTF_8);
    private final byte[] different = (inputText + "!").getBytes(StandardCharsets.UTF_8);
    private @Nullable String encoded;
    private @Nullable ArgonLanePasswordEncoder spring;
    private @Nullable Argon2 engine;
    private @Nullable PasswordHash stored;

    /** Creates an uninitialized trial. */
    public ParsedVerificationBenchmark() {}

    /** Generates one valid record before timing and checks the expected cache behavior. */
    @Setup
    @SuppressWarnings({"ConstantValue", "java:S1181"})
    public void setup() {
        var parameters = Argon2Parameters.builder().memory(MemorySize.ofKiB(memoryKiB)).iterations(passes).parallelism(lanes).build();
        var budget = Argon2Runtime.workspaceCharge(parameters, MemoryLock.OFF).multipliedBy(2);
        var settings = Argon2Runtime.builder().workerThreads(workers).maxConcurrentOperations(2)
                .workspaceMemoryBudget(budget).workspacePooling(true)
                .maxCachedMemory(cacheSize.equals("auto") ? budget : MemorySize.parse(cacheSize));
        if (observed) settings.listener(new Argon2Listener() {
            @Override
            public void onCompleted(OperationReport report) { last = report; }
        });
        var runtime = settings.build();
        try {
            var builder = Argon2.builder().runtime(runtime).parameters(parameters);
            if (fixed || tagBytes != 32) builder.outputLength(tagBytes);
            if (context) builder.associatedData(AssociatedData.of(new byte[]{1, 2, 3, 4}));
            if (keyed) builder.keyring(new BenchmarkKeyring());
            if (versionless || revision != Version.V13) {
                var policy = VerificationPolicy.builder().allowedVersions(Version.V10, Version.V13);
                if (versionless) policy.versionlessAs(revision);
                builder.verificationPolicy(policy.build());
            }
            var profile = builder.build();
            var writer = revision == Version.V13 ? profile : profile.toBuilder().version(revision).build();
            var passwordHash = writer.hashParsed(input, new byte[saltBytes]);
            var text = passwordHash.encode();
            if (versionless) {
                text = text.replace("$v=" + revision.number() + "$", "$");
                passwordHash = PasswordHash.parse(text);
            }
            if (passwordHash.saltLength() != saltBytes || passwordHash.tagLength() != tagBytes || passwordHash.hasExplicitVersion() == versionless
                    || !passwordHash.parameters(revision).equals(
                    writer.parameters().toBuilder().keyId(passwordHash.keyId()).outputLength(passwordHash.tagLength()).build()))
                throw new AssertionError("Unexpected stored benchmark profile");
            stored = passwordHash;
            encoded = text;
            long alternateOutputLength = tagBytes == 48 ? 32L : 48L;
            engine = historical ? profile.toBuilder().iterations(passes + 1L)
                    .outputLength(alternateOutputLength).build() : profile;
            spring = ArgonLanePasswordEncoder.of(engine);
            boolean fits = !(runtime.maxCachedMemory() instanceof MemorySize ceiling)
                    || runtime.workspaceCharge(writer.parameters()).toBytes() <= ceiling.toBytes();
            last = null;
            verify();
            verifyEncoded();
            verifySpring();
            verifyMismatch();
            boolean reportReceived = last != null;
            if (!parse().equals(stored) || observed != reportReceived
                    || fits != (runtime.workspaceCacheStats().hits() > 0))
                throw new AssertionError("Invalid verification or cache setup");
        } catch (RuntimeException | Error failure) {
            runtime.close();
            throw failure;
        }
    }

    /**
     * Verifies a parsed record, including temporary tag cleanup.
     * @return whether the input matched
     */
    @Benchmark
    public boolean verify() {
        return BenchmarkChecks.verified(requireNonNull(engine).verify(input, requireNonNull(stored)));
    }

    /**
     * Measures parsing separately from native computation.
     * @return the complete parsed fixture
     */
    @Benchmark
    public PasswordHash parse() { return PasswordHash.parse(requireNonNull(encoded)); }

    /**
     * Includes parsing and verification with a binary password.
     * @return whether the input matched
     */
    @Benchmark
    public boolean verifyEncoded() {
        return BenchmarkChecks.verified(requireNonNull(engine).verify(input, requireNonNull(encoded)));
    }

    /**
     * Includes Spring character handling, parsing and verification.
     * @return whether the input matched
     */
    @Benchmark
    public boolean verifySpring() {
        return BenchmarkChecks.verified(requireNonNull(spring).matches(inputText, requireNonNull(encoded)));
    }

    /**
     * Measures a completed comparison with a different synthetic input.
     * @return the checked mismatch result
     */
    @Benchmark
    public Verification verifyMismatch() {
        return BenchmarkChecks.expect(requireNonNull(engine).verifyDetailed(different, requireNonNull(stored)),
                VerificationStatus.MISMATCH);
    }

    /** Closes the runtime and releases its cached workspaces. */
    @TearDown
    public void close() { requireNonNull(engine).runtime().close(); }
}
