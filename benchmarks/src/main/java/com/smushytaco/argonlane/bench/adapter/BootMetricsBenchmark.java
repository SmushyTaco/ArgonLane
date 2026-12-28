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

package com.smushytaco.argonlane.bench.adapter;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.bench.support.BenchmarkChecks;
import com.smushytaco.argonlane.boot.ArgonLaneAutoConfiguration;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PasswordHash;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.openjdk.jmh.annotations.*;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;

import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

/**
 * Measures parsed verification through a Spring Boot configured runtime.
 * The small synthetic fixture isolates allocation overhead. The larger fixture
 * uses the normal password profile. Context startup and meter checks are untimed.
 */
@NullMarked
@State(Scope.Benchmark)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@BenchmarkMode(Mode.AverageTime)
@Fork(value = 2, jvmArgsAppend = "--enable-native-access=ALL-UNNAMED")
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class BootMetricsBenchmark {
    /** Enables the optional observer with a simple registry present in either mode. */
    @Param({"false", "true"}) public boolean metrics;

    /** Selects 64 KiB for wrapper costs or 64 MiB for a normal verification. */
    @Param({"64", "65536"}) public int memoryKiB;

    private final byte[] input = {1, 2, 3};
    private @Nullable AnnotationConfigApplicationContext context;
    private @Nullable Argon2 engine;
    private @Nullable PasswordHash stored;

    /** Creates a trial without starting Spring. */
    public BootMetricsBenchmark() {}

    /** Initializes the runtime and verifies that the configured timer is active only when requested. */
    @Setup
    @SuppressWarnings("java:S1181")
    public void setup() {
        var app = new AnnotationConfigApplicationContext();
        try {
            boolean small = memoryKiB == 64;
            app.getEnvironment().getPropertySources().addFirst(new MapPropertySource("benchmark", Map.of(
                    "argonlane.enabled", "true", "argonlane.metrics.enabled", Boolean.toString(metrics),
                    "argonlane.runtime.workspace-pooling", "true",
                    "argonlane.runtime.worker-threads", small ? "1" : "4",
                    "argonlane.runtime.max-concurrent-operations", "1")));
            app.registerBean(SimpleMeterRegistry.class, SimpleMeterRegistry::new);
            app.register(ArgonLaneAutoConfiguration.class);
            app.refresh();
            var configured = app.getBean(Argon2.class).toBuilder().memory(MemorySize.ofKiB(memoryKiB))
                    .iterations(small ? 1 : 3).parallelism(small ? 1 : 4).build();
            var passwordHash = configured.hashParsed(input, new byte[16]);
            if (!configured.verify(input, passwordHash)) throw new AssertionError("Synthetic verification failed");
            var timer = app.getBean(SimpleMeterRegistry.class).find("argonlane.total").tag("success", "true").timer();
            if (metrics ? timer == null || timer.count() != 2 : timer != null)
                throw new IllegalStateException("Unexpected metrics configuration");
            engine = configured;
            stored = passwordHash;
            context = app;
        } catch (RuntimeException | Error failure) {
            app.close();
            throw failure;
        }
    }

    /**
     * Verifies the precomputed record using the managed runtime.
     * @return whether the synthetic password matches
     */
    @Benchmark
    public boolean verify() {
        return BenchmarkChecks.verified(Objects.requireNonNull(engine).verify(input, Objects.requireNonNull(stored)));
    }

    /** Detaches metrics and closes the Spring-owned worker pool. */
    @TearDown
    public void close() {
        if (context != null) context.close();
    }
}
