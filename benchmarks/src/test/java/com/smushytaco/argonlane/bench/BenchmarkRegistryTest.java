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

package com.smushytaco.argonlane.bench;

import com.smushytaco.argonlane.FailureBenchmark;
import com.smushytaco.argonlane.WorkspaceReturnBenchmark;
import com.smushytaco.argonlane.bench.adapter.AdapterBenchmark;
import com.smushytaco.argonlane.bench.comparison.MixedWorkspaceBenchmark;
import com.smushytaco.argonlane.bench.engine.HashBenchmark;
import com.smushytaco.argonlane.bench.memory.BufferErasureBenchmark;
import com.smushytaco.argonlane.bench.memory.MemorySizeBenchmark;
import com.smushytaco.argonlane.bench.memory.WipeBenchmark;
import com.smushytaco.argonlane.bench.password.ParsedVerificationBenchmark;
import com.smushytaco.argonlane.bench.runtime.WorkspaceEvictionBenchmark;
import com.smushytaco.argonlane.bench.runtime.WorkspaceExpiryBenchmark;
import com.smushytaco.argonlane.bench.runtime.WorkspaceLookupBenchmark;
import com.smushytaco.argonlane.boot.ObserverBenchmark;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.openjdk.jmh.runner.BenchmarkList;
import org.openjdk.jmh.runner.format.OutputFormatFactory;
import org.openjdk.jmh.runner.options.VerboseMode;

import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** Checks the generated JMH registry without running a timing trial. */
@NullMarked
class BenchmarkRegistryTest {
    /** Resolves user classes from the generated registry without initializing benchmark state. */
    private static Set<Class<?>> registeredClasses() throws ClassNotFoundException {
        var registered = new HashSet<Class<?>>();
        try (var sink = new PrintStream(OutputStream.nullOutputStream())) {
            var output = OutputFormatFactory.createFormatInstance(sink, VerboseMode.SILENT);
            for (var entry : BenchmarkList.defaultList().getAll(output, List.of())) {
                registered.add(Class.forName(entry.getUserClassQName(), false, BenchmarkRegistryTest.class.getClassLoader()));
            }
        }
        return registered;
    }

    @Test
    void discoversEveryGroupAndResolvesEveryRegisteredClass() throws ClassNotFoundException {
        var registered = registeredClasses();
        for (var expected : List.of(AdapterBenchmark.class, MixedWorkspaceBenchmark.class,
                HashBenchmark.class, MemorySizeBenchmark.class, BufferErasureBenchmark.class, WipeBenchmark.class, ParsedVerificationBenchmark.class,
                WorkspaceEvictionBenchmark.class, WorkspaceExpiryBenchmark.class, WorkspaceLookupBenchmark.class,
                FailureBenchmark.class, WorkspaceReturnBenchmark.class, ObserverBenchmark.class)) {
            assertTrue(registered.contains(expected), expected::getName);
        }
    }

    /** Every registered class needs a runnable command, including benchmarks outside the usual packages. */
    @Test
    void guideIncludesCommandsForEveryRegisteredBenchmark() throws IOException, ClassNotFoundException {
        String guide;
        try (var input = Objects.requireNonNull(BenchmarkRegistryTest.class.getResourceAsStream("/benchmarks.md"))) {
            guide = new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
        var commands = Pattern.compile(":benchmarks:run --args=\"([^\"]+)\"|benchmarks/bin/benchmarks (.+)");
        var examples = commands.matcher(guide).results()
                .map(match -> match.group(match.start(1) >= 0 ? 1 : 2))
                .toList();
        var missing = registeredClasses().stream()
                .map(Class::getSimpleName)
                .filter(name -> {
                    var filter = Pattern.compile("\\b" + Pattern.quote(name) + "\\b").asPredicate();
                    return examples.stream().noneMatch(filter);
                })
                .sorted()
                .toList();
        assertTrue(missing.isEmpty(), () -> "Missing JMH commands in docs/benchmarks.md for " + missing);
    }
}
