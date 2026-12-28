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

package com.smushytaco.argonlane.verification;

import com.smushytaco.argonlane.Argon2Runtime;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaFileObject;
import javax.tools.ToolProvider;
import java.io.File;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** Compiles real Java consumer expressions to check the boundary between accepted setting types. */
@NullMarked
class AutomaticCompilationTest {
    @Test
    void onlyPresetSettingsAcceptAutomatic(@TempDir Path directory) throws Exception {
        String valid = """
                import com.smushytaco.argonlane.Argon2Runtime;
                import com.smushytaco.argonlane.config.WorkerScheduling;
                import static com.smushytaco.argonlane.memory.Automatic.AUTOMATIC;
                class Consumer {
                    void configure(Argon2Runtime.Builder builder) {
                        builder.workerThreads(AUTOMATIC).workerScheduling(AUTOMATIC)
                               .maxConcurrentOperations(AUTOMATIC).workspacePooling(AUTOMATIC)
                               .maxCachedWorkspaces(AUTOMATIC).maxCachedMemory(AUTOMATIC)
                               .workspaceMemoryBudget(AUTOMATIC).memoryLockAllowance(AUTOMATIC);
                        builder.workerThreads(4).workerScheduling(WorkerScheduling.ISOLATED)
                               .maxConcurrentOperations(2).workspacePooling(true).maxCachedWorkspaces(1);
                    }
                }
                """;
        assertEquals(List.of(), errorLines(directory, valid));
        String invalid = """
                import com.smushytaco.argonlane.Argon2Runtime;
                import com.smushytaco.argonlane.memory.MemorySize;
                import static com.smushytaco.argonlane.memory.Automatic.AUTOMATIC;
                class Consumer {
                    void configure(Argon2Runtime.Builder builder) {
                        builder.workerThreads(MemorySize.UNLIMITED);
                        builder.maxCachedWorkspaces(MemorySize.ZERO);
                        builder.workspacePooling(1);
                        builder.workerScheduling("automatic");
                        builder.maxConcurrentOperations(false);
                        builder.sensitiveMemoryBudget(AUTOMATIC);
                        builder.memoryLockAllowance(MemorySize.UNLIMITED);
                        builder.maxQueuedOperations(AUTOMATIC);
                        builder.workspaceMemoryLock(AUTOMATIC);
                    }
                }
                """;
        assertEquals(List.of(6L, 7L, 8L, 9L, 10L, 11L, 12L, 13L, 14L), errorLines(directory, invalid));
    }

    @Test
    void mutableSettingsRequireAccumulatorsAndBuildersRequireSnapshots(@TempDir Path directory) throws Exception {
        String invalid = """
                import com.smushytaco.argonlane.Argon2Runtime;
                import com.smushytaco.argonlane.memory.*;
                class Consumer {
                    void configure(Argon2Runtime.Builder builder, MutableMemorySize size) {
                        MutableMemoryBudgetSetting setting = MemorySize.MAX;
                        MutableMemoryBudget budget = MemorySize.ZERO;
                        MutableMemoryLockAllowance allowance = MemorySize.ofMiB(1);
                        MutableMemoryBudget wrongBudget = MemorySize.AUTOMATIC;
                        MutableMemoryLockAllowance wrongAllowance = MemorySize.UNLIMITED;
                        builder.workspaceMemoryBudget(size);
                        builder.maxCachedMemory(size);
                        builder.sensitiveMemoryBudget(size);
                        builder.memoryLockAllowance(size);
                    }
                }
                """;
        assertEquals(List.of(5L, 6L, 7L, 8L, 9L, 10L, 11L, 12L, 13L), errorLines(directory, invalid));
    }

    private static List<Long> errorLines(Path directory, String source) throws Exception {
        var compiler = Objects.requireNonNull(ToolProvider.getSystemJavaCompiler());
        var diagnostics = new DiagnosticCollector<JavaFileObject>();
        var file = Files.writeString(directory.resolve("Consumer.java"), source);
        String classpath = location(Argon2Runtime.class) + File.pathSeparator + location(NullMarked.class);
        try (var manager = compiler.getStandardFileManager(diagnostics, null, null)) {
            compiler.getTask(null, manager, diagnostics,
                    List.of("-proc:none", "-classpath", classpath, "-d", directory.toString()),
                    null, manager.getJavaFileObjects(file)).call();
        }
        return diagnostics.getDiagnostics().stream().filter(d -> d.getKind() == Diagnostic.Kind.ERROR)
                .map(Diagnostic::getLineNumber).distinct().sorted().toList();
    }

    private static Path location(Class<?> type) throws URISyntaxException {
        return Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI());
    }
}
