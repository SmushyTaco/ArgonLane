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

package com.smushytaco.argonlane.bench.comparison;

import com.smushytaco.argonlane.Argon2Runtime;
import org.jspecify.annotations.NullMarked;

import java.io.IOException;
import java.lang.foreign.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

import static java.lang.foreign.ValueLayout.*;

/** Benchmark-only metadata. Never changes process affinity or library scheduling. */
@NullMarked
final class TrialEnvironment {
    private TrialEnvironment() {}

    /** Captures the workload, JVM and host before the first warmup. */
    static Properties capture(int workers, int seconds) throws IOException {
        var values = host();
        values.setProperty("workers", Integer.toString(workers));
        values.setProperty("seconds", Integer.toString(seconds));
        values.setProperty("workload", "v3 argon2id 64MiB t3 p4 slots2 pooled budget"
                + SchedulingComparison.BUDGET.toBytes() + "B clients1,4 warmup1500ms");
        return values;
    }

    /** Captures host and native build facts without assuming a particular benchmark workload. */
    @SuppressWarnings("java:S1192")
    static Properties host() throws IOException {
        var values = new Properties();
        String platform = Argon2Runtime.diagnostics().platform();
        values.setProperty("platform", platform);
        values.setProperty("jdk", System.getProperty("java.vendor") + " " + Runtime.version());
        values.setProperty("os", System.getProperty("os.name") + " " + System.getProperty("os.version"));
        values.setProperty("processors", Integer.toString(Runtime.getRuntime().availableProcessors()));
        var digests = new Properties();
        try (var input = Argon2Runtime.class.getResourceAsStream("/META-INF/argonlane/digests")) {
            if (input == null) throw new IOException("Missing native digest manifest");
            digests.load(input);
        }
        String entry = platform + "/" + System.mapLibraryName("argonlane");
        var digest = digests.getProperty(entry);
        if (digest == null) throw new IOException("Missing digest for " + entry);
        values.setProperty("native.sha256", digest);
        values.setProperty("affinity", "unknown");
        values.setProperty("topology", "unknown");
        values.setProperty("cpu", "unknown");
        try {
            if (platform.startsWith("windows")) {
                values.setProperty("cpu", System.getenv().getOrDefault("PROCESSOR_IDENTIFIER", "unknown"));
                windows(values);
            } else if (platform.startsWith("linux")) {
                linux(values);
            } else {
                bsd(values, platform.startsWith("macos"));
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted reading CPU topology", interrupted);
        } catch (IOException | RuntimeException | LinkageError unavailable) {
            values.setProperty("metadata.error", unavailable.getClass().getSimpleName());
        }
        return values;
    }

    private static void linux(Properties values) throws IOException {
        for (String line : Files.readAllLines(Path.of("/proc/self/status")))
            if (line.startsWith("Cpus_allowed_list:")) values.setProperty("affinity", line.split(":", 2)[1].strip());
        try (var lines = Files.lines(Path.of("/proc/cpuinfo"))) {
            lines.filter(s -> s.startsWith("model name") && s.contains(":")).findFirst()
                    .ifPresent(s -> values.setProperty("cpu", s.split(":", 2)[1].strip()));
        }
        var cpus = new ArrayList<String>();
        try (var dirs = Files.newDirectoryStream(Path.of("/sys/devices/system/cpu"), "cpu[0-9]*")) {
            for (var dir : dirs) {
                var siblings = dir.resolve("topology/thread_siblings_list");
                if (Files.isReadable(siblings))
                    cpus.add(dir.getFileName() + "=" + Files.readString(siblings).strip());
            }
        }
        if (!cpus.isEmpty()) values.setProperty("topology", String.join(" ", cpus.stream().sorted().toList()));
    }

    private static void bsd(Properties values, boolean mac) throws IOException, InterruptedException {
        String[] names = mac ? new String[]{"machdep.cpu.brand_string", "hw.physicalcpu", "hw.logicalcpu"}
                : new String[]{"hw.model", "kern.smp.cores", "hw.ncpu"};
        var command = new ArrayList<>(List.of("/sbin/sysctl", "-n"));
        command.addAll(List.of(names));
        var process = new ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.DISCARD).start();
        try (var input = process.inputReader()) {
            if (process.waitFor(3, TimeUnit.SECONDS) && process.exitValue() == 0) {
                var lines = input.lines().toList();
                if (lines.size() == 3) {
                    values.setProperty("cpu", lines.getFirst());
                    values.setProperty("topology", "cores=" + lines.get(1) + " logical=" + lines.get(2));
                }
            }
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }

    /** Reads the process mask and OS-reported group, logical index, core and efficiency class. */
    private static void windows(Properties values) throws IOException {
        try (var arena = Arena.ofConfined()) {
            var dll = SymbolLookup.libraryLookup("kernel32", arena);
            var linker = Linker.nativeLinker();
            var current = linker.downcallHandle(dll.find("GetCurrentProcess").orElseThrow(),
                    FunctionDescriptor.of(ADDRESS));
            var mask = linker.downcallHandle(dll.find("GetProcessAffinityMask").orElseThrow(),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
            var info = linker.downcallHandle(dll.find("GetSystemCpuSetInformation").orElseThrow(),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS, ADDRESS, JAVA_INT));
            var handle = (MemorySegment) current.invokeExact();
            var allowed = arena.allocate(JAVA_LONG);
            var system = arena.allocate(JAVA_LONG);
            if ((int) mask.invokeExact(handle, allowed, system) != 0 && allowed.get(JAVA_LONG, 0) != 0)
                values.setProperty("affinity", "0x" + Long.toHexString(allowed.get(JAVA_LONG, 0)));
            var length = arena.allocate(JAVA_INT);
            int query = (int) info.invokeExact(MemorySegment.NULL, 0, length, handle, 0);
            int size = length.get(JAVA_INT, 0);
            if (query != 0 || size <= 0 || size > 16 * 1024 * 1024) return;
            var buffer = arena.allocate(size, 8);
            if ((int) info.invokeExact(buffer, size, length, handle, 0) == 0) return;
            var cpus = new ArrayList<String>();
            int end = length.get(JAVA_INT, 0);
            long offset = 0L;
            while (offset < end) {
                int stride = buffer.get(JAVA_INT, offset);
                if (stride < 8 || stride > end - offset) throw new IOException("Invalid CPU record");
                if (buffer.get(JAVA_INT, offset + 4) == 0 && stride >= 19) {
                    int group = Short.toUnsignedInt(buffer.get(JAVA_SHORT, offset + 12));
                    int logical = Byte.toUnsignedInt(buffer.get(JAVA_BYTE, offset + 14));
                    int core = Byte.toUnsignedInt(buffer.get(JAVA_BYTE, offset + 15));
                    int efficiency = Byte.toUnsignedInt(buffer.get(JAVA_BYTE, offset + 18));
                    cpus.add(group + ":" + logical + ":" + core + ":" + efficiency);
                }
                offset += stride;
            }
            if (!cpus.isEmpty()) values.setProperty("topology", String.join(" ", cpus));
        } catch (Error fatal) {
            throw fatal;
        } catch (Throwable failure) {
            throw new IOException("Unable to read Windows CPU information", failure);
        }
    }
}
