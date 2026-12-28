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

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.exception.MemoryLockException;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.sun.management.ThreadMXBean;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.lang.foreign.MemorySegment;
import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;

/**
 * Measures caller and JVM-wide Java heap allocations for raw Argon2id in one dedicated JVM.
 * Each derivation includes a fresh 32-byte output array. JVM-wide counters also include
 * background activity. Neither counter includes native storage. Use JMH for elapsed time.
 */
@NullMarked
public final class DerivationAllocations {
    private static final int BLOCKS = 4;

    private DerivationAllocations() {}

    /** Selects the workspace lifetime and the optional borrowed secret. */
    @SuppressWarnings("java:S6665")
    enum Mode {
        FRESH, POOLED, POOLED_UNTIMED, WORKSPACE, PEPPERED, SEGMENTS, SUSTAINED, BOUNDARY, OVERFLOW,
        PROTECTED, PROTECTED_SEGMENTS, PROTECTED_PEPPERED, CONCURRENT, CONCURRENT_POOLED, CONCURRENT_POOLED_UNTIMED,
        CONCURRENT_SUSTAINED, CONCURRENT_SEGMENTS, CONCURRENT_PROTECTED, CONCURRENT_PROTECTED_SEGMENTS;

        /** Require a successful page lock on every operation in protected measurements. */
        boolean protectedInputs() {
            return switch (this) {
                case PROTECTED, PROTECTED_SEGMENTS, PROTECTED_PEPPERED, CONCURRENT_PROTECTED,
                        CONCURRENT_PROTECTED_SEGMENTS -> true;
                default -> false;
            };
        }

        /** Concurrent trials share one runtime across four platform threads. */
        int clients() {
            return switch (this) {
                case CONCURRENT, CONCURRENT_POOLED, CONCURRENT_POOLED_UNTIMED, CONCURRENT_SUSTAINED,
                        CONCURRENT_SEGMENTS, CONCURRENT_PROTECTED, CONCURRENT_PROTECTED_SEGMENTS -> 4;
                default -> 1;
            };
        }
    }

    /**
     * Writes the setup, first call, warmup, steady blocks and teardown to a CSV file.
     *
     * @param args report path, mode, memory in MiB, warmup calls and calls per measured block
     * @throws IOException if the report cannot be written
     * @throws IllegalArgumentException if arguments are invalid
     * @throws UnsupportedOperationException if the JVM cannot count thread allocations
     */
    static void main(String[] args) throws IOException {
        if (args.length != 5) throw new IllegalArgumentException("Expected report, mode, MiB, warmup and block size");
        var path = Path.of(args[0]).toAbsolutePath();
        var mode = Mode.valueOf(args[1].toUpperCase(Locale.ROOT));
        var rows = measure(mode, Integer.parseInt(args[2]), Integer.parseInt(args[3]), Integer.parseInt(args[4]));
        Files.createDirectories(path.getParent());
        Files.write(path, rows);
    }

    /** Collects one profile, deferring all CSV formatting until after runtime shutdown. */
    static List<String> measure(Mode mode, int mib, int warmup, int calls) {
        if (mib < 1 || warmup < 1 || calls < 1)
            throw new IllegalArgumentException("Memory, warmup and block size must be positive");
        if (!(ManagementFactory.getThreadMXBean() instanceof ThreadMXBean meter)
                || !meter.isThreadAllocatedMemorySupported() || !meter.isThreadAllocatedMemoryEnabled())
            throw new UnsupportedOperationException("Enable per-thread heap allocation tracking");

        // With a 16-byte salt, 32-byte output and one sentinel, 79 bytes exactly fill the inline area.
        var password = new byte[switch (mode) {
            case BOUNDARY -> 79;
            case OVERFLOW -> 80;
            default -> 20;
        }];
        var salt = new byte[16];
        for (int i = 0; i < password.length; i++) password[i] = (byte) (71 + i * 13);
        for (int i = 0; i < salt.length; i++) salt[i] = (byte) (9 + i * 3);
        int warmupOperations = Math.multiplyExact(warmup, mode.clients());
        int blockOperations = Math.multiplyExact(calls, mode.clients());
        var blocks = new ArrayList<Sample>();
        if (mode.clients() == 1 && warmup >= 127) {
            // The observed JDK 25 downcall specialization point is a diagnostic, not a JVM guarantee.
            blocks.add(new Sample("warmup", 126));
            blocks.add(new Sample("call-128", 1));
            if (warmup > 127) blocks.add(new Sample("warmup-rest", warmup - 127));
        } else {
            blocks.add(new Sample("warmup", warmupOperations));
        }
        for (int i = 1; i <= BLOCKS; i++) blocks.add(new Sample("steady-" + i, blockOperations));
        var setup = new Sample("setup", 1);
        var first = new Sample("first", 1);
        var teardown = new Sample("teardown", 1);
        setup.start(meter);
        var settings = Argon2Runtime.builder();
        if (mode.protectedInputs()) settings.temporaryMemoryLock(MemoryLock.REQUIRED);
        switch (mode) {
            case SUSTAINED, CONCURRENT_SUSTAINED -> settings.sustainedLoad();
            case POOLED, CONCURRENT_POOLED -> settings.workerThreads(4).workspacePooling(true);
            case POOLED_UNTIMED, CONCURRENT_POOLED_UNTIMED ->
                    settings.workerThreads(4).workspacePooling(true).workspaceIdleTimeout(Duration.ZERO);
            default -> settings.workerThreads(4).workspacePooling(false);
        }
        try (var runtime = settings.build();
                var pepper = mode == Mode.PEPPERED || mode == Mode.PROTECTED_PEPPERED
                        ? Secret.copyOf(new byte[16]) : null) {
            var builder = Argon2.builder().runtime(runtime).memory(MemorySize.ofMiB(mib)).iterations(3).parallelism(4);
            if (pepper != null) builder.secret(pepper);
            var engine = builder.build();
            try (var space = mode == Mode.WORKSPACE ? Argon2Workspace.allocate(engine.parameters()) : null;
                    var clients = mode.clients() == 1 ? null : Executors.newFixedThreadPool(mode.clients())) {
                setup.stop(meter);
                first.start(meter);
                var expected = derive(mode, engine, space, password, salt);
                first.stop(meter);
                for (var block : blocks)
                    measureBlock(clients, mode, meter, engine, space, password, salt, expected, block);
                if (mode.protectedInputs()) {
                    var stats = runtime.temporaryMemoryStats();
                    long expectedLocks = 1L + warmupOperations + (long) BLOCKS * blockOperations;
                    if (stats.successfulLocks() != expectedLocks || !stats.reservedMemory().isZero())
                        throw new IllegalStateException("Unexpected temporary page accounting");
                }
                teardown.start(meter);
            }
        }
        teardown.stop(meter);
        var rows = new ArrayList<String>();
        rows.add("mode,memoryMiB,phase,operations,bytes,bytesPerOp,jvmBytes,jvmBytesPerOp");
        rows.add(setup.row(mode, mib));
        rows.add(first.row(mode, mib));
        for (var block : blocks) rows.add(block.row(mode, mib));
        rows.add(teardown.row(mode, mib));
        return rows;
    }

    /** Snapshot counters before formatting results or handing completed work back to the executor. */
    @SuppressWarnings("java:S6665")
    private static final class Sample {
        private final String phase;
        private final int operations;
        private long caller;
        private long jvm;
        private int finished;

        Sample(String phase, int operations) {
            this.phase = phase;
            this.operations = operations;
        }

        void start(ThreadMXBean meter) {
            jvm = total(meter);
            caller = allocated(meter);
        }

        void stop(ThreadMXBean meter) {
            caller = allocated(meter) - caller;
            jvm = total(meter) - jvm;
        }

        /** Keep boxing, task completion and future collection outside the shared interval. */
        synchronized void complete(ThreadMXBean meter, int clients) throws InterruptedException {
            if (++finished == clients) {
                try {
                    jvm = total(meter) - jvm;
                } finally {
                    notifyAll();
                }
            } else {
                while (finished < clients) wait();
            }
        }

        String row(Mode mode, int mib) {
            return mode + "," + mib + "," + phase + "," + operations + "," + caller + ","
                    + (double) caller / operations + "," + jvm + "," + (double) jvm / operations;
        }
    }

    private static long total(ThreadMXBean meter) {
        long bytes = meter.getTotalThreadAllocatedBytes();
        if (bytes < 0) throw new UnsupportedOperationException("JVM allocation counter is unavailable");
        return bytes;
    }

    private static long allocated(ThreadMXBean meter) {
        long bytes = meter.getCurrentThreadAllocatedBytes();
        if (bytes < 0) throw new UnsupportedOperationException("Thread allocation counters are unavailable");
        return bytes;
    }

    /** Exclude task distribution, synchronization and result collection from the caller counters. */
    private static void measureBlock(@Nullable ExecutorService clients, Mode mode, ThreadMXBean meter,
            Argon2 engine, @Nullable Argon2Workspace space, byte[] password, byte[] salt, byte[] expected, Sample sample) {
        int count = sample.operations / mode.clients();
        if (clients == null) {
            sample.jvm = total(meter);
            sample.caller = batch(mode, meter, engine, space, password, salt, expected, count);
            sample.jvm = total(meter) - sample.jvm;
            return;
        }
        var start = new CyclicBarrier(mode.clients(), () -> sample.jvm = total(meter));
        Callable<Long> worker = () -> {
            start.await(30, TimeUnit.SECONDS);
            long bytes;
            try {
                bytes = batch(mode, meter, engine, null, password, salt, expected, count);
            } finally {
                sample.complete(meter, mode.clients());
            }
            return bytes;
        };
        try {
            for (var result : clients.invokeAll(Collections.nCopies(mode.clients(), worker)))
                sample.caller = Math.addExact(sample.caller, result.get());
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted allocation measurement", interrupted);
        } catch (ExecutionException failed) {
            if (failed.getCause() instanceof MemoryLockException refused)
                throw refused;
            throw new IllegalStateException("Caller measurement failed", failed.getCause());
        }
    }

    private static long batch(Mode mode, ThreadMXBean meter, Argon2 engine, @Nullable Argon2Workspace space,
            byte[] password, byte[] salt, byte[] expected, int count) {
        long start = allocated(meter);
        for (int i = 0; i < count; i++) {
            if (!Arrays.equals(expected, derive(mode, engine, space, password, salt)))
                throw new AssertionError("Inconsistent synthetic derivation");
        }
        return allocated(meter) - start;
    }

    private static byte[] derive(Mode mode, Argon2 engine, @Nullable Argon2Workspace space, byte[] password, byte[] salt) {
        var out = new byte[32];
        if (mode == Mode.SEGMENTS || mode == Mode.PROTECTED_SEGMENTS || mode == Mode.CONCURRENT_SEGMENTS
                || mode == Mode.CONCURRENT_PROTECTED_SEGMENTS)
            engine.deriveKeyInto(MemorySegment.ofArray(password), MemorySegment.ofArray(salt), MemorySegment.ofArray(out));
        else if (space == null) engine.deriveKeyInto(password, salt, out);
        else engine.deriveKeyInto(password, salt, out, space);
        return out;
    }
}
