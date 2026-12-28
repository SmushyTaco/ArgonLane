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

package com.smushytaco.argonlane;

import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.internal.runtime.WorkspaceExpiry;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.lowlevel.WorkspaceFixture;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.ValueLayout;
import java.lang.ref.WeakReference;
import java.nio.file.Path;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Checks fallback cleanup in a dedicated VM with explicit collection enabled. */
@NullMarked
class AllocationCleanupTest {
    @Test
    void abandonedOwnersAndBorrowedViews() throws Exception {
        var tests = Path.of(Probe.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        var core = Path.of(Argon2.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        var resource = Objects.requireNonNull(Argon2.class.getResource("/META-INF/argonlane/digests"));
        var resources = resource.getProtocol().equals("file") ? Path.of(resource.toURI().resolve("../../")) : core;
        var path = String.join(File.pathSeparator, tests.toString(), core.toString(), resources.toString());
        var java = Path.of(System.getProperty("java.home"), "bin", "java");
        var child = new ProcessBuilder(java.toString(), "-Xint", "-Xmx96m", "-XX:+UseSerialGC",
                "-XX:-DisableExplicitGC", "--enable-native-access=ALL-UNNAMED", "-cp", path,
                Probe.class.getName()).inheritIO().start();
        try {
            assertTrue(child.waitFor(45, TimeUnit.SECONDS), "Allocation cleanup timed out");
            assertEquals(0, child.exitValue(), "Allocation cleanup failed");
        } finally {
            if (child.isAlive()) child.destroyForcibly();
        }
    }

    /** Forked entry point using only the test classes, core and native resources. */
    @SuppressWarnings("java:S6665")
    public static final class Probe {
        private Probe() {}

        private static MemorySegment abandonReservation(Argon2Runtime rt, Argon2Parameters profile) {
            return WorkspaceFixture.idle(rt.allocateWorkspace(profile));
        }

        private static MemorySegment abandonManagedSecret(Argon2Runtime rt) {
            var observed = new AtomicReference<@Nullable MemorySegment>();
            rt.copySecret(new byte[]{42}).use(observed::set);
            return Objects.requireNonNull(observed.get());
        }

        @SuppressWarnings("resource")
        private static MemorySegment abandonSecret() {
            var observed = new AtomicReference<@Nullable MemorySegment>();
            Secret.copyOf(new byte[]{42}).use(observed::set);
            return Objects.requireNonNull(observed.get());
        }

        /** Drop the sole strong owner after the timer has parked with no timeout. */
        private static Thread abandonTimer() {
            var observed = new AtomicReference<@Nullable Thread>();
            try (var runtime = Argon2Runtime.builder().workerThreads(1).build()) {
                var timer = new WorkspaceExpiry(runtime, _ -> {
                    observed.set(Thread.currentThread());
                    return WorkspaceExpiry.WAIT_FOR_RETURN;
                });
                timer.start();
                collectUntil(() -> {
                    var thread = observed.get();
                    return thread != null && LockSupport.getBlocker(thread) == timer;
                });
                return Objects.requireNonNull(observed.get());
            }
        }

        private static void collectUntil(BooleanSupplier done) {
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (!done.getAsBoolean()) {
                if (System.nanoTime() >= deadline) throw new AssertionError("Cleanup did not complete");
                System.gc();
                LockSupport.parkNanos(TimeUnit.MILLISECONDS.toNanos(20));
            }
        }

        /**
         * Checks scope closure, exact reservation refunds and recovery of a confined parent.
         *
         */
        @SuppressWarnings("DataFlowIssue")
        static void main() {
            var timer = abandonTimer();
            collectUntil(() -> !timer.isAlive());
            var profile = Argon2Parameters.builder().memory(MemorySize.ofKiB(64)).build();
            try (var rt = Argon2Runtime.builder().workerThreads(1)
                    .workspaceMemoryLock(MemoryLock.BEST_EFFORT).pepperMemoryLock(MemoryLock.BEST_EFFORT).build()) {
                var live = rt.allocateWorkspace(profile);
                try (live) {
                    var dropped = abandonReservation(rt, profile);
                    var secret = abandonSecret();
                    var managed = abandonManagedSecret(rt);
                    collectUntil(() -> !dropped.scope().isAlive() && !secret.scope().isAlive()
                            && !managed.scope().isAlive() && rt.pepperMemoryStats().reservedMemory().toBytes() == 0
                            && rt.statistics().chargedMemory().toBytes() == live.allocationSize().toBytes());
                    live.clear();
                }
                live.close();
                if (rt.statistics().chargedMemory().toBytes() != 0) throw new AssertionError("Wrong refund");
            }
            try (var caller = Arena.ofConfined()) {
                long prefix = profile.workspaceSize().toBytes();
                var storage = caller.allocate(prefix * 2, Argon2Blocks.BLOCK_ALIGNMENT);
                try (var parent = Argon2Workspace.wrap(storage)) {
                    var lease = new WeakReference<>(parent.view(profile));
                    storage.fill((byte) 42);
                    collectUntil(() -> lease.refersTo(null));
                    try (var recovered = parent.view(profile)) {
                        if (recovered.size().toBytes() != prefix || storage.get(ValueLayout.JAVA_BYTE, prefix - 1) != 0
                                || storage.get(ValueLayout.JAVA_BYTE, prefix) != 42)
                            throw new AssertionError("Incorrect view cleanup boundary");
                    }
                }
                if (!storage.scope().isAlive()) throw new AssertionError("Caller storage was freed");
            }
        }
    }
}
