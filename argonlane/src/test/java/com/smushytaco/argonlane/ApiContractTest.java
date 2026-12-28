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

import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.RehashAssessment;
import com.smushytaco.argonlane.migration.RehashReason;
import com.smushytaco.argonlane.password.AssessedVerification;
import com.smushytaco.argonlane.password.UpgradeResult;
import com.smushytaco.argonlane.password.VerificationStatus;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.RuntimeInfo;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.report.RejectionReport;
import com.smushytaco.argonlane.report.Statistics;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.lang.foreign.MemorySegment;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static com.smushytaco.argonlane.ContractFixture.engine;
import static org.junit.jupiter.api.Assertions.*;

/** Checks resource lifetimes, alias restrictions and observable reports. */
@NullMarked
class ApiContractTest {
    private static final byte[] INPUT = {97};

    private static final byte[] SALT = new byte[16];

    @Test
    @SuppressWarnings("java:S5961")
    void diagnosticsAndResourceStateAreObservable() {
        var diagnostic = Argon2Runtime.diagnostics();
        assertTrue(diagnostic.available());
        assertTrue(diagnostic.platformSupported());
        assertTrue(diagnostic.nativeAccessEnabled());
        assertTrue(diagnostic.memoryLockSupported());
        assertTrue(diagnostic.failureReason().isEmpty());
        var counter = new AtomicInteger();
        var faulty = new Argon2Listener() {
            @Override public void onCompleted(OperationReport report) { throw new IllegalStateException(); }
            @Override public void onRejected(RejectionReport report) { throw new IllegalStateException(); }
        };
        var other = new Argon2Listener() {
            @Override public void onCompleted(OperationReport report) { counter.incrementAndGet(); }
            @Override public void onRejected(RejectionReport report) { counter.incrementAndGet(); }
        };
        var listener = Argon2Listener.combine(faulty, other);
        var runtime = Argon2Runtime.builder().workerThreads(1).maxConcurrentOperations(3)
                .maxQueuedOperations(7).admissionTimeout(Duration.ZERO).workspaceMemoryBudget(MemorySize.ofMiB(1))
                .listener(listener).build();
        var argon = engine().runtime(runtime).build();
        var blocks = Argon2Blocks.allocate(argon.parameters());
        try (runtime; blocks) {
            assertFalse(runtime.isClosed());
            assertEquals(1, runtime.workerThreads());
            assertEquals(3, runtime.maxConcurrentOperations());
            assertEquals(7, runtime.maxQueuedOperations());
            assertEquals(Duration.ZERO, runtime.admissionTimeout());
            assertEquals(MemorySize.ofMiB(1), runtime.workspaceMemoryBudget());
            assertSame(listener, runtime.listener());
            var info = runtime.runtimeInfo();
            assertEquals(System.getProperty("os.name", "unknown"), info.operatingSystem());
            assertEquals(System.getProperty("os.arch", "unknown"), info.architecture());
            assertEquals(diagnostic.abiVersion(), info.abiVersion());
            assertEquals(diagnostic.rustCryptoVersion(), info.rustCryptoVersion());
            assertEquals(runtime.workerThreads(), info.workerThreads());
            assertFalse(blocks.isLocked());
            assertFalse(blocks.isClosed());
            assertEquals(1024, Argon2Blocks.BLOCK_BYTES);
            assertEquals(128, Argon2Blocks.WORDS_PER_BLOCK);
            argon.lowLevel().fillMemory(INPUT, SALT, blocks);
            var large = engine().memory(MemorySize.ofMiB(2)).runtime(runtime).build();
            assertThrows(ResourceLimitException.class, () -> large.deriveKey(INPUT, SALT, 32));
            assertEquals(2, counter.get());
        }
        assertTrue(runtime.isClosed());
        assertTrue(blocks.isClosed());
    }

    /** Runtime information keeps the identifier and worker limits of the native binding. */
    @Test
    void runtimeInfoValidatesHostBridgeAndWorkerCount() {
        int max = Argon2Runtime.MAX_WORKERS;
        var info = new RuntimeInfo("host", "arch", "version", 1, max);
        assertEquals(max, info.workerThreads());
        assertThrows(IllegalArgumentException.class, () -> new RuntimeInfo(" ", "arch", "version", 1, 1));
        assertThrows(IllegalArgumentException.class, () -> new RuntimeInfo("host", "", "version", 1, 1));
        assertThrows(IllegalArgumentException.class, () -> new RuntimeInfo("host", "arch", " ", 1, 1));
        assertThrows(IllegalArgumentException.class, () -> new RuntimeInfo("host", "arch", "version", 0, 1));
        assertThrows(IllegalArgumentException.class, () -> new RuntimeInfo("host", "arch", "version", 1, 0));
        assertThrows(IllegalArgumentException.class, () -> new RuntimeInfo("host", "arch", "version", 1, max + 1));
    }

    @Test
    void blockReservationCoversTheWholeFillAndIsReleased() {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var engine = engine().memory(MemorySize.ofKiB(1008)).runtime(runtime).build();
            var params = engine.parameters();
            try (var blocks = runtime.allocateBlocks(params)) {
                assertEquals(params.workspaceSize(), runtime.statistics().workspaceSize());
                assertEquals(runtime.workspaceCharge(params), blocks.allocationSize());
                assertEquals(blocks.allocationSize(), runtime.statistics().chargedMemory());
                assertThrows(ResourceLimitException.class, () -> runtime.allocateBlocks(params));
                engine.lowLevel().fillMemory(INPUT, SALT, blocks);
                assertEquals(params.workspaceSize(), runtime.statistics().workspaceSize());
            }
            assertEquals(0, runtime.statistics().workspaceSize().toBytes());
            var over = engine.toBuilder().memory(MemorySize.ofMiB(2)).build();
            assertThrows(ResourceLimitException.class, over::validatePasswordHashing);
            assertThrows(ResourceLimitException.class, () -> over.hash(INPUT));
            assertEquals(2, runtime.statistics().rejectedOperations());
        }
    }

    @Test
    void invalidReportsCannotBeConstructed() {
        var empty = Set.<RehashReason>of();
        var decision = Optional.of(new RehashAssessment(empty, false, Set.of()));
        var failed = new AssessedVerification(VerificationStatus.MISMATCH, Optional.empty());
        var replacement = Optional.of(engine().build().hashParsed(INPUT));
        var negative = Duration.ofNanos(-1);
        var oneByte = MemorySize.ofBytes(1);
        var twoBytes = MemorySize.ofBytes(2);
        assertThrows(IllegalArgumentException.class, () -> new AssessedVerification(VerificationStatus.MISMATCH, decision));
        assertThrows(IllegalArgumentException.class, () -> new UpgradeResult(failed, replacement, false));
        assertThrows(IllegalArgumentException.class, () -> new RehashAssessment(empty, true, Set.of()));
        assertThrows(IllegalArgumentException.class,
                () -> new OperationReport(true, twoBytes, oneByte, Duration.ZERO, Duration.ZERO, Duration.ZERO, Duration.ZERO));
        assertThrows(IllegalArgumentException.class,
                () -> new RejectionReport(FailureReason.TIMEOUT, oneByte, oneByte, negative, Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> new Statistics(0, 0, 0, 0, 0, 0, MemorySize.ZERO, MemorySize.ZERO, negative));
        assertThrows(IllegalArgumentException.class, () -> new Statistics(0, 0, 0, -1, 0, 0, MemorySize.ZERO, MemorySize.ZERO, Duration.ZERO));
    }

    @Test
    void characterDestinationsRejectAliasesBeforeEncodingOrAdmission() {
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var reader = engine().runtime(runtime).build();
            var chars = "test1234".toCharArray();
            var before = chars.clone();
            var whole = MemorySegment.ofArray(chars);
            var partial = whole.asSlice(2, 10);
            try (var workspace = runtime.allocateWorkspace(reader.parameters())) {
                for (var alias : List.of(whole, partial)) {
                    assertThrows(IllegalArgumentException.class, () -> reader.deriveKeyInto(chars, SALT, alias));
                    assertArrayEquals(before, chars);
                    assertThrows(IllegalArgumentException.class,
                            () -> reader.deriveKeyInto(chars, SALT, alias, workspace));
                    assertArrayEquals(before, chars);
                }
                assertEquals(0, runtime.statistics().completedOperations());
                assertEquals(0, runtime.statistics().failedOperations());
                var output = new byte[16];
                reader.deriveKeyInto(chars, SALT, output, workspace);
                assertArrayEquals(reader.deriveKey(chars, SALT, 16), output);
            }
        }
    }
}
