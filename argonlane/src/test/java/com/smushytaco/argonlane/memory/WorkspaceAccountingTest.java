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

package com.smushytaco.argonlane.memory;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.report.RejectionReport;
import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.lang.foreign.Arena;
import java.util.ArrayList;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/** Checks reservation charges, padding and the cost of caller-owned storage. */
@NullMarked
@Timeout(30)
class WorkspaceAccountingTest {
    private static final byte[] SALT = new byte[16];
    private static final byte[] PASSWORD = {0, 1, -1};

    @Test
    void reservationsAreChargedExactlyOnce() {
        try (var rt = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var engine = Argon2.builder().memory(MemorySize.ofKiB(1008)).runtime(rt).build();
            var parameters = engine.parameters();
            try (var reserved = rt.allocateWorkspace(parameters)) {
                assertEquals(reserved.allocationSize(), rt.statistics().chargedMemory());
                assertThrows(ResourceLimitException.class, () -> rt.allocateWorkspace(parameters));
                engine.deriveKeyInto(PASSWORD, SALT, new byte[32], reserved);
                assertEquals(reserved.allocationSize(), rt.statistics().chargedMemory());
            }
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
        }
    }

    @Test
    void ownedPaddingIsChargedAndReleasedEvenIfLockingIsUnavailable() {
        var params = Argon2Parameters.builder().memory(MemorySize.ofKiB(8)).parallelism(1).build();
        var rejected = new AtomicReference<@Nullable RejectionReport>();
        var completed = new AtomicReference<@Nullable OperationReport>();
        var listener = new Argon2Listener() {
            @Override public void onRejected(RejectionReport report) { rejected.set(report); }
            @Override public void onCompleted(OperationReport report) { completed.set(report); }
        };
        try (var rt = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).workspaceMemoryLock(MemoryLock.BEST_EFFORT)
                .maxQueuedOperations(0).listener(listener).build()) {
            var engine = Argon2.builder().parameters(params).runtime(rt).build();
            long charge = rt.workspaceCharge(params).toBytes();
            assertEquals(131071, charge);
            var held = new ArrayList<Argon2Workspace>();
            try {
                for (int i = 0; i < 8; i++) held.add(rt.allocateWorkspace(params));
                assertEquals(charge, held.getFirst().allocationSize().toBytes());
                assertEquals(8 * 8192, rt.statistics().workspaceSize().toBytes());
                assertEquals(8 * charge, rt.statistics().chargedMemory().toBytes());
                assertThrows(ResourceLimitException.class, () -> rt.allocateBlocks(params));
                var budgetRejection = rejected.getAndSet(null);
                assertNotNull(budgetRejection);
                assertEquals(FailureReason.BUDGET_EXCEEDED, budgetRejection.reason());
                assertEquals(8192, budgetRejection.workspaceSize().toBytes());
                assertEquals(charge, budgetRejection.chargedMemory().toBytes());

                assertThrows(ResourceLimitException.class, () -> engine.deriveKey(PASSWORD, SALT, 32));
                var queueRejection = rejected.getAndSet(null);
                assertNotNull(queueRejection);
                assertEquals(FailureReason.QUEUE_FULL, queueRejection.reason());
                assertEquals(charge, queueRejection.chargedMemory().toBytes());

                engine.deriveKeyInto(PASSWORD, SALT, new byte[32], held.getFirst());
                var reservedReport = completed.getAndSet(null);
                assertNotNull(reservedReport);
                assertEquals(0, reservedReport.chargedMemory().toBytes());
                assertEquals(8192, reservedReport.workspaceSize().toBytes());
                assertEquals(8 * charge, rt.statistics().chargedMemory().toBytes());
            } finally {
                held.forEach(Argon2Workspace::close);
            }
            engine.deriveKey(PASSWORD, SALT, 32);
            var ownedReport = completed.getAndSet(null);
            assertNotNull(ownedReport);
            assertEquals(charge, ownedReport.chargedMemory().toBytes());
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
            assertEquals(0, rt.statistics().workspaceSize().toBytes());
        }
    }

    @Test
    void callerStorageFitsWhenOwnedAllocationWouldExceedBudget() {
        var calls = new AtomicReference<@Nullable OperationReport>();
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1)).listener(new Argon2Listener() {
            @Override public void onCompleted(OperationReport report) { calls.set(report); }
        }).build(); var arena = Arena.ofConfined()) {
            var engine = Argon2.builder().memory(MemorySize.ofMiB(1)).runtime(runtime).build();
            var params = engine.parameters();
            assertEquals(1048576 + 63, runtime.workspaceCharge(params).toBytes());
            assertThrows(ResourceLimitException.class, () -> runtime.allocateWorkspace(params));
            assertThrows(ResourceLimitException.class, () -> engine.deriveKey(PASSWORD, SALT, 32));
            var memory = arena.allocate(params.workspaceSize().toBytes(), Argon2Blocks.BLOCK_ALIGNMENT);
            try (var wrapped = Argon2Workspace.wrap(memory)) {
                assertEquals(0, wrapped.allocationSize().toBytes());
                engine.deriveKeyInto(new char[] {'a'}, SALT, new byte[32], wrapped);
                var wrappedReport = calls.getAndSet(null);
                assertNotNull(wrappedReport);
                assertEquals(params.workspaceSize(), wrappedReport.chargedMemory());
            }
            assertEquals(0, runtime.statistics().chargedMemory().toBytes());
        }
    }
}
