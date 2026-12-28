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

package com.smushytaco.argonlane.listener;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.exception.ResourceLimitException;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.report.RejectionReport;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** Checks rejection notification and listener ownership across runtime copies. */
@NullMarked
class ReservationListenerTest {
    private static final Argon2 ENGINE = Argon2.builder().memory(MemorySize.ofKiB(64)).parallelism(1).build();
    private final byte[] salt = new byte[16];
    private final byte[] password = {1, 2, 3};

    @Test
    void reservationsNotifyOnceAndCloningDoesNotCopyRegistrations() {
        var count = new AtomicInteger();
        var listener = new Argon2Listener() {
            @Override public void onRejected(RejectionReport report) {
                assertEquals(FailureReason.BUDGET_EXCEEDED, report.reason());
                count.incrementAndGet();
            }
        };
        try (var runtime = Argon2Runtime.builder().workspaceMemoryBudget(MemorySize.ofMiB(1))
                .workspaceMemoryLock(MemoryLock.BEST_EFFORT).build()) {
            var registration = runtime.addListener(listener);
            var tooBig = ENGINE.parameters().toBuilder().memory(MemorySize.ofMiB(2)).build();
            assertThrows(ResourceLimitException.class, () -> runtime.allocateWorkspace(tooBig));
            assertThrows(ResourceLimitException.class, () -> runtime.allocateBlocks(tooBig));
            var engine = ENGINE.toBuilder().runtime(runtime).parameters(tooBig).build();
            assertThrows(ResourceLimitException.class, () -> engine.deriveKey(password, salt, 32));
            assertEquals(3, count.get());
            assertEquals(3, runtime.statistics().rejectedOperations());
            try (var copy = runtime.toBuilder().build()) {
                assertEquals(runtime.workspaceMemoryBudget(), copy.workspaceMemoryBudget());
                assertEquals(runtime.workspaceMemoryLock(), copy.workspaceMemoryLock());
                assertThrows(ResourceLimitException.class, () -> copy.allocateWorkspace(tooBig));
            }
            registration.close();
            registration.close();
            assertThrows(ResourceLimitException.class, () -> runtime.allocateWorkspace(tooBig));
            assertEquals(3, count.get());
            var workspace = runtime.allocateWorkspace(ENGINE.parameters());
            workspace.close();
            assertFalse(workspace.isLocked());
            assertEquals(0, runtime.statistics().chargedMemory().toBytes());
        }
    }
}
