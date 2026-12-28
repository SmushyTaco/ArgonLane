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
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.report.RejectionReport;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** Exercises admission accounting with a memory cost that requires lane rounding. */
@NullMarked
class WorkspaceChargeTest implements Argon2Listener {
    private final Argon2Parameters profile = Argon2Parameters.builder().memory(MemorySize.ofKiB(67))
            .parallelism(2).iterations(1).build();
    private final List<OperationReport> operations = new ArrayList<>();
    private final List<RejectionReport> rejected = new ArrayList<>();
    private final byte[] password = {1, 2, 3};
    private final byte[] salt = new byte[16];

    @Override public void onCompleted(OperationReport report) { operations.add(report); }
    @Override public void onRejected(RejectionReport report) { rejected.add(report); }

    /** Owned storage includes padding, supplied storage uses the logical size, and reservations pay once. */
    @Test
    void workspaceSourceDeterminesAdmissionCharge() {
        try (var runtime = Argon2Runtime.builder().workerThreads(1).listener(this).build();
             var supplied = Argon2Workspace.allocate(profile);
             var reserved = runtime.allocateWorkspace(profile);
             var blocks = runtime.allocateBlocks(profile)) {
            var engine = Argon2.builder().parameters(profile).runtime(runtime).build();
            var expected = engine.deriveKey(password, salt, 32);
            byte[] output = new byte[32];
            engine.deriveKeyInto(password, salt, output, supplied);
            assertArrayEquals(expected, output);
            byte[] other = new byte[32];
            engine.deriveKeyInto(password, salt, other, reserved);
            assertArrayEquals(expected, other);
            engine.lowLevel().fillMemory(password, salt, blocks);
            var logical = MemorySize.ofKiB(64);
            assertEquals(List.of(runtime.workspaceCharge(profile), logical, MemorySize.ZERO, MemorySize.ZERO),
                    operations.stream().map(OperationReport::chargedMemory).toList());
            assertTrue(operations.stream().allMatch(report -> logical.equals(report.workspaceSize())));
            assertTrue(rejected.isEmpty());
        }
    }

    /** A budget exactly equal to the logical size admits only the externally supplied workspace. */
    @Test
    void preflightReportsTheSamePaddingThatAdmissionRequires() {
        var size = profile.workspaceSize();
        try (var runtime = Argon2Runtime.builder().workerThreads(1).workspaceMemoryBudget(size).listener(this).build();
             var supplied = Argon2Workspace.allocate(profile)) {
            var low = Argon2.builder().parameters(profile).runtime(runtime).build().lowLevel();
            byte[] output = new byte[32];
            assertThrows(ResourceLimitException.class, () -> low.hashPasswordInto(password, salt, output));
            assertEquals(1, rejected.size());
            assertEquals(FailureReason.BUDGET_EXCEEDED, rejected.getFirst().reason());
            assertEquals(runtime.workspaceCharge(profile), rejected.getFirst().chargedMemory());
            assertEquals(size, rejected.getFirst().workspaceSize());
            low.hashPasswordIntoWithMemory(password, salt, output, supplied);
            assertEquals(1, operations.size());
            assertEquals(size, operations.getFirst().chargedMemory());
            assertTrue(runtime.statistics().chargedMemory().isZero());
        }
    }
}
