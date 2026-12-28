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
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.report.OperationReport;
import com.smushytaco.argonlane.report.RejectionReport;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

/** Checks callback cycles and independent deliveries on concurrent threads. */
@NullMarked
@Timeout(30)
class ListenerReentrancyTest {
    private static final byte[] SALT = new byte[16];
    private static final byte[] PASSWORD = {0, 1, -1};

    @Test
    void callbackCyclesSkipOnlyRuntimesAlreadyDeliveringInThisScope() {
        try (var first = Argon2Runtime.builder().workerThreads(1).build();
                var second = Argon2Runtime.builder().workerThreads(1).workspaceMemoryBudget(MemorySize.ofMiB(1)).build()) {
            var a = Argon2.builder().runtime(first).memory(MemorySize.ofKiB(64)).iterations(1).build();
            var b = a.toBuilder().runtime(second).build();
            var tooLarge = b.toBuilder().memory(MemorySize.ofMiB(1)).build();
            var events = new ArrayList<String>();
            first.addListener(new Argon2Listener() {
                @Override public void onCompleted(OperationReport report) {
                    events.add("A");
                    if (events.size() > 1) return;
                    a.deriveKey(PASSWORD, SALT, 16);
                    b.deriveKey(PASSWORD, SALT, 16);
                    assertThrows(ResourceLimitException.class, () -> tooLarge.deriveKey(PASSWORD, SALT, 16));
                }
            });
            second.addListener(new Argon2Listener() {
                @Override public void onCompleted(OperationReport report) {
                    events.add("B");
                    a.deriveKey(PASSWORD, SALT, 16);
                }
                @Override public void onRejected(RejectionReport report) {
                    events.add("rejected B");
                    a.deriveKey(PASSWORD, SALT, 16);
                }
            });
            a.deriveKey(PASSWORD, SALT, 16);
            assertEquals(List.of("A", "B", "rejected B"), events);
            assertEquals(4, first.statistics().completedOperations());
            assertEquals(1, second.statistics().completedOperations());
            assertEquals(1, second.statistics().rejectedOperations());
            a.deriveKey(PASSWORD, SALT, 16);
            assertEquals("A", events.getLast());
        }
    }

    @Test
    @SuppressWarnings("java:S8714")
    void concurrentCallbacksOnOneRuntimeAreIndependent() throws Exception {
        var entered = new CountDownLatch(2);
        var release = new CountDownLatch(1);
        var observer = new Argon2Listener() {
            @Override public void onCompleted(OperationReport report) {
                entered.countDown();
                try {
                    assertTrue(release.await(10, TimeUnit.SECONDS));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    fail(interrupted);
                }
            }
        };
        try (var runtime = Argon2Runtime.builder().listener(observer).maxConcurrentOperations(1).build();
                var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofKiB(64)).iterations(1).build();
            Callable<byte[]> derive = () -> engine.deriveKey(PASSWORD, SALT, 16);
            var first = executor.submit(derive);
            var second = executor.submit(derive);
            try {
                assertTrue(entered.await(5, TimeUnit.SECONDS));
            } finally {
                release.countDown();
            }
            assertArrayEquals(first.get(), second.get());
        }
    }
}
