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

import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.config.WorkerScheduling;
import com.smushytaco.argonlane.exception.PepperProviderException;
import com.smushytaco.argonlane.memory.MemoryLock;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.password.PepperKeyring;
import com.smushytaco.argonlane.password.VerificationStatus;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.lang.foreign.MemorySegment;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static com.smushytaco.argonlane.RuntimeAwait.awaitClosed;
import static org.junit.jupiter.api.Assertions.*;

/** Checks workspace checkout, erasure, reuse and disposal. */
@NullMarked
@Timeout(20)
class WorkspaceReuseTest {
    private static final byte[] INPUT = {1, 2, 3};

    private static void inspectAndFail(Argon2Runtime rt, Argon2 engine) {
        var p = engine.parameters();
        rt.execute(p.workspaceSize().toBytes(), rt.workspaceCharge(p).toBytes(), true, (_, scratch, _) -> {
            Objects.requireNonNull(scratch).derive(p, memory -> {
                assertEquals(-1, memory.mismatch(MemorySegment.ofArray(new byte[(int) memory.byteSize()])));
                memory.fill((byte) 42);
                throw new IllegalStateException("Synthetic failure");
            });
            return false;
        });
    }

    @Test
    void cacheAdaptsToProfileChangesWithoutRetainingOversizedWorkspaces() {
        try (var rt = Argon2Runtime.builder().workspacePooling(true).maxCachedMemory(MemorySize.ofMiB(1)).build()) {
            var engine = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(64)).build();
            for (int size : new int[] {64, 128, 64, 256, 2048, 64, 256})
                engine.toBuilder().memory(MemorySize.ofKiB(size)).build().hash(INPUT);
            var stats = rt.workspaceCacheStats();
            assertEquals(3, stats.hits());
            assertEquals(4, stats.misses());
            assertEquals(1, stats.evictions());
            assertEquals(2, stats.idleWorkspaces());
            var standard = engine.parameters().toBuilder().memory(MemorySize.ofKiB(65536)).build();
            assertEquals(rt.workspaceCharge(standard).multipliedBy(2), Argon2Runtime.defaultMaxCachedMemory(MemoryLock.OFF));
        }
    }

    @Test
    void rareProfilesDoNotDisplaceAnInterleavedHotSize() {
        try (var rt = Argon2Runtime.builder().workspacePooling(true).maxCachedWorkspaces(2).build()) {
            var common = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(64)).build();
            common.hash(INPUT);
            for (int i = 0; i < 6; i++) {
                common.toBuilder().memory(MemorySize.ofKiB(i % 2 == 0 ? 128 : 256)).build().hash(INPUT);
                common.hash(INPUT);
            }
            var stats = rt.workspaceCacheStats();
            assertEquals(6, stats.hits());
            assertEquals(7, stats.misses());
            assertEquals(5, stats.evictions());
            assertEquals(stats.chargedMemory(), rt.statistics().chargedMemory());
        }
    }

    @Test
    void onlyErasedPrivateScratchIsReusedAndFailuresDiscardIt() {
        try (var rt = Argon2Runtime.builder().workspacePooling(true).build()) {
            var engine = Argon2.builder().memory(MemorySize.ofKiB(64)).runtime(rt).build();
            var p = engine.parameters();
            var hash = engine.hash(INPUT);
            assertTrue(engine.verify(INPUT, hash));
            assertEquals(1, rt.workspaceCacheStats().misses());
            assertEquals(1, rt.workspaceCacheStats().hits());
            assertEquals(rt.workspaceCharge(p), rt.statistics().chargedMemory());
            assertThrows(IllegalStateException.class, () -> inspectAndFail(rt, engine));
            assertEquals(2, rt.workspaceCacheStats().hits());
            assertEquals(0, rt.workspaceCacheStats().idleWorkspaces());
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
            assertTrue(engine.verify(INPUT, hash));
            assertEquals(2, rt.workspaceCacheStats().misses());
        }
    }

    @Test
    void cacheIsOptionalBoundedAndReclaimable() {
        var rt = Argon2Runtime.builder().workspacePooling(true).workspaceMemoryBudget(MemorySize.ofMiB(2))
                .maxCachedWorkspaces(1).maxCachedMemory(MemorySize.ofMiB(1)).build();
        try (rt; var other = rt.toBuilder().workspacePooling(false).build()) {
            var engine = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(768)).build();
            var large = engine.toBuilder().memory(MemorySize.ofKiB(2000)).build();
            engine.hash(INPUT);
            engine.toBuilder().memory(MemorySize.ofKiB(64)).build().hash(INPUT);
            assertEquals(1, rt.workspaceCacheStats().idleWorkspaces());
            try (var held = rt.allocateWorkspace(large.parameters())) {
                assertEquals(2, rt.workspaceCacheStats().evictions());
                assertEquals(held.allocationSize(), rt.statistics().chargedMemory());
            }
            large.hash(INPUT);
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
            try (var caller = rt.allocateWorkspace(engine.parameters())) {
                engine.deriveKeyInto(INPUT, new byte[16], new byte[32], caller);
            }
            assertEquals(0, rt.workspaceCacheStats().idleWorkspaces());
            engine.toBuilder().runtime(other).build().hash(INPUT);
            assertEquals(0, other.statistics().chargedMemory().toBytes());
            engine.hash(INPUT);
            assertEquals(1, rt.workspaceCacheStats().idleWorkspaces());
        }
        assertEquals(0, rt.statistics().chargedMemory().toBytes());
        assertEquals(0, rt.workspaceCacheStats().idleWorkspaces());
    }

    @Test
    void untouchedCheckoutsSurviveMissingAndFailingProvidersWithoutCountingHits() {
        var calls = new AtomicInteger();
        var ring = new PepperKeyring() {
            @Override public KeyId currentKeyId() { return KeyId.of(INPUT); }
            @Override public Optional<Secret> open(KeyId id) {
                return switch (calls.incrementAndGet()) {
                    case 2 -> Optional.empty();
                    case 3 -> throw new IllegalStateException();
                    case 4 -> {
                        var closed = Secret.copyOf(INPUT);
                        closed.close();
                        yield Optional.of(closed);
                    }
                    default -> Optional.of(Secret.copyOf(INPUT));
                };
            }
        };
        try (var rt = Argon2Runtime.builder().workspacePooling(true).build()) {
            var engine = Argon2.builder().runtime(rt).keyring(ring).memory(MemorySize.ofKiB(64)).build();
            var stored = engine.hash(INPUT);
            var charge = rt.statistics().chargedMemory().toBytes();
            assertEquals(VerificationStatus.UNKNOWN_KEY_ID, engine.verifyDetailed(INPUT, stored).status());
            assertThrows(PepperProviderException.class, () -> engine.verify(INPUT, stored));
            assertThrows(PepperProviderException.class, () -> engine.verify(INPUT, stored));
            var stats = rt.workspaceCacheStats();
            assertEquals(3, stats.unusedCheckouts());
            assertEquals(1, stats.idleWorkspaces());
            assertEquals(charge, stats.chargedMemory().toBytes());
            assertEquals(0, stats.hits());
            assertEquals(1, stats.misses());
            assertTrue(engine.verify(INPUT, stored));
            assertEquals(1, rt.workspaceCacheStats().hits());
        }
    }

    @Test
    void closingWhileAnUntouchedCheckoutIsLeasedWaitsAndDrainsIt() throws Exception {
        var rt = Argon2Runtime.builder().workerThreads(2).maxConcurrentOperations(2)
                .workerScheduling(WorkerScheduling.ISOLATED).workspacePooling(true).build();
        try (rt; var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            var engine = Argon2.builder().runtime(rt).memory(MemorySize.ofKiB(64)).build();
            engine.hash(INPUT);
            assertEquals(1, rt.workspaceCacheStats().idleWorkspaces());
            var closing = rt.execute(engine.parameters().workspaceSize().toBytes(), rt.workspaceCharge(engine.parameters()).toBytes(),
                    true, (_, _, _) -> {
                        assertEquals(0, rt.workspaceCacheStats().idleWorkspaces());
                        var future = executor.submit(rt::close);
                        awaitClosed(rt);
                        assertFalse(future.isDone());
                        return future;
                    });
            closing.get(5, TimeUnit.SECONDS);
            assertEquals(1, rt.workspaceCacheStats().unusedCheckouts());
            assertEquals(0, rt.workspaceCacheStats().idleWorkspaces());
            assertEquals(0, rt.statistics().chargedMemory().toBytes());
        }
    }
}
