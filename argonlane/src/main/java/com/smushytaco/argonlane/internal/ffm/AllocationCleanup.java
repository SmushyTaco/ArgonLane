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

package com.smushytaco.argonlane.internal.ffm;

import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandleProxies;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.ref.Cleaner;
import java.lang.ref.WeakReference;
import java.util.Objects;

/**
 * Last-resort cleanup for owned shared arenas. Explicit close disposes the arena first,
 * then unregisters the action while fencing the owner. A ticket is held by its runtime,
 * never strongly by the cleaner, since a listener could itself retain the workspace.
 */
public final class AllocationCleanup {
    private static final boolean DIRECT = System.getProperty("org.graalvm.nativeimage.imagecode") != null
            || AllocationCleanup.class.getClassLoader() == ClassLoader.getSystemClassLoader();
    private static final Cleaner CLEANER = Cleaner.create();

    /** Ticketless allocations have no refund target. Never share a reference to a live ticket. */
    private static final WeakReference<@Nullable Runnable> NO_REFUND = new WeakReference<>(null);

    private AllocationCleanup() {}

    /**
     * Wakes a parked workspace timer when its owner becomes unreachable.
     * The action must hold only a weak reference to the runtime.
     *
     * @param owner runtime owning the timer
     * @param wakeup signal shared with the runtime's ordinary wakeup path
     * @return registration to release when the timer retires
     */
    public static Cleaner.Cleanable registerWakeup(Object owner, Runnable wakeup) {
        return CLEANER.register(owner, wakeup);
    }

    /**
     * Registers a fallback without retaining an owner or touching caller-wrapped storage.
     *
     * @param owner sole allocation owner
     * @param arena owned shared arena
     * @param memory logical region to erase
     * @param locked whether to unlock the region after erasure
     * @param ticket optional reservation return action, held by the live runtime
     * @return registration to clean after explicit disposal
     */
    public static Cleaner.Cleanable register(Object owner, Arena arena, MemorySegment memory,
            boolean locked, @Nullable Runnable ticket) {
        var credit = ticket == null ? NO_REFUND : new WeakReference<@Nullable Runnable>(ticket);
        Runnable action;
        if (DIRECT) {
            action = () -> {
                if (!memory.scope().isAlive()) return;
                cleanDirect(() -> Wiper.wipe(memory),
                        () -> { if (locked) Native.get().lock(memory, false); },
                        arena::close, () -> {
                            var release = credit.get();
                            if (release != null) release.run();
                        });
            };
        } else {
            action = detached(arena, memory, locked, credit);
        }
        return CLEANER.register(owner, action);
    }

    /** Always attempt unlocking and close, refunding only after successful close. */
    static void cleanDirect(Runnable wipe, Runnable unlock, Runnable close, Runnable refund) {
        try {
            try {
                wipe.run();
            } finally {
                unlock.run();
            }
        } finally {
            close.run();
            refund.run();
        }
    }

    /** Mirrors the direct finalizers with JDK-only handles for unloadable class loaders. */
    static MethodHandle cleanupSteps(MethodHandle wipe, MethodHandle unlock,
            MethodHandle close, MethodHandle refund) {
        var erase = MethodHandles.tryFinally(wipe, MethodHandles.dropArguments(unlock, 0, Throwable.class));
        var release = MethodHandles.foldArguments(refund, close);
        return MethodHandles.tryFinally(erase, MethodHandles.dropArguments(release, 0, Throwable.class));
    }

    /**
     * In a reloadable application a library lambda can root the entire loader, including
     * static owners. Compose erasure and release from JDK handles.
     * Bound native symbols pin their automatic arena through the last call.
     */
    private static Runnable detached(Arena arena, MemorySegment memory, boolean locked,
            WeakReference<@Nullable Runnable> credit) {
        try {
            var lookup = MethodHandles.publicLookup();
            var task = MethodType.methodType(void.class);
            var alive = lookup.findVirtual(MemorySegment.Scope.class, "isAlive",
                    MethodType.methodType(boolean.class)).bindTo(memory.scope());
            var wipe = Wiper.detached(memory);
            var close = lookup.findVirtual(Arena.class, "close", task).bindTo(arena);
            var read = lookup.findVirtual(WeakReference.class, "get",
                    MethodType.methodType(Object.class)).bindTo(credit);
            var present = lookup.findStatic(Objects.class, "nonNull",
                    MethodType.methodType(boolean.class, Object.class));
            var run = lookup.findVirtual(Runnable.class, "run", task)
                    .asType(MethodType.methodType(void.class, Object.class));
            var refund = MethodHandles.filterReturnValue(read,
                    MethodHandles.guardWithTest(present, run, MethodHandles.empty(run.type())));
            var unlock = locked ? Native.get().unlockAction(memory) : MethodHandles.empty(task);
            var cleanup = cleanupSteps(wipe, unlock, close, refund);
            return MethodHandleProxies.asInterfaceInstance(Runnable.class,
                    MethodHandles.guardWithTest(alive, cleanup, MethodHandles.empty(task)));
        } catch (ReflectiveOperationException failure) {
            throw new IllegalStateException("Cannot bind native storage cleanup", failure);
        }
    }
}
