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

import com.smushytaco.argonlane.exception.Argon2Exception;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;

/** Chooses the erasure path without copying secrets or exporting a raw address. */
public final class Wiper {
    private Wiper() {}

    /** A constant downcall target lets HotSpot eliminate temporary buffer views after warmup. */
    private static final class Verified {
        private static final MethodHandle ZEROIZE = Native.get().zeroizer();
    }

    /**
     * Erases exactly the supplied range. The caller must exclude concurrent users.
     * Keep heap and mapped storage on the JDK path, including mapped-file fault handling.
     * An FFM address argument alone does not enforce read-only access.
     *
     * @param memory writable storage exclusively held for this operation
     */
    public static void wipe(MemorySegment memory) {
        erase(memory, binding(memory));
    }

    /** Standalone cleanup remains available without native access or a usable bridge. */
    private static @Nullable MethodHandle binding(MemorySegment memory) {
        if (!memory.isNative() || memory.isMapped() || memory.isReadOnly() || memory.byteSize() == 0
                || !Wiper.class.getModule().isNativeAccessEnabled()) return null;
        try {
            // Load before touching the holder. A failed class initializer would prevent retries.
            Native.get();
            return Verified.ZEROIZE;
        } catch (Argon2Exception | LinkageError | SecurityException _) {
            return null;
        }
    }

    /** Passing the segment itself keeps its scope acquired throughout the downcall. */
    static void erase(MemorySegment memory, @Nullable MethodHandle zeroize) {
        if (zeroize != null) {
            try {
                if ((int) zeroize.invokeExact(memory, memory.byteSize()) == 0) return;
            } catch (Throwable failure) {
                if (failure instanceof Error error && !(error instanceof LinkageError)) {
                    memory.fill((byte) 0);
                    throw error;
                }
                // The JDK fallback also enforces closed-scope and wrong-thread checks.
            }
        }
        memory.fill((byte) 0);
    }

    /**
     * Builds a loader-independent action for an owned native allocation. The bound
     * symbol keeps its library alive. No method or class from ArgonLane escapes.
     */
    static MethodHandle detached(MemorySegment memory) throws ReflectiveOperationException {
        var lookup = MethodHandles.publicLookup();
        var task = MethodType.methodType(void.class);
        var fill = lookup.findVirtual(MemorySegment.class, "fill",
                MethodType.methodType(MemorySegment.class, byte.class));
        var fallback = MethodHandles.insertArguments(fill, 0, memory, (byte) 0).asType(task);
        var zeroize = binding(memory);
        if (zeroize == null) return fallback;
        var invoke = MethodHandles.insertArguments(zeroize, 0, memory, memory.byteSize());
        var success = lookup.findVirtual(Integer.class, "equals", MethodType.methodType(boolean.class, Object.class))
                .bindTo(0).asType(MethodType.methodType(boolean.class, int.class));
        var check = MethodHandles.filterReturnValue(invoke, success);
        var attempted = MethodHandles.catchException(check, Throwable.class,
                MethodHandles.dropArguments(MethodHandles.constant(boolean.class, false), 0, Throwable.class));
        return MethodHandles.guardWithTest(attempted, MethodHandles.empty(task), fallback);
    }
}
