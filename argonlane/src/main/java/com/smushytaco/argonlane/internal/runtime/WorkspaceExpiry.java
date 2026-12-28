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

package com.smushytaco.argonlane.internal.runtime;

import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.internal.ffm.AllocationCleanup;

import java.lang.ref.Cleaner;
import java.lang.ref.WeakReference;
import java.util.concurrent.locks.LockSupport;
import java.util.function.ToLongFunction;

/**
 * Lazy virtual timer for one cache. A weak owner and a cleanup signal allow an
 * abandoned runtime to be collected even when the timer has no deadline.
 */
public final class WorkspaceExpiry implements Runnable {
    /** No idle entry has a deadline. Wait for a return or the last eligible admission to finish. */
    public static final long WAIT_FOR_RETURN = -1;

    private final WeakReference<Argon2Runtime> owner;
    private final ToLongFunction<Argon2Runtime> expire;
    private final Thread thread;
    private final Cleaner.Cleanable cleanup;
    private volatile boolean signalled;

    /**
     * Prepares a timer without retaining the calling thread's inheritable locals.
     *
     * @param runtime cache owner, held weakly
     * @param expire unbound sweep returning a delay in nanoseconds, zero to retire or {@link #WAIT_FOR_RETURN}
     */
    public WorkspaceExpiry(Argon2Runtime runtime, ToLongFunction<Argon2Runtime> expire) {
        this.expire = expire;
        owner = new WeakReference<>(runtime);
        thread = Thread.ofVirtual().inheritInheritableThreadLocals(false)
                .name("ArgonLane workspace expiry").unstarted(this);
        cleanup = AllocationCleanup.registerWakeup(runtime, this::signal);
    }

    /** Starts the timer under the runtime monitor before the first cache insertion. */
    @SuppressWarnings("java:S1181")
    public void start() {
        try {
            thread.start();
        } catch (RuntimeException | Error failure) {
            cleanup.clean();
            throw failure;
        }
    }

    /** Coalesces notifications, including one arriving between a sweep and its park. */
    public void signal() {
        signalled = true;
        LockSupport.unpark(thread);
    }

    /** Wakes the timer without interrupting native disposal in progress. */
    public void cancel() {
        owner.clear();
        signal();
    }

    /** Keep the strong reference confined to this frame, never across a wait. */
    private long sweep() {
        var runtime = owner.get();
        return runtime == null ? 0 : expire.applyAsLong(runtime);
    }

    /** Rechecks the runtime after a notification, deadline, interrupt or spurious wakeup. */
    @Override
    @SuppressWarnings("ResultOfMethodCallIgnored")
    public void run() {
        try {
            while (true) {
                signalled = false;
                long nanos = sweep();
                if (nanos == 0) return;
                if (signalled) continue;
                if (nanos == WAIT_FOR_RETURN) LockSupport.park(this);
                else LockSupport.parkNanos(this, nanos);
                // This private timer uses cancellation for shutdown. Clear stray interrupts before parking again.
                Thread.interrupted();
            }
        } finally {
            cleanup.clean();
        }
    }
}
