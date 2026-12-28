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

import com.smushytaco.argonlane.config.Argon2Limits;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.config.WorkerScheduling;
import com.smushytaco.argonlane.exception.*;
import com.smushytaco.argonlane.internal.Access;
import com.smushytaco.argonlane.internal.Buffers;
import com.smushytaco.argonlane.internal.SensitiveRegion;
import com.smushytaco.argonlane.internal.defaults.RuntimeDefaults;
import com.smushytaco.argonlane.internal.ffm.LockLimitCoordinator;
import com.smushytaco.argonlane.internal.ffm.Native;
import com.smushytaco.argonlane.internal.ffm.NativeProbe;
import com.smushytaco.argonlane.internal.jfr.Events;
import com.smushytaco.argonlane.internal.runtime.CleanupFailures;
import com.smushytaco.argonlane.internal.runtime.WorkerGroups;
import com.smushytaco.argonlane.internal.runtime.WorkspaceCache;
import com.smushytaco.argonlane.internal.runtime.WorkspaceExpiry;
import com.smushytaco.argonlane.listener.Argon2Listener;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.*;
import com.smushytaco.argonlane.password.PasswordBuffers;
import com.smushytaco.argonlane.platform.*;
import com.smushytaco.argonlane.report.*;
import org.jspecify.annotations.Nullable;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandles;
import java.lang.ref.Reference;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Supplier;

/**
 * A runtime with shared or isolated worker groups and bounded, blocking FIFO admission. New charges follow
 * FIFO order. If the head cannot fit in memory, operations using already reserved
 * storage may use free slots in arrival order. Explicit reservations fail
 * immediately if a waiter is present. A queued call holds no secret from a keyring.
 *
 * <p>Private workspace pooling is off unless enabled explicitly or by the sustained-load
 * preset. Idle pages remain charged and may stay locked until reuse, expiration, eviction
 * or shutdown. Close application-owned pools.
 */
@SuppressWarnings("java:S6539")
public final class Argon2Runtime implements AutoCloseable {
    private static final Access.Memory MEMORY_ACCESS = Access.MEMORY.get(MethodHandles.lookup());
    private static final Consumer<Argon2Workspace> DEFAULT_DISPOSAL = MEMORY_ACCESS::closeErased;

    private static final class Shared {
        private static @Nullable Argon2Runtime instance;

        static synchronized Argon2Runtime get() {
            if (instance == null || instance.isClosed()) instance = new Argon2Runtime(builder(), true);
            return instance;
        }
    }

    /**
     * Retires the current shared runtime for this class loader, if present. Stops admission,
     * waits for active operations and joins all native workers. Access through {@link #shared()}
     * after retirement creates a fresh runtime. Existing engines keep the retired runtime.
     * Call from the application lifecycle owner after stopping new traffic.
     *
     * @throws IllegalStateException when invoked from a key lookup on this shared runtime
     */
    public static void shutdownShared() {
        Argon2Runtime previous;
        synchronized (Shared.class) {
            previous = Shared.instance;
            if (previous == null) return;
            if (previous.opening.isBound()) throw new IllegalStateException("Cannot close runtime during key lookup");
        }
        try {
            previous.shutdown();
        } finally {
            synchronized (Shared.class) {
                if (previous == Shared.instance) Shared.instance = null;
            }
        }
    }

    /** Upper bound on workers per runtime. */
    public static final int MAX_WORKERS = 1024;
    /** Default concurrent operation limit. */
    public static final int DEFAULT_CONCURRENCY = 2;
    /** Default pending operation limit. */
    public static final int DEFAULT_QUEUE_CAPACITY = 8;
    /** Default admission wait in milliseconds. */
    public static final long DEFAULT_TIMEOUT_MILLIS = 250;
    /** Automatic worker cap for the ordinary runtime, before any sustained-load preset. */
    public static final int DEFAULT_WORKER_CAP = 4;

    /**
     * Resolves the ordinary worker count when no explicit value or sustained-load preset is configured.
     *
     * @return the processors visible to the JVM, capped at {@link #DEFAULT_WORKER_CAP}
     */
    public static int defaultWorkerThreads() {
        return Math.min(DEFAULT_WORKER_CAP, Runtime.getRuntime().availableProcessors());
    }

    /**
     * Selects eight workers when the JVM sees at least eight processors, otherwise
     * retains the ordinary worker count. Only the sustained-load preset uses this
     * sizing rule, and an explicit worker count always takes precedence.
     *
     * @return the automatic sustained-load worker count
     */
    public static int sustainedLoadWorkerThreads() {
        return Runtime.getRuntime().availableProcessors() >= 8 ? 8 : defaultWorkerThreads();
    }

    /** Default maximum number of idle private workspaces when pooling is enabled. */
    public static final int DEFAULT_MAX_CACHED_WORKSPACES = 2;

    private static final Argon2Parameters DEFAULT_PROFILE = Argon2Parameters.builder().build();
    private static final Argon2Parameters VERIFICATION_CEILING = DEFAULT_PROFILE.toBuilder()
            .memory(Argon2Limits.DEFAULT_MAX_MEMORY).build();

    /**
     * Computes the ordinary budget for {@link #DEFAULT_CONCURRENCY} simultaneous workspaces at
     * the {@link Argon2Limits#DEFAULT_MAX_MEMORY default verification memory ceiling}.
     * With locking off this is 256 MiB plus 126 bytes. Both locking modes include the full
     * page alignment allowance. Custom concurrency and verification policies do not resize it.
     *
     * @param lock workspace locking policy
     * @return the automatic ordinary workspace budget
     * @see #sustainedLoadWorkspaceMemoryBudget(MemoryLock)
     * @see #defaultMaxCachedMemory(MemoryLock)
     */
    public static MemorySize defaultWorkspaceMemoryBudget(MemoryLock lock) {
        return workspaceCharge(VERIFICATION_CEILING, lock).multipliedBy(DEFAULT_CONCURRENCY);
    }

    /**
     * Computes the sustained-load budget for four default workspaces, including
     * alignment for the selected locking policy. The budget is independent of the
     * worker count and equals 256 MiB plus 252 bytes with locking off.
     *
     * @param lock workspace locking policy
     * @return the automatic sustained-load budget
     */
    public static MemorySize sustainedLoadWorkspaceMemoryBudget(MemoryLock lock) {
        return workspaceCharge(DEFAULT_PROFILE, lock).multipliedBy(4);
    }

    /**
     * Computes the ordinary idle cache ceiling for two default workspaces. With locking
     * off this is 128 MiB plus 126 bytes. The runtime budget also limits retention.
     * Under sustained load the automatic cache ceiling follows the total budget instead.
     *
     * @param lock workspace locking policy
     * @return the automatic ordinary cache ceiling
     */
    public static MemorySize defaultMaxCachedMemory(MemoryLock lock) {
        return workspaceCharge(DEFAULT_PROFILE, lock).multipliedBy(DEFAULT_MAX_CACHED_WORKSPACES);
    }

    /** Default lifetime of an idle private workspace after its last return. */
    public static final Duration DEFAULT_WORKSPACE_IDLE_TIMEOUT = Duration.ofSeconds(60);

    private static final Duration MAX_TIMEOUT = Duration.ofNanos(Long.MAX_VALUE);

    /** Keep explicit settings separate so copied builders can still resize automatic limits. */
    private record CacheSettings(boolean sustained, @Nullable Boolean enabled,
            @Nullable Integer count, MemoryBudgetSetting maxCachedMemory) {}

    /** Retain only explicit worker choices so copied builders can resolve new preset defaults. */
    private record WorkerOverrides(@Nullable Integer threads, @Nullable Integer slots,
            @Nullable WorkerScheduling mode) {}

    private final boolean shared;
    private final WorkerOverrides workerOverrides;
    private final CacheSettings cacheSettings;
    private final MemoryBudgetSetting workspaceSetting;
    private final MemoryBudget workspaceBudget;
    private final long idleNanos;
    private @Nullable WorkspaceExpiry expiry;
    /** Admissions capable of returning storage to the timed cache, guarded by the runtime monitor. */
    private int cacheCandidates;
    /** Armed by an empty sweep and cleared by the first relevant change under the same monitor. */
    private boolean awaitingReturn;
    private boolean expiring;
    private @Nullable Throwable expiryFailure;
    private final boolean pooling;
    private final @Nullable Supplier<Arena> confinedArenas;
    private final int cacheLimit;
    private final MemoryBudget maxCachedMemory;
    private final WorkspaceCache cache;
    private final ArrayDeque<Waiter> queue = new ArrayDeque<>();
    private final ScopedValue<Boolean> opening = ScopedValue.newInstance();
    private final Semaphore selections;
    private final int workers;
    private final int concurrency;
    private final int capacity;
    private final long budget;
    private final long timeout;
    private final MemoryLock locking;
    private final MemoryBudget sensitiveBudget;
    private final MemoryLockAllowance allowance;
    private final SensitiveAccount temporary;
    private final SensitiveAccount pepper;
    private final SensitiveAccount derivedKey;
    private final long requestedAllowance;
    private final Set<SensitiveTicket> sensitiveTickets = new HashSet<>();
    private MemoryLockResult lastSensitiveFailure = MemoryLockResult.NOT_REQUESTED;

    // Hold the runtime monitor across both checks, reservations, refunds and snapshots.
    private long sensitiveBytes() {
        return temporary.reserved + pepper.reserved + derivedKey.reserved;
    }

    // Retained by the runtime for the weak refund in AllocationCleanup. Never reference the secret.
    private final class SensitiveTicket implements Runnable {
        private final SensitiveAccount account;
        private final long charge;

        SensitiveTicket(SensitiveAccount account, long charge) {
            this.account = account;
            this.charge = charge;
        }

        @Override
        public void run() {
            synchronized (Argon2Runtime.this) {
                if (sensitiveTickets.remove(this)) {
                    account.reserved -= charge;
                    if (terminated) releaseLockLimitsIfIdle();
                }
            }
        }
    }

    private final class SensitiveAccount implements SensitiveRegion.Account {
        private final MemoryLock policy;
        private final MemoryBudget limit;
        private long reserved;
        private long successes;
        private long failures;
        private long globalRejections;
        private long categoryRejections;
        private MemoryLockResult lastFailure = MemoryLockResult.NOT_REQUESTED;

        SensitiveAccount(MemoryLock policy, MemoryBudget limit) {
            this.policy = policy;
            this.limit = limit;
        }

        @Override
        public MemoryLock policy() { return policy; }

        @Override
        public boolean poolsWorkspaces() { return pooling; }

        @Override
        public Runnable reserve(long bytes) {
            synchronized (Argon2Runtime.this) {
                if (terminated) throw new IllegalStateException("Runtime closed");
                if (limit instanceof MemorySize size && bytes > size.toBytes() - reserved) {
                    categoryRejections++;
                    throw Events.failure(new ResourceLimitException(FailureReason.BUDGET_EXCEEDED));
                }
                if (sensitiveBudget instanceof MemorySize globalLimit && bytes > globalLimit.toBytes() - sensitiveBytes()) {
                    globalRejections++;
                    throw Events.failure(new ResourceLimitException(FailureReason.BUDGET_EXCEEDED));
                }
                var ticket = new SensitiveTicket(this, bytes);
                sensitiveTickets.add(ticket);
                reserved += bytes;
                return ticket;
            }
        }

        @Override
        public void recordLockResult(MemoryLockResult result) {
            synchronized (Argon2Runtime.this) {
                if (result.succeeded()) successes++;
                else {
                    failures++;
                    lastFailure = result;
                    lastSensitiveFailure = result;
                }
            }
        }

        SensitiveMemoryStats snapshot() {
            return new SensitiveMemoryStats(MemorySize.ofBytes(reserved), successes, failures,
                    globalRejections, categoryRejections, lastFailure);
        }
    }

    // The long range also bounds accounting when there is no user ceiling.
    // Keep the typed value for reporting and process allowance calculations.
    private static long accountingLimit(MemoryBudget limit) {
        return limit instanceof MemorySize size ? size.toBytes() : Long.MAX_VALUE;
    }

    // Bound each addition by the remaining cap. An explicit cap can cover unbounded
    // categories or a finite sum larger than Long.MAX_VALUE without overflow.
    private long calculateLockAllowance() {
        boolean explicit = allowance instanceof MemorySize;
        long cap = allowance instanceof MemorySize size ? size.toBytes() : Long.MAX_VALUE;
        long workspace = 0;
        if (locking != MemoryLock.OFF) {
            if (workspaceBudget.isUnlimited() && !explicit) throw unboundedAllowance();
            workspace = Math.min(cap, budget);
        }
        long remaining = cap - workspace;
        long ceiling = Math.min(remaining, accountingLimit(sensitiveBudget));
        boolean bounded = explicit || sensitiveBudget instanceof MemorySize globalLimit && globalLimit.toBytes() <= remaining;
        long sum = 0;
        for (var account : new SensitiveAccount[] {temporary, pepper, derivedKey}) {
            if (account.policy == MemoryLock.OFF) continue;
            if (!(account.limit instanceof MemorySize size) || size.toBytes() > ceiling - sum) {
                if (!bounded) throw unboundedAllowance();
                return workspace + ceiling;
            }
            sum += size.toBytes();
        }
        return workspace + sum;
    }

    private static IllegalArgumentException unboundedAllowance() {
        return new IllegalArgumentException(
                "Set a finite memoryLockAllowance when the combined lock request is unlimited or exceeds MemorySize.MAX");
    }

    SensitiveRegion.Account temporaryAccount() { return temporary; }
    SensitiveRegion.Account derivedKeyAccount() { return derivedKey; }

    private final boolean adjustMemoryLockLimits;
    private final LockLimitCoordinator.@Nullable Lease lockLimits;
    /** Only this exact sentinel can bypass report construction and callback scoping. */
    private static final Argon2Listener NO_LISTENER = new Argon2Listener() {};
    private final Argon2Listener listener;
    private final List<Argon2Listener> attached = new ArrayList<>();
    @SuppressWarnings("java:S3077")
    private volatile Argon2Listener observers;
    private final WorkerScheduling scheduling;
    private final WorkerGroups groups;
    private boolean closed;
    private boolean terminated;
    // An A -> B -> A callback chain still reports B while preventing recursion into A.
    private final ScopedValue<Boolean> inCallback = ScopedValue.newInstance();

    private void observe(Runnable callback) {
        if (!inCallback.isBound()) ScopedValue.where(inCallback, true).run(callback);
    }

    // A live runtime owns each refund action. No action refers to its workspace.
    private final Set<Reservation> reservations = new HashSet<>();

    final class Reservation implements Access.Ticket {
        private final long bytes;
        private final long charge;

        Reservation(long bytes, long charge) {
            this.bytes = bytes;
            this.charge = charge;
            synchronized (Argon2Runtime.this) {
                reservations.add(this);
            }
        }

        @Override
        public void run() {
            synchronized (Argon2Runtime.this) {
                if (reservations.remove(this)) {
                    release(bytes, charge);
                    if (terminated) releaseLockLimitsIfIdle();
                }
            }
        }

        /** Construction failed before ownership transferred. The allocator refunds the charge. */
        @Override
        public void cancel() {
            synchronized (Argon2Runtime.this) {
                reservations.remove(this);
            }
        }
    }

    private int active;
    private int pendingAllocations;
    private long workspaceBytes;
    private long chargedBytes;
    private long completed;
    private long failed;
    private long rejected;
    private long admissionFailures;
    private long nanos;

    private Argon2Runtime(Builder b, boolean shared) {
        this(b, shared, DEFAULT_DISPOSAL, Native::scratchArena);
    }

    /** Package-local disposal strategy for deterministic lifecycle tests. */
    Argon2Runtime(Builder b, Consumer<Argon2Workspace> disposal) {
        this(b, false, disposal, null);
    }

    /** Package-local scoped arena provider for allocation and cleanup fault tests. */
    Argon2Runtime(Builder b, Supplier<Arena> arenas) {
        this(b, false, DEFAULT_DISPOSAL, arenas);
    }

    @SuppressWarnings("java:S1181")
    private Argon2Runtime(Builder b, boolean shared, Consumer<Argon2Workspace> disposal,
            @Nullable Supplier<Arena> arenas) {
        workerOverrides = new WorkerOverrides(b.workerThreads, b.maxConcurrentOperations, b.workerScheduling);
        workers = RuntimeDefaults.workers(b.sustained, b.workerThreads);
        concurrency = RuntimeDefaults.slots(b.sustained, b.maxConcurrentOperations, workers);
        capacity = b.maxQueuedOperations;
        locking = b.workspaceMemoryLock;
        workspaceSetting = b.workspaceMemoryBudget;
        workspaceBudget = RuntimeDefaults.workspaceBudget(b.sustained, workspaceSetting, locking);
        budget = accountingLimit(workspaceBudget);
        sensitiveBudget = b.sensitiveMemoryBudget;
        temporary = new SensitiveAccount(b.temporaryMemoryLock, b.temporaryMemoryBudget);
        pepper = new SensitiveAccount(b.pepperMemoryLock, b.pepperMemoryBudget);
        derivedKey = new SensitiveAccount(b.derivedKeyMemoryLock, b.derivedKeyMemoryBudget);
        allowance = b.memoryLockAllowance;
        requestedAllowance = b.adjustMemoryLockLimits ? calculateLockAllowance() : 0;
        timeout = b.admissionTimeout.toNanos();
        if (workers < 1
                || workers > MAX_WORKERS
                || concurrency < 1
                || capacity < 0) throw new IllegalArgumentException("Invalid pool limits");
        cacheSettings = new CacheSettings(b.sustained, b.workspacePooling, b.maxCachedWorkspaces, b.maxCachedMemory);
        pooling = RuntimeDefaults.pooling(b.sustained, b.workspacePooling);
        cacheLimit = b.maxCachedWorkspaces != null ? b.maxCachedWorkspaces
                : RuntimeDefaults.cachedWorkspaces(b.sustained, concurrency);
        maxCachedMemory = RuntimeDefaults.cachedMemory(b.sustained, b.maxCachedMemory, workspaceBudget, locking);
        idleNanos = b.workspaceIdleTimeout.toNanos();
        if (cacheLimit < 1) throw new IllegalArgumentException("Invalid workspace cache limits");
        confinedArenas = !pooling && locking == MemoryLock.OFF ? arenas : null;
        cache = new WorkspaceCache(pooling ? cacheLimit : 0, Math.min(budget, accountingLimit(maxCachedMemory)),
                disposal);
        selections = new Semaphore(concurrency);
        listener = b.listener;
        observers = listener;
        this.shared = shared;
        scheduling = RuntimeDefaults.scheduling(b.sustained, b.workerScheduling);
        groups = new WorkerGroups(scheduling, workers, concurrency);
        adjustMemoryLockLimits = b.adjustMemoryLockLimits;
        try {
            lockLimits = requestedAllowance > 0
                    ? LockLimitCoordinator.request(this, requestedAllowance) : null;
        } catch (RuntimeException | Error failure) {
            CleanupFailures.closeAfterFailure(failure, groups);
            throw failure;
        }
    }

    /**
     * Returns the current shared runtime for this class loader. Closing it is a no-op.
     * The lifecycle owner may retire it with {@link #shutdownShared()}.
     *
     * @return the current shared runtime for this class loader
     */
    public static Argon2Runtime shared() {
        return Shared.get();
    }

    /**
     * Returns the workspace page locking preference.
     *
     * @return the workspace page locking preference
     */
    public MemoryLock workspaceMemoryLock() {
        return locking;
    }

    /** Default aggregate sensitive page allowance when sensitive locking is enabled. */
    public static final MemorySize DEFAULT_SENSITIVE_MEMORY_BUDGET = MemorySize.ofMiB(1);

    /**
     * Returns the policy for temporary password encodings, snapshots and native staging buffers.
     * @return configured page locking preference
     */
    public MemoryLock temporaryMemoryLock() { return temporary.policy; }

    /**
     * Reports reservations and lock attempts for temporary password encodings, snapshots and native staging buffers.
     * @return snapshot for this category, excluding standalone secrets
     */
    public synchronized SensitiveMemoryStats temporaryMemoryStats() { return temporary.snapshot(); }

    /**
     * Returns the policy for runtime-managed pepper copies.
     * @return configured page locking preference
     */
    public MemoryLock pepperMemoryLock() { return pepper.policy; }

    /**
     * Reports reservations and lock attempts for runtime-managed pepper copies.
     * @return snapshot for this category, excluding standalone secrets
     */
    public synchronized SensitiveMemoryStats pepperMemoryStats() { return pepper.snapshot(); }

    /**
     * Returns the policy for native keys returned by deriveSecret.
     * @return configured page locking preference
     */
    public MemoryLock derivedKeyMemoryLock() { return derivedKey.policy; }

    /**
     * Reports reservations and lock attempts for native keys returned by deriveSecret.
     * @return snapshot for this category, excluding standalone secrets
     */
    public synchronized SensitiveMemoryStats derivedKeyMemoryStats() { return derivedKey.snapshot(); }

    /** Returns the page budget for managed secrets and staging.
     * @return one page budget shared by all enabled sensitive categories
     */
    public MemoryBudget sensitiveMemoryBudget() { return sensitiveBudget; }

    /**
     * Returns the independent ceiling for temporary staging, snapshots and native encodings.
     * @return the configured budget, unlimited by default
     */
    public MemoryBudget temporaryMemoryBudget() { return temporary.limit; }

    /**
     * Returns the independent ceiling for runtime-managed pepper copies.
     * @return the configured budget, unlimited by default
     */
    public MemoryBudget pepperMemoryBudget() { return pepper.limit; }

    /**
     * Returns the independent ceiling for native derived secrets.
     * @return the configured budget, unlimited by default
     */
    public MemoryBudget derivedKeyMemoryBudget() { return derivedKey.limit; }

    /**
     * Returns the setting for this runtime's combined workspace and sensitive lock request.
     * This cap does not restrict allocations. See {@link #memoryLockDiagnostics()} for the request.
     * @return the explicit cap or {@link MemorySize#AUTOMATIC}
     */
    public MemoryLockAllowance memoryLockAllowance() { return allowance; }

    /** Reports totals across temporary buffers, pepper copies and derived secrets in one snapshot.
     * @return snapshot of sensitive page charges and cumulative lock outcomes
     */
    public synchronized SensitiveMemoryStats sensitiveMemoryStats() {
        return new SensitiveMemoryStats(MemorySize.ofBytes(sensitiveBytes()),
                temporary.successes + pepper.successes + derivedKey.successes,
                temporary.failures + pepper.failures + derivedKey.failures,
                temporary.globalRejections + pepper.globalRejections + derivedKey.globalRejections,
                temporary.categoryRejections + pepper.categoryRejections + derivedKey.categoryRejections,
                lastSensitiveFailure);
    }

    /**
     * Copies bytes into a caller-owned secret under the {@link #pepperMemoryLock()} policy.
     * @param data nonempty source, still owned by the caller
     * @return secret to close even if this runtime closes first
     * @throws MemoryLockException if required locking fails
     * @throws ResourceLimitException if the sensitive budget is exhausted
     */
    public Secret copySecret(byte[] data) {
        return copySecret(MemorySegment.ofArray(data));
    }

    /**
     * Copies a live segment into independent storage under the {@link #pepperMemoryLock()} policy.
     * @param data nonempty source accessible on this thread
     * @return secret to close even if this runtime closes first
     * @throws MemoryLockException if required locking fails
     * @throws ResourceLimitException if the sensitive budget is exhausted
     */
    public Secret copySecret(MemorySegment data) {
        if (isClosed()) throw new IllegalStateException("Runtime closed");
        return Secret.managed(data, pepper);
    }

    /**
     * Returns the configured limit adjustment setting.
     * @return whether memory lock limit adjustment was requested, even if locking is off
     */
    public boolean adjustMemoryLockLimits() {
        return adjustMemoryLockLimits;
    }

    /**
     * Reports the initial process lock limit request independently of individual page locks.
     * @return the outcome, skipped with locking off or adjustment disabled
     */
    public MemoryLockResult memoryLockAdjustment() {
        return lockLimits == null ? MemoryLockResult.NOT_REQUESTED : lockLimits.result();
    }

    /**
     * Reads the current process limits without allocating a workspace or changing policy.
     * The original request remains available after close and the live limits can change.
     * @return current process bounds or a query error, alongside this runtime's initial request
     * @see #probeMemoryLock(MemoryAmount)
     */
    public MemoryLockDiagnostics memoryLockDiagnostics() {
        return LockLimitCoordinator.inspect(requestedAllowance, memoryLockAdjustment());
    }

    /**
     * Describes the host, verified native bridge and configured workers without probing page locking.
     * Use {@link #isAvailable()} for a load check or {@link #diagnostics()} for native diagnostics.
     *
     * @return an immutable snapshot of this runtime's configuration
     */
    public RuntimeInfo runtimeInfo() {
        return new RuntimeInfo(
                System.getProperty("os.name", "unknown"),
                System.getProperty("os.arch", "unknown"),
                Native.RUST_CRYPTO,
                Native.ABI,
                workers);
    }

    /**
     * Attempts native initialization without allocating a worker pool. Also probes a single page
     * when possible. A successful probe cannot guarantee that larger reservations will be allowed.
     * Failure to allocate the probe page leaves the bridge available and marks locking unavailable.
     *
     * @return platform and loading details, including any failure classification
     */
    public static NativeDiagnostics diagnostics() {
        return NativeProbe.inspect();
    }

    /**
     * Returns the number of native workers.
     *
     * @return number of native workers
     */
    public int workerThreads() {
        return workers;
    }

    /**
     * Returns the strategy for assigning workers to admitted operations.
     *
     * @return the runtime's native worker scheduling mode
     */
    public WorkerScheduling workerScheduling() {
        return scheduling;
    }

    /**
     * Returns the maximum admitted operations.
     *
     * @return maximum admitted operations
     */
    public int maxConcurrentOperations() {
        return concurrency;
    }

    /**
     * Returns the maximum waiting operations.
     *
     * @return maximum waiting operations
     */
    public int maxQueuedOperations() {
        return capacity;
    }

    /**
     * Returns the maximum admission wait.
     *
     * @return maximum admission wait
     */
    public Duration admissionTimeout() {
        return Duration.ofNanos(timeout);
    }

    /**
     * Returns the total workspace ceiling after applying the preset and locking policy.
     * @return the resolved budget for active, reserved and cached workspaces, including padding
     */
    public MemoryBudget workspaceMemoryBudget() { return workspaceBudget; }

    /**
     * Returns the workspace setting before resolving the preset.
     * @return a fixed budget or {@link MemorySize#AUTOMATIC}
     */
    public MemoryBudgetSetting workspaceMemoryBudgetSetting() { return workspaceSetting; }

    /** A detachable runtime observer. Closing it never closes the runtime. */
    @FunctionalInterface
    public interface Registration extends AutoCloseable {
        /** Detaches this observer once. An in-flight notification may still finish. */
        @Override
        void close();
    }

    /**
     * Observes operations from all engines sharing this runtime until detached.
     * Temporary observers are excluded from {@link #listener()} and {@link #toBuilder()}.
     *
     * @param observer additional listener, registered independently on each call
     * @return registration to close when observation ends
     * @throws IllegalStateException if this runtime is closed
     */
    public synchronized Registration addListener(Argon2Listener observer) {
        if (closed) throw new IllegalStateException("Runtime closed");
        var registration = Argon2Listener.combine(observer);
        attached.add(registration);
        refreshObservers();
        return () -> detach(registration);
    }

    private synchronized void detach(Argon2Listener registration) {
        if (attached.remove(registration)) refreshObservers();
    }

    private void refreshObservers() {
        if (attached.isEmpty()) {
            observers = listener;
            return;
        }
        if (listener == NO_LISTENER && attached.size() == 1) {
            observers = attached.getFirst();
            return;
        }
        int offset = listener == NO_LISTENER ? 0 : 1;
        var all = new Argon2Listener[attached.size() + offset];
        if (offset != 0) all[0] = listener;
        for (int i = 0; i < attached.size(); i++) all[i + offset] = attached.get(i);
        observers = Argon2Listener.combine(all);
    }

    /**
     * Returns the configured observation listener.
     *
     * @return configured observation listener
     */
    public Argon2Listener listener() {
        return listener;
    }

    /**
     * Reports whether this pool rejects new work following close.
     *
     * @return whether this pool rejects new work following close
     */
    public synchronized boolean isClosed() {
        return closed;
    }

    /**
     * Tests whether the native backend can be loaded and validated.
     *
     * @return whether native loading and ABI checks succeeded
     */
    public static boolean isAvailable() {
        try {
            Native.get();
            return true;
        } catch (Argon2Exception _) {
            return false;
        }
    }

    /**
     * Returns whether private workspace reuse is enabled.
     *
     * @return whether private workspace reuse is enabled
     */
    public boolean workspacePooling() { return pooling; }

    /**
     * Returns the maximum idle interval since a private workspace was last returned.
     * Expired entries cannot be reused. Physical disposal runs asynchronously.
     *
     * @return idle interval, or zero when automatic expiration is disabled
     */
    public Duration workspaceIdleTimeout() { return Duration.ofNanos(idleNanos); }

    /**
     * Returns the configured maximum idle allocation count.
     *
     * @return configured maximum idle allocation count
     */
    public int maxCachedWorkspaces() { return cacheLimit; }

    /**
     * Returns the resolved idle byte ceiling before applying the overall workspace budget.
     * @return the idle budget, possibly {@link MemorySize#UNLIMITED}
     */
    public MemoryBudget maxCachedMemory() { return maxCachedMemory; }

    /**
     * Returns the cache setting before resolving the preset.
     * @return a fixed budget or {@link MemorySize#AUTOMATIC}
     */
    public MemoryBudgetSetting maxCachedMemorySetting() { return cacheSettings.maxCachedMemory(); }

    /**
     * Returns the current idle memory and cumulative checkout statistics.
     *
     * @return current idle memory and cumulative checkout statistics
     */
    public synchronized WorkspaceCacheStats workspaceCacheStats() { return cache.snapshot(); }

    /**
     * Returns a consistent snapshot.
     *
     * @return a consistent snapshot
     */
    public synchronized Statistics statistics() {
        return new Statistics(
                completed, failed, rejected, admissionFailures, active, queue.size(), MemorySize.ofBytes(workspaceBytes + cache.bytes()),
                MemorySize.ofBytes(chargedBytes + cache.charge()), Duration.ofNanos(nanos));
    }

    /**
     * Computes the exact charge for one owned workspace before constructing a runtime.
     * Includes lane rounding, any page rounding and alignment padding. No native memory
     * is allocated and no attempt is made to lock pages.
     *
     * @param parameters requested algorithm costs
     * @param lock workspace locking policy
     * @return the allocation charge under that policy
     * @see #workspaceCharge(Argon2Parameters)
     */
    public static MemorySize workspaceCharge(Argon2Parameters parameters, MemoryLock lock) {
        return MemorySize.ofBytes(MEMORY_ACCESS.allocationBytes(Access.workspaceBytes(parameters),
                Objects.requireNonNull(lock)));
    }

    /**
     * Includes alignment and rounding for an owned allocation under this runtime's locking policy.
     *
     * @param parameters operation settings
     * @return the exact budget needed for one allocation
     */
    public MemorySize workspaceCharge(Argon2Parameters parameters) {
        return MemorySize.ofBytes(workspaceChargeBytes(Access.workspaceBytes(parameters)));
    }

    /** Returns the owned allocation charge for an already lane-rounded workspace size in bytes. */
    long workspaceChargeBytes(long bytes) {
        return MEMORY_ACCESS.allocationBytes(bytes, locking);
    }

    /**
     * Tries locking and unlocking the actual workspace size after lane rounding.
     * The temporary reservation uses the same admission rules as {@link #allocateWorkspace}.
     *
     * @param parameters workload to simulate
     * @return result of this attempt, including any OS error
     * @throws ResourceLimitException if the reservation exceeds the budget or would bypass a waiter
     * @throws MemoryAllocationException if allocation fails
     * @throws IllegalStateException if this runtime is closed
     * @see #probeMemoryLock(MemoryAmount)
     */
    public MemoryLockResult probeMemoryLock(Argon2Parameters parameters) {
        return probeMemoryLock(parameters.workspaceSize());
    }

    /**
     * Temporarily allocates page-isolated storage and tests a real lock and unlock, even when
     * regular locking is off. The probe charges alignment padding, can evict idle scratch and
     * never alters process lock limits. A successful probe does not guarantee future locks.
     *
     * @param size positive payload size, read once on entry and excluding padding
     * @return first failed OS operation or success, independent of the configured lock policy
     * @throws IllegalArgumentException for zero or a size whose aligned charge overflows
     * @throws ResourceLimitException if the reservation exceeds the budget or would bypass a waiter
     * @throws MemoryAllocationException if allocation fails
     * @throws IllegalStateException if this runtime is closed
     */
    public MemoryLockResult probeMemoryLock(MemoryAmount size) {
        long bytes = size.toBytes();
        if (bytes == 0) throw new IllegalArgumentException("Probe size must be positive");
        long charge = MEMORY_ACCESS.allocationBytes(bytes, MemoryLock.REQUIRED);
        beginReservation(bytes, charge);
        try {
            return NativeProbe.probeMemoryLock(bytes, charge);
        } finally {
            finishReservation(bytes, charge, false);
        }
    }

    /**
     * Reserves scratch memory against this runtime until the returned workspace closes. This
     * operation fails immediately if the budget is exhausted or operations are queued. Allocation and page locking run
     * outside the admission monitor after charging the budget. Failure releases the charge.
     * Close the workspace even after closing the runtime.
     *
     * @param parameters parameters determining the reservation size
     * @return a reusable workspace for this runtime
     * @throws ResourceLimitException if the reservation would exceed the budget or bypass a waiter
     * @throws MemoryAllocationException if the native workspace allocation fails
     * @throws MemoryLockException if required page locking fails
     * @throws IllegalStateException if this runtime is closed
     */
    public Argon2Workspace allocateWorkspace(Argon2Parameters parameters) {
        return allocateWorkspace(parameters, Arena::ofShared);
    }

    /** Admits a reservation before creating its shared arena. The workspace takes ownership on success. */
    Argon2Workspace allocateWorkspace(Argon2Parameters parameters, Supplier<Arena> arenas) {
        long bytes = Access.workspaceBytes(parameters);
        long charge = workspaceChargeBytes(bytes);
        beginReservation(bytes, charge);
        boolean allocated = false;
        try {
            var result = MEMORY_ACCESS.allocate(parameters, locking, this, arenas.get());
            allocated = true;
            return result;
        } finally {
            finishReservation(bytes, charge, allocated);
        }
    }

    private void beginReservation(long bytes, long charge) {
        long start = System.nanoTime();
        FailureReason reason;
        try {
            reason = reserve(bytes, charge);
        } catch (Argon2Exception failure) {
            reportAdmissionError(failure, true, bytes, charge, System.nanoTime() - start, 0);
            throw failure;
        }
        if (reason != null) throw limitFailure(reason, bytes, charge);
    }

    private synchronized void finishReservation(long bytes, long charge, boolean retained) {
        pendingAllocations--;
        if (!retained) release(bytes, charge);
        else if (closed && pendingAllocations == 0) notifyAll();
    }

    /** Counts pending allocations against memory only, leaving execution slots available. */
    @SuppressWarnings("java:S1181")
    private @Nullable FailureReason reserve(long bytes, long charge) {
        WorkspaceCache.@Nullable Eviction victims;
        synchronized (this) {
            if (closed) throw new IllegalStateException("Runtime closed");
            if (charge > budget - chargedBytes) return FailureReason.BUDGET_EXCEEDED;
            if (!queue.isEmpty()) return FailureReason.RESERVATION_BLOCKED_BY_QUEUE;
            victims = chargeIncoming(bytes, charge);
            pendingAllocations++;
        }
        if (victims != null) {
            try {
                disposeDetached(victims);
            } catch (RuntimeException | Error failure) {
                finishReservation(bytes, charge, false);
                throw failure;
            }
        }
        return null;
    }

    /** Reserves the larger of the retiring and replacement allocations under the admission monitor. */
    private WorkspaceCache.@Nullable Eviction chargeIncoming(long bytes, long allocationBytes) {
        var victims = cache.detach(budget - chargedBytes - allocationBytes, bytes, allocationBytes, false);
        charge(bytes, allocationBytes);
        if (victims != null) charge(victims.bytes(), victims.charge());
        return victims;
    }

    /**
     * Adds a reservation or transfers detached cache storage to the live counters.
     * The caller holds the admission monitor until the transition is complete.
     * @param bytes usable workspace bytes
     * @param allocationBytes allocation charge including alignment overhead
     */
    private void charge(long bytes, long allocationBytes) {
        workspaceBytes += bytes;
        chargedBytes += allocationBytes;
    }

    /** The owning operation or reservation remains pending throughout this synchronous release. */
    private void disposeDetached(WorkspaceCache.Eviction victims) {
        try {
            victims.disposeAll();
        } finally {
            release(victims.bytes(), victims.charge());
        }
    }

    void checkBudget(long bytes, long charge, boolean recordRejection) {
        if (charge > budget) {
            if (recordRejection) throw limitFailure(FailureReason.BUDGET_EXCEEDED, bytes, charge);
            throw new ResourceLimitException(FailureReason.BUDGET_EXCEEDED);
        }
    }

    private ResourceLimitException limitFailure(FailureReason reason, long bytes, long charge) {
        var error = new ResourceLimitException(reason);
        reportAdmissionError(error, false, bytes, charge, 0, 0);
        return error;
    }

    /** Publish operational errors separately from capacity and queue refusals. */
    @SuppressWarnings("ThrowableNotThrown")
    private void reportAdmissionError(Argon2Exception failure, boolean reservation, long bytes, long charge,
            long elapsed, long queued) {
        boolean refusal = failure.stage() == FailureStage.ADMIT;
        synchronized (this) {
            if (refusal) rejected++;
            else admissionFailures++;
        }
        // Operational failures already have a JFR event from the originating operation.
        if (refusal) Events.rejection(failure.reason(), bytes, charge, elapsed, queued);
        var target = observers;
        if (target == NO_LISTENER) return;
        try {
            observe(() -> {
                var size = MemorySize.ofBytes(bytes);
                var charged = MemorySize.ofBytes(charge);
                var admissionTime = Duration.ofNanos(elapsed);
                var queueTime = Duration.ofNanos(queued);
                if (refusal) {
                    target.onRejected(new RejectionReport(failure.reason(), size, charged, admissionTime, queueTime));
                } else {
                    target.onAdmissionFailure(new AdmissionFailureReport(failure.stage(), failure.reason(),
                            reservation, size, charged, admissionTime, queueTime));
                }
            });
        } catch (RuntimeException observer) {
            CleanupFailures.combine(failure, observer);
        }
    }

    /**
     * Reserves aligned block storage for low-level fills on this runtime. The reservation is
     * released when the caller closes the blocks. During a fill it counts only once.
     *
     * @param parameters block count and memory settings
     * @return caller-owned block storage subject to this runtime's lock policy and budget
     * @throws ResourceLimitException if the budget would be exceeded or work is queued
     * @throws MemoryAllocationException if the native block allocation fails
     * @throws MemoryLockException if required page locking fails
     * @throws IllegalStateException if the runtime has closed
     */
    public Argon2Blocks allocateBlocks(Argon2Parameters parameters) {
        return MEMORY_ACCESS.blocks(allocateWorkspace(parameters));
    }

    synchronized void release(long bytes, long charge) {
        workspaceBytes -= bytes;
        chargedBytes -= charge;
        signalEligible();
        if (closed) notifyAll();
    }

    private static void checkInterrupted() {
        if (Thread.currentThread().isInterrupted())
            throw new ResourceLimitException(FailureReason.INTERRUPTED);
    }

    /** One private signal per waiting caller. No credential or operation references. */
    private static final class Waiter {
        final Semaphore ready = new Semaphore(0);
        long charge;
        @Nullable Waiter next;
    }

    private static final int MAX_IDLE_WAITERS = 4;
    private @Nullable Waiter idleWaiter;
    private int idleWaiterCount;

    /** Removes one detached node under the admission monitor. */
    private Waiter acquireWaiter(long charge) {
        var waiter = idleWaiter;
        if (waiter == null) waiter = new Waiter();
        else {
            idleWaiter = waiter.next;
            waiter.next = null;
            idleWaiterCount--;
        }
        waiter.charge = charge;
        return waiter;
    }

    /** Only the successful caller recycles its node after leaving the wait and unlinking it. */
    private void recycleWaiter(Waiter waiter) {
        if (idleWaiterCount >= MAX_IDLE_WAITERS) return;
        // Admission can win before tryAcquire consumes the notification.
        waiter.ready.drainPermits();
        waiter.charge = 0;
        waiter.next = idleWaiter;
        idleWaiter = waiter;
        idleWaiterCount++;
    }

    private boolean fits(long charge) {
        return active < concurrency && charge <= budget - chargedBytes;
    }

    /** Under the admission monitor, skip a memory-blocked head only for a zero-charge lease. */
    private @Nullable Waiter eligibleWaiter() {
        var first = queue.peekFirst();
        if (first == null || active >= concurrency) return null;
        if (fits(first.charge)) return first;
        for (var candidate : queue)
            if (candidate.charge == 0) return candidate;
        return null;
    }

    private void signalEligible() {
        var next = eligibleWaiter();
        if (next != null && next.ready.availablePermits() == 0) next.ready.release();
    }

    @SuppressWarnings({"ResultOfMethodCallIgnored", "java:S899"})
    private MemorySegment enter(long bytes, long charge, long start, Execution call) {
        Waiter waiter;
        int depth;
        long queuedAt;
        synchronized (this) {
            if (closed) throw new IllegalStateException("Runtime closed");
            checkInterrupted();
            if (charge > budget) throw new ResourceLimitException(FailureReason.BUDGET_EXCEEDED);
            if (fits(charge) && (queue.isEmpty() || (charge == 0 && eligibleWaiter() == null))) {
                return admit(bytes, charge, call);
            }
            if (queue.size() >= capacity) throw new ResourceLimitException(FailureReason.QUEUE_FULL);
            waiter = acquireWaiter(charge);
            queuedAt = System.nanoTime();
            queue.addLast(waiter);
            depth = queue.size();
        }
        boolean selected = false;
        boolean admitted = false;
        Events.@Nullable Timer event = null;
        try {
            event = Events.queueWait(depth);
            while (true) {
                long remaining;
                synchronized (this) {
                    if (closed) throw new IllegalStateException("Runtime closed");
                    checkInterrupted();
                    remaining = timeout - (System.nanoTime() - start);
                    if (remaining <= 0) throw new AdmissionTimeoutException();
                    if (eligibleWaiter() == waiter) {
                        selected = true;
                        call.queued = System.nanoTime() - queuedAt;
                        var handle = admit(bytes, charge, call);
                        queue.remove(waiter);
                        signalEligible();
                        admitted = true;
                        recycleWaiter(waiter);
                        return handle;
                    }
                }
                waiter.ready.tryAcquire(remaining, TimeUnit.NANOSECONDS);
            }
        } catch (InterruptedException _) {
            Thread.currentThread().interrupt();
            throw new ResourceLimitException(FailureReason.INTERRUPTED);
        } finally {
            if (!admitted) synchronized (this) {
                if (!selected) call.queued = System.nanoTime() - queuedAt;
                queue.remove(waiter);
                signalEligible();
            }
            if (event != null) event.finish(admitted);
        }
    }

    private MemorySegment admit(long bytes, long charge, Execution call) {
        var match = call.internal && pooling ? cache.claim(bytes, idleNanos) : null;
        call.storage = match;
        call.checkedOut = match != null;
        if (charge != 0) call.victims = chargeIncoming(bytes, charge);
        active++;
        if (cacheCandidate(call, charge)) cacheCandidates++;
        return groups.acquire();
    }

    /** Admission and release use the same immutable limits and original charge. */
    private boolean cacheCandidate(Execution call, long charge) {
        return pooling && idleNanos != 0 && call.internal && cache.fits(charge);
    }

    /** Covers ordinary completion and rollback before execution, under the runtime monitor. */
    private void finishAdmission(Execution call, long charge) {
        active--;
        if (cacheCandidate(call, charge)) {
            cacheCandidates--;
            if (awaitingReturn && (cacheCandidates == 0 || cache.charge() != 0)) {
                awaitingReturn = false;
                if (expiry != null) expiry.signal();
            }
        }
    }

    /** Per-call timing and any private workspace, allocated lazily after key lookup. */
    final class Execution implements Access.Operation {
        private final boolean internal;
        private long queued;
        private Events.@Nullable Timer event;
        /** Either a reusable workspace or a confined arena. An admission never owns both. */
        private @Nullable AutoCloseable storage;
        private boolean checkedOut;
        private WorkspaceCache.@Nullable Eviction victims;
        private @Nullable MemorySegment output;
        private byte @Nullable [] arrayOutput;
        private boolean scratchUsed;
        private boolean scratchErased;

        /** Tracks an array through the same final cleanup as a segment destination. */
        @Override
        public void produced(byte[] destination) {
            arrayOutput = destination;
        }

        /** Keep the short-array allocation local to the existing packed call. */
        @Override
        public @Nullable Supplier<Arena> claimConfinedScratch() {
            if (!internal || confinedArenas == null) return null;
            requireUnusedScratch();
            scratchUsed = true;
            return confinedArenas;
        }

        /** Own the arena even on allocation failure so release timing and late failure handling stay uniform. */
        @Override
        public @Nullable MemorySegment confinedScratch(long size, long charge, long stagingBytes) {
            if (!internal || confinedArenas == null) return null;
            requireUnusedScratch();
            var arena = confinedArenas.get();
            storage = arena;
            long allocationBytes = Math.addExact(size, stagingBytes);
            var memory = Buffers.allocate(arena, allocationBytes, Argon2Blocks.BLOCK_ALIGNMENT);
            scratchUsed = true;
            Events.workspace(Events.Action.ALLOCATE, size, charge, MemoryLock.OFF, false);
            return memory;
        }

        private void requireUnusedScratch() {
            if (!internal || scratchUsed || storage instanceof Arena)
                throw new IllegalStateException("Scratch already consumed");
        }

        /** Returns reusable storage only, excluding private arenas from cache and workspace reporting. */
        private @Nullable Argon2Workspace workspace() {
            return storage instanceof Argon2Workspace space ? space : null;
        }

        /** Erases a completed result if any subsequent cleanup failed. */
        private void eraseOutput() {
            if (arrayOutput != null) PasswordBuffers.wipe(arrayOutput);
            if (output != null) PasswordBuffers.wipe(output);
        }

        /** Keep a completed output reachable through final disposal so failure can erase it. */
        @Override
        public void produced(MemorySegment destination) {
            output = destination;
        }

        private Execution(boolean internal) {
            this.internal = internal;
        }

        /** Start timing only when computation begins, after any successful key lookup. */
        @Override
        public void begin(Argon2Parameters parameters, boolean fill, long charge) {
            event = Events.operation(parameters, fill, charge);
        }

        @Override
        public void derive(Argon2Parameters p, Consumer<MemorySegment> operation) {
            requireUnusedScratch();
            scratchUsed = true;
            var space = workspace();
            if (space != null) MEMORY_ACCESS.event(space, Events.Action.HIT);
            else storage = space = Argon2Workspace.allocate(p, locking);
            if (space.size().toBytes() != Access.workspaceBytes(p)) throw new IllegalStateException("Inexact private scratch");
            MEMORY_ACCESS.use(space, operation);
            // Only an ordinary full-size al_run success establishes native erasure.
            scratchErased = true;
        }

        /** Disposes dirty or ineligible scratch outside the monitor and returns any reusable checkout. */
        @Nullable Argon2Workspace finish(long bytes, long charge) {
            if (storage instanceof Arena arena) {
                // Native success wipes the workspace. The low-level caller wipes staging and failed writes.
                try {
                    arena.close();
                } finally {
                    if (scratchUsed) Events.workspace(Events.Action.RELEASE, bytes, charge, MemoryLock.OFF, false);
                }
                return null;
            }
            var owned = workspace();
            if (owned == null) return null;
            if (scratchUsed && !scratchErased) {
                owned.close();
                return null;
            }
            if (!cache.fits(owned.allocationSize().toBytes())) {
                cache.dispose(owned);
                return null;
            }
            if (!scratchUsed) MEMORY_ACCESS.event(owned, Events.Action.UNUSED);
            return owned;
        }
    }

    /** Bound metadata-only key selections independently of admitted secret opens. */
    <T> T selectKey(boolean live, Supplier<T> selection) {
        if (!selections.tryAcquire()) {
            var reason = FailureReason.KEY_SELECTION_CAPACITY_EXCEEDED;
            if (live) throw limitFailure(reason, 0, 0);
            throw new ResourceLimitException(reason);
        }
        try {
            return selection.get();
        } finally {
            selections.release();
        }
    }

    /** Prevent a key provider from waiting on its own admitted operation during shutdown. */
    <T> T openKey(Supplier<T> lookup) {
        return ScopedValue.where(opening, true).call(lookup::get);
    }

    void execute(long bytes, Consumer<MemorySegment> action) {
        execute(bytes, bytes, false, (pool, _, _) -> {
            action.accept(pool);
            return Boolean.TRUE;
        });
    }

    @SuppressWarnings({"java:S1141", "java:S1181"})
    <T> T execute(long bytes, long charge, boolean internal,
            Access.AdmittedAction<T> action) {
        long start = System.nanoTime();
        var call = new Execution(internal);
        MemorySegment pool;
        try {
            pool = enter(bytes, charge, start, call);
            if (call.victims != null) {
                try {
                    disposeDetached(call.victims);
                    call.victims = null;
                } catch (RuntimeException | Error failure) {
                    synchronized (this) {
                        groups.release(pool);
                        finishAdmission(call, charge);
                        release(bytes, charge);
                    }
                    throw failure;
                }
            }
        } catch (Argon2Exception failure) {
            reportAdmissionError(failure, false, bytes, charge, System.nanoTime() - start, call.queued);
            throw failure;
        }
        long began = System.nanoTime();
        Throwable primary = null;
        try {
            return action.apply(pool, call, charge);
        } catch (RuntimeException | Error problem) {
            primary = problem;
            throw problem;
        } finally {
            complete(bytes, charge, pool, call, began - start, began, primary);
        }
    }

    /**
     * Transfers reusable scratch and releases the admission in one critical section.
     * Keep the full charge through any disposal outside the monitor. After one eviction
     * batch, a competing return wins the slot and the displaced checkout is discarded.
     */
    @SuppressWarnings("java:S1181")
    private @Nullable Throwable releaseExecution(long bytes, long charge, MemorySegment pool,
            Execution call, long spent, @Nullable Throwable failure) {
        Argon2Workspace owned = null;
        try {
            owned = call.finish(bytes, charge);
        } catch (RuntimeException | Error cleanup) {
            failure = CleanupFailures.combine(failure, cleanup);
        }
        boolean evicted = false;
        while (true) {
            WorkspaceCache.@Nullable Eviction batch = null;
            synchronized (this) {
                if (owned != null && !closed) {
                    try {
                        if (!evicted) batch = cache.makeRoom(owned);
                        if (batch != null) charge(batch.bytes(), batch.charge());
                        else {
                            if (idleNanos != 0 && expiry == null) {
                                var timer = new WorkspaceExpiry(this, Argon2Runtime::expireIdle);
                                timer.start();
                                expiry = timer;
                            }
                            if (cache.offer(owned, idleNanos)) owned = null;
                        }
                    } catch (RuntimeException | Error cleanup) {
                        failure = CleanupFailures.combine(failure, cleanup);
                    }
                }
                if (owned == null) {
                    groups.release(pool);
                    Reference.reachabilityFence(groups);
                    finishAdmission(call, charge);
                    release(charge == 0 ? 0 : bytes, charge);
                    if (pooling && call.internal) cache.recordAdmission(call.checkedOut, call.scratchUsed);
                    nanos += spent;
                    if (failure == null) completed++;
                    else failed++;
                    return failure;
                }
            }
            if (batch != null) {
                try {
                    disposeDetached(batch);
                    evicted = true;
                    continue;
                } catch (RuntimeException | Error cleanup) {
                    failure = CleanupFailures.combine(failure, cleanup);
                }
            }
            failure = cache.disposeCollectingFailure(owned, failure);
            owned = null;
        }
    }

    /** Release every admission once and report the final outcome outside the monitor. */
    @SuppressWarnings({"ThrowableNotThrown", "resource", "java:S1181"})
    private void complete(long bytes, long charge, MemorySegment pool, Execution call,
            long admission, long began, @Nullable Throwable primary) {
        long releasing = System.nanoTime();
        long spent = releasing - began;
        Throwable failure = releaseExecution(bytes, charge, pool, call, spent, primary);
        if (failure != null) {
            try {
                call.eraseOutput();
            } catch (RuntimeException | Error cleanup) {
                CleanupFailures.combine(failure, cleanup);
            }
        }
        var target = observers;
        long released = target == NO_LISTENER ? 0 : System.nanoTime() - releasing;
        boolean success = failure == null;
        if (call.event != null) call.event.finish(success);
        if (target != NO_LISTENER) {
            try {
                // Only the immutable sizes escape. Owned scratch may already be closed or in use again.
                var space = call.workspace();
                var logical = space == null ? MemorySize.ofBytes(bytes) : space.size();
                var charged = space == null ? MemorySize.ofBytes(charge) : space.allocationSize();
                observe(() -> target.onCompleted(new OperationReport(success, logical, charged,
                        Duration.ofNanos(admission), Duration.ofNanos(call.queued),
                        Duration.ofNanos(spent), Duration.ofNanos(released))));
            } catch (RuntimeException _) {
                /* Observers cannot change completed results. */
            }
        }
        if (primary == null) CleanupFailures.rethrow(failure);
    }

    /**
     * Rejects new work and waits for admitted calls and pending allocations before dropping
     * native workers. Completed reservations remain caller-owned until explicitly closed.
     * Waits for detached idle storage and reports any deferred expiration cleanup failure.
     * An opt-in lock allowance is released after shutdown and the last reservation.
     * Closing the shared runtime has no effect.
     * @throws MemoryLockException if the OS refuses to restore owned limits
     */
    @Override
    public void close() {
        if (!shared) shutdown();
    }

    /**
     * Retire due entries in return order. Charge detached memory until disposal
     * completes, just as for pressure eviction. Never hold the monitor during cleanup.
     *
     * @return nanoseconds until the next deadline, {@link WorkspaceExpiry#WAIT_FOR_RETURN}
     *         for an empty cache with eligible admissions, or zero to stop
     */
    @SuppressWarnings("java:S1181")
    long expireIdle() {
        while (true) {
            Argon2Workspace space;
            synchronized (this) {
                if (closed) return 0;
                long remaining = cache.remaining(idleNanos);
                // Decide and arm under the same monitor used to return workspaces and roll back admissions.
                awaitingReturn = remaining < 0 && cacheCandidates != 0;
                if (awaitingReturn) return WorkspaceExpiry.WAIT_FOR_RETURN;
                if (remaining < 0) {
                    expiry = null;
                    return 0;
                }
                if (remaining > 0) return remaining;
                space = cache.expireFirst();
                charge(space.size().toBytes(), space.allocationSize().toBytes());
                expiring = true;
            }
            try {
                cache.dispose(space);
            } catch (RuntimeException | Error failure) {
                // Report the first asynchronous cleanup failure to the lifecycle owner on close.
                synchronized (this) {
                    if (expiryFailure == null) expiryFailure = failure;
                }
            } finally {
                synchronized (this) {
                    expiring = false;
                    release(space.size().toBytes(), space.allocationSize().toBytes());
                }
            }
        }
    }

    /** Caller-owned reservations can outlive their runtime and keep their allowance until disposal. */
    private void releaseLockLimitsIfIdle() {
        if (lockLimits != null && reservations.isEmpty() && sensitiveTickets.isEmpty()) lockLimits.close();
    }

    @SuppressWarnings({"java:S1181", "java:S2142"})
    private void shutdown() {
        synchronized (this) {
            if (terminated) return;
            if (opening.isBound()) throw new IllegalStateException("Cannot close runtime during key lookup");
            boolean owner = !closed;
            closed = true;
            if (expiry != null) {
                awaitingReturn = false;
                expiry.cancel();
                expiry = null;
            }
            for (var waiter : queue) waiter.ready.release();
            notifyAll();
            boolean interrupted = false;
            while (owner ? active != 0 || pendingAllocations != 0 || expiring : !terminated) {
                try {
                    wait();
                } catch (InterruptedException _) {
                    interrupted = true;
                }
            }
            if (interrupted) Thread.currentThread().interrupt();
            if (!owner) return;
        }
        Throwable failure = null;
        try (groups) {
            drainCache();
        } catch (RuntimeException | Error error) {
            failure = error;
        } finally {
            synchronized (this) {
                terminated = true;
                notifyAll();
                try {
                    releaseLockLimitsIfIdle();
                } catch (RuntimeException | Error cleanup) {
                    failure = CleanupFailures.combine(failure, cleanup);
                }
            }
        }
        CleanupFailures.rethrow(failure);
    }

    /** Keeps each retiring allocation visible to statistics until its disposal finishes. */
    @SuppressWarnings("resource")
    private void drainCache() {
        Throwable failure = expiryFailure;
        expiryFailure = null;
        while (true) {
            Argon2Workspace space;
            synchronized (this) {
                var next = cache.takeLast();
                if (next == null) break;
                space = next;
                charge(space.size().toBytes(), space.allocationSize().toBytes());
            }
            try {
                failure = cache.disposeCollectingFailure(space, failure);
            } finally {
                release(space.size().toBytes(), space.allocationSize().toBytes());
            }
        }
        CleanupFailures.rethrow(failure);
    }

    /**
     * Starts a new configuration.
     *
     * @return a new configurable builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Copies configuration and listener into a builder for an independent, caller-owned runtime.
     * Automatic worker and cache settings remain automatic. Explicit overrides are preserved.
     * The original pool, reservations, counters and lifecycle state remain separate.
     *
     * @return a new builder with the current settings
     */
    public Builder toBuilder() {
        var copy = builder().maxQueuedOperations(capacity)
                .admissionTimeout(admissionTimeout()).workspaceMemoryLock(locking).listener(listener)
                .workspaceIdleTimeout(workspaceIdleTimeout());
        copy.temporaryMemoryLock = temporary.policy;
        copy.pepperMemoryLock = pepper.policy;
        copy.derivedKeyMemoryLock = derivedKey.policy;
        copy.temporaryMemoryBudget = temporary.limit;
        copy.pepperMemoryBudget = pepper.limit;
        copy.derivedKeyMemoryBudget = derivedKey.limit;
        copy.sensitiveMemoryBudget = sensitiveBudget;
        copy.memoryLockAllowance = allowance;
        copy.adjustMemoryLockLimits = adjustMemoryLockLimits;
        copy.workerThreads = workerOverrides.threads();
        copy.maxConcurrentOperations = workerOverrides.slots();
        copy.workerScheduling = workerOverrides.mode();
        copy.workspaceMemoryBudget = workspaceSetting;
        copy.sustained = cacheSettings.sustained();
        copy.workspacePooling = cacheSettings.enabled();
        copy.maxCachedWorkspaces = cacheSettings.count();
        copy.maxCachedMemory = cacheSettings.maxCachedMemory();
        return copy;
    }

    /**
     * Chooses equally sized isolated groups for sustained load. Multiples of four
     * starting at eight use four slots. Other even counts use two. Odd counts
     * use one per worker. Explicitly cap concurrency for large custom pools.
     * Admission always enforces the configured memory budget.
     *
     * @param workers number of native threads
     * @return suggested admission slots
     * @throws IllegalArgumentException when the worker count is outside the supported range
     */
    public static int sustainedLoadSlots(int workers) {
        if (workers < 1 || workers > MAX_WORKERS) throw new IllegalArgumentException("Invalid worker count");
        if (workers >= 8 && workers % 4 == 0) return 4;
        return workers % 2 == 0 ? 2 : workers;
    }

    /** Mutable configuration for Argon2Runtime. */
    public static final class Builder {
        private Builder() {}

        private static Duration checkTimeout(Duration value, String setting) {
            if (value.isNegative() || value.compareTo(MAX_TIMEOUT) > 0)
                throw new IllegalArgumentException(setting + " must be between 0 and " + Long.MAX_VALUE + " nanoseconds");
            return value;
        }

        /**
         * Preserves each setting's permitted automatic or unlimited choices.
         * @param <T> immutable setting type accepted by the caller
         * @param value proposed budget or allowance
         * @param setting option name for validation errors
         * @return the original value
         * @throws IllegalArgumentException if a finite size is zero
         */
        private static <T extends MemoryBudgetSetting> T checkBudget(T value, String setting) {
            Objects.requireNonNull(value);
            if (value instanceof MemorySize size && size.isZero())
                throw new IllegalArgumentException(setting + " must be positive");
            return value;
        }

        private boolean sustained;
        private @Nullable Boolean workspacePooling;
        private @Nullable Integer maxCachedWorkspaces;
        private MemoryBudgetSetting maxCachedMemory = MemorySize.AUTOMATIC;
        private Duration workspaceIdleTimeout = DEFAULT_WORKSPACE_IDLE_TIMEOUT;

        /**
         * Sets the idle interval for each erased private workspace. The default is 60 seconds.
         * An empty cache waits without polling while an operation can return reusable storage.
         * Zero disables only timed expiration. This setting does not enable pooling.
         *
         * @param value duration from zero through {@link Long#MAX_VALUE} nanoseconds
         * @return this builder
         * @throws IllegalArgumentException for a negative or unrepresentable duration
         */
        public Builder workspaceIdleTimeout(Duration value) {
            workspaceIdleTimeout = checkTimeout(value, "workspaceIdleTimeout");
            return this;
        }

        /**
         * Overrides reuse of erased private workspaces, enabled by default only for sustained load.
         * @param value whether to retain idle scratch allocations
         * @return this builder
         */
        public Builder workspacePooling(boolean value) {
            workspacePooling = value;
            return this;
        }

        /**
         * Restores the pooling default without changing cache limits or expiration.
         *
         * @param value {@link Automatic#AUTOMATIC}
         * @return this builder
         */
        public Builder workspacePooling(Automatic value) {
            Objects.requireNonNull(value);
            workspacePooling = null;
            return this;
        }

        /**
         * Overrides the idle count. Sustained load defaults to the final admission slot count.
         * @param value positive allocation count
         * @return this builder
         */
        public Builder maxCachedWorkspaces(int value) {
            maxCachedWorkspaces = value;
            return this;
        }

        /**
         * Restores the preset idle entry count without changing the idle byte ceiling.
         *
         * @param value {@link Automatic#AUTOMATIC}
         * @return this builder
         */
        public Builder maxCachedWorkspaces(Automatic value) {
            Objects.requireNonNull(value);
            maxCachedWorkspaces = null;
            return this;
        }

        /**
         * Limits the idle charge within the total budget. Sustained load follows the budget by default.
         *
         * @param value positive size, {@link MemorySize#UNLIMITED}, or {@link MemorySize#AUTOMATIC}
         * @return this builder
         * @throws IllegalArgumentException if zero
         */
        public Builder maxCachedMemory(MemoryBudgetSetting value) {
            maxCachedMemory = checkBudget(value, "maxCachedMemory");
            return this;
        }

        private @Nullable WorkerScheduling workerScheduling;
        private @Nullable Integer workerThreads;
        private @Nullable Integer maxConcurrentOperations;
        private MemoryBudgetSetting workspaceMemoryBudget = MemorySize.AUTOMATIC;
        private int maxQueuedOperations = DEFAULT_QUEUE_CAPACITY;
        private Duration admissionTimeout = Duration.ofMillis(DEFAULT_TIMEOUT_MILLIS);
        private MemoryLock workspaceMemoryLock = MemoryLock.OFF;
        private MemoryLock temporaryMemoryLock = MemoryLock.OFF;
        private MemoryLock pepperMemoryLock = MemoryLock.OFF;
        private MemoryLock derivedKeyMemoryLock = MemoryLock.OFF;
        private MemoryBudget sensitiveMemoryBudget = DEFAULT_SENSITIVE_MEMORY_BUDGET;
        private MemoryBudget temporaryMemoryBudget = MemorySize.UNLIMITED;
        private MemoryBudget pepperMemoryBudget = MemorySize.UNLIMITED;
        private MemoryBudget derivedKeyMemoryBudget = MemorySize.UNLIMITED;
        private MemoryLockAllowance memoryLockAllowance = MemorySize.AUTOMATIC;
        private boolean adjustMemoryLockLimits;
        private Argon2Listener listener = NO_LISTENER;

        /**
         * Selects isolated scheduling and {@link Argon2Runtime#sustainedLoadSlots(int)}
         * for the explicit worker count or {@link Argon2Runtime#sustainedLoadWorkerThreads()}.
         * Automatic slots follow the final worker count at build time. Explicit workers,
         * scheduling and concurrency take precedence in either order. Isolated groups
         * must divide the worker count evenly.
         * Enables private workspace reuse with one cache slot per final admission slot.
         * The {@link Argon2Runtime#sustainedLoadWorkspaceMemoryBudget(MemoryLock) automatic budget}
         * covers exactly four aligned default workspaces. Explicit memory, pooling and cache
         * settings take precedence in either order.
         *
         * @return this builder
         */
        public Builder sustainedLoad() {
            return sustainedLoad(true);
        }

        /**
         * Selects the defaults for all automatic settings, including on a builder
         * returned by {@link Argon2Runtime#toBuilder()}. Explicit overrides survive
         * preset changes. The last preset selection wins.
         *
         * @param enabled true for {@link #sustainedLoad()} defaults, false for ordinary defaults
         * @return this builder
         */
        public Builder sustainedLoad(boolean enabled) {
            sustained = enabled;
            return this;
        }

        /**
         * Selects how admitted operations use native workers. With {@link WorkerScheduling#ISOLATED},
         * the worker count must divide evenly among the admission slots at build time.
         * Each slot keeps its own nonempty group even when the shared workspace budget
         * limits how many operations can run together.
         *
         * @param value scheduling mode, shared by default
         * @return this builder
         */
        public Builder workerScheduling(WorkerScheduling value) {
            workerScheduling = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Restores shared scheduling ordinarily or isolated scheduling under sustained load.
         *
         * @param value {@link Automatic#AUTOMATIC}
         * @return this builder
         */
        public Builder workerScheduling(Automatic value) {
            Objects.requireNonNull(value);
            workerScheduling = null;
            return this;
        }

        /**
         * Sets the total Rayon worker count.
         *
         * @param value worker threads setting
         * @return this builder
         */
        public Builder workerThreads(int value) {
            workerThreads = value;
            return this;
        }

        /**
         * Restores worker sizing for the final preset. Automatic concurrency follows the worker count.
         *
         * @param value {@link Automatic#AUTOMATIC}
         * @return this builder
         */
        public Builder workerThreads(Automatic value) {
            Objects.requireNonNull(value);
            workerThreads = null;
            return this;
        }

        /**
         * Limits simultaneous requests.
         *
         * @param value max concurrent operations setting
         * @return this builder
         */
        public Builder maxConcurrentOperations(int value) {
            maxConcurrentOperations = value;
            return this;
        }

        /**
         * Restores the ordinary slot count or derives sustained-load slots from the final worker count.
         *
         * @param value {@link Automatic#AUTOMATIC}
         * @return this builder
         */
        public Builder maxConcurrentOperations(Automatic value) {
            Objects.requireNonNull(value);
            maxConcurrentOperations = null;
            return this;
        }

        /**
         * Limits total charged workspace memory, including padding and idle allocations.
         *
         * @param value positive size, {@link MemorySize#UNLIMITED}, or {@link MemorySize#AUTOMATIC}
         * @return this builder
         * @throws IllegalArgumentException if zero
         */
        public Builder workspaceMemoryBudget(MemoryBudgetSetting value) {
            workspaceMemoryBudget = checkBudget(value, "workspaceMemoryBudget");
            return this;
        }

        /**
         * Limits queued calls. Only operations using existing reservations can pass a memory-blocked head.
         *
         * @param value max queued operations setting
         * @return this builder
         */
        public Builder maxQueuedOperations(int value) {
            maxQueuedOperations = value;
            return this;
        }

        /**
         * Sets the maximum admission wait. A queued operation must reacquire the
         * admission monitor before its deadline, even if capacity has become available.
         * Zero allows immediate admission only. An interrupt observed while waiting rejects
         * the request with {@link FailureReason#INTERRUPTED} and preserves the interrupt flag.
         * The deadline and admission checks do not cancel a running native operation.
         *
         * @param value duration from zero through {@link Long#MAX_VALUE} nanoseconds
         * @return this builder
         * @throws IllegalArgumentException for a negative or unrepresentable duration
         */
        public Builder admissionTimeout(Duration value) {
            admissionTimeout = checkTimeout(value, "admissionTimeout");
            return this;
        }

        /**
         * Controls locking of temporary password encodings, snapshots and native staging buffers.
         * Caller-owned inputs and output destinations remain under caller control.
         * @param value independent page locking preference, initially off
         * @return this builder
         */
        public Builder temporaryMemoryLock(MemoryLock value) {
            temporaryMemoryLock = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Controls locking of runtime-managed pepper copies.
         * Required mode also rejects unlocked fixed and rotating peppers.
         * @param value independent page locking preference, initially off
         * @return this builder
         */
        public Builder pepperMemoryLock(MemoryLock value) {
            pepperMemoryLock = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Controls locking of native keys returned by deriveSecret.
         * Heap keys and caller-supplied output buffers retain their original ownership.
         * @param value independent page locking preference, initially off
         * @return this builder
         */
        public Builder derivedKeyMemoryLock(MemoryLock value) {
            derivedKeyMemoryLock = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Bounds the combined page charge of enabled sensitive categories, including best-effort fallbacks.
         *
         * @param value positive ceiling or {@link MemorySize#UNLIMITED} to remove this ceiling
         * @return this builder
         * @throws IllegalArgumentException if zero
         */
        public Builder sensitiveMemoryBudget(MemoryBudget value) {
            sensitiveMemoryBudget = checkBudget(value, "sensitiveMemoryBudget");
            return this;
        }

        /**
         * Bounds the live page charge for temporary staging, snapshots and native encodings within the shared budget.
         *
         * @param value positive ceiling or {@link MemorySize#UNLIMITED} to remove this ceiling
         * @return this builder
         * @throws IllegalArgumentException if zero
         */
        public Builder temporaryMemoryBudget(MemoryBudget value) {
            temporaryMemoryBudget = checkBudget(value, "temporaryMemoryBudget");
            return this;
        }

        /**
         * Bounds the live page charge for runtime-managed pepper copies within the shared budget.
         *
         * @param value positive ceiling or {@link MemorySize#UNLIMITED} to remove this ceiling
         * @return this builder
         * @throws IllegalArgumentException if zero
         */
        public Builder pepperMemoryBudget(MemoryBudget value) {
            pepperMemoryBudget = checkBudget(value, "pepperMemoryBudget");
            return this;
        }

        /**
         * Bounds the live page charge for native derived secrets within the shared budget.
         *
         * @param value positive ceiling or {@link MemorySize#UNLIMITED} to remove this ceiling
         * @return this builder
         * @throws IllegalArgumentException if zero
         */
        public Builder derivedKeyMemoryBudget(MemoryBudget value) {
            derivedKeyMemoryBudget = checkBudget(value, "derivedKeyMemoryBudget");
            return this;
        }

        /**
         * Caps this runtime's combined process lock request without limiting allocations.
         *
         * @param value positive size, or {@link MemorySize#AUTOMATIC}
         * @return this builder
         * @throws IllegalArgumentException if zero
         */
        public Builder memoryLockAllowance(MemoryLockAllowance value) {
            memoryLockAllowance = checkBudget(value, "memoryLockAllowance");
            return this;
        }

        /**
         * Selects page locking for workspaces.
         *
         * @param value memory lock setting
         * @return this builder
         */
        public Builder workspaceMemoryLock(MemoryLock value) {
            workspaceMemoryLock = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Opts into process-wide limit adjustment when page locking is enabled. Off by default.
         * Adds the enabled workspace budget to the lesser of the shared sensitive budget
         * and the sum of enabled category ceilings. An explicit
         * {@link #memoryLockAllowance(MemoryLockAllowance) allowance} caps the combined request.
         * Runtimes sharing the bridge combine their budgets. Unix raises the soft locked-memory
         * limit up to the hard limit. Windows requests working-set space with a shared 4 MiB
         * margin. A refused or capped request leaves the configured lock policy in force.
         *
         * @param value whether to request an allowance during construction
         * @return this builder
         * @see Argon2Runtime#memoryLockAdjustment()
         */
        public Builder adjustMemoryLockLimits(boolean value) {
            adjustMemoryLockLimits = value;
            return this;
        }

        /**
         * Registers a thread-safe observer.
         *
         * @param value listener setting
         * @return this builder
         */
        public Builder listener(Argon2Listener value) {
            listener = Objects.requireNonNull(value);
            return this;
        }

        /**
         * Validates the settings and creates a new instance.
         *
         * @return the configured instance
         * @throws IllegalArgumentException for invalid settings, including unbounded or
         *         unrepresentable lock requests when automatic OS adjustment is enabled
         */
        public Argon2Runtime build() {
            return new Argon2Runtime(this, false);
        }
    }
}
