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

package com.smushytaco.argonlane.kotlin

import com.smushytaco.argonlane.Argon2Runtime
import com.smushytaco.argonlane.config.WorkerScheduling
import com.smushytaco.argonlane.internal.defaults.RuntimeDefaults
import com.smushytaco.argonlane.listener.Argon2Listener
import com.smushytaco.argonlane.memory.*
import com.smushytaco.argonlane.platform.FailureReason
import java.time.Duration

/** Kotlin configuration for [Argon2Runtime]. */
@ArgonLaneDsl
public class Argon2RuntimeConfig internal constructor() {
    private var workersOverride: Int? = null
    private var schedulingOverride: WorkerScheduling? = null
    private var slotsOverride: Int? = null

    /** Explicit worker counts override automatic sizing in either order. */
    public var workerThreads: Int
        get() = RuntimeDefaults.workers(sustained, workersOverride)
        set(value) { workersOverride = value }

    /** Sets the native worker count to [value], just like assigning [workerThreads]. */
    public fun workerThreads(value: Int) {
        workerThreads = value
    }

    /** Restores worker sizing for the final preset. Automatic concurrency follows the worker count. Pass [Automatic.AUTOMATIC] as [value]. */
    @Suppress("UNUSED_PARAMETER")
    public fun workerThreads(value: Automatic) {
        workersOverride = null
    }

    /**
     * Defaults to [WorkerScheduling.ISOLATED] for sustained load and [WorkerScheduling.SHARED] otherwise.
     *
     * Isolated scheduling divides [workerThreads] evenly among [maxConcurrentOperations] slots.
     * Each slot needs at least one worker. All slots share [workspaceMemoryBudget], so a request
     * can wait for memory even with a free slot. A lone request can use only its own group.
     */
    public var workerScheduling: WorkerScheduling
        get() = RuntimeDefaults.scheduling(sustained, schedulingOverride)
        set(value) { schedulingOverride = value }

    /** Sets the worker scheduling mode to [value], just like assigning [workerScheduling]. */
    public fun workerScheduling(value: WorkerScheduling) {
        workerScheduling = value
    }

    /** Restores shared scheduling ordinarily or isolated scheduling under sustained load. Pass [Automatic.AUTOMATIC] as [value]. */
    @Suppress("UNUSED_PARAMETER")
    public fun workerScheduling(value: Automatic) {
        schedulingOverride = null
    }

    /** Automatic sustained-load concurrency follows the final [workerThreads] value. */
    public var maxConcurrentOperations: Int
        get() = RuntimeDefaults.slots(sustained, slotsOverride, workerThreads)
        set(value) { slotsOverride = value }

    /** Sets the active operation limit to [value], just like assigning [maxConcurrentOperations]. */
    public fun maxConcurrentOperations(value: Int) {
        maxConcurrentOperations = value
    }

    /** Restores the ordinary slot count or derives sustained-load slots from the final worker count. Pass [Automatic.AUTOMATIC] as [value]. */
    @Suppress("UNUSED_PARAMETER")
    public fun maxConcurrentOperations(value: Automatic) {
        slotsOverride = null
    }

    /**
     * Selects isolated groups using the final [workerThreads] value. Eight workers
     * default to four groups of two. Enables pooling with space for four default
     * workspaces, including alignment for the final [workspaceMemoryLock] policy.
     * Explicit settings take precedence in any order, including on copied runtimes.
     */
    public fun sustainedLoad(): Unit = sustainedLoad(true)

    /**
     * Selects sustained-load defaults when [enabled] is true and ordinary defaults
     * when false. The last selection wins. Explicit overrides are preserved.
     */
    public fun sustainedLoad(enabled: Boolean) {
        sustained = enabled
    }

    /** Queue capacity. */
    public var maxQueuedOperations: Int = Argon2Runtime.DEFAULT_QUEUE_CAPACITY
    private var budgetOverride: MemoryBudgetSetting = MemorySize.AUTOMATIC

    /**
     * Workspace ceiling including padding. Set [MemorySize.UNLIMITED] to remove it or [MemorySize.AUTOMATIC]
     * to restore preset sizing. Reads resolve the current preset for [workspaceMemoryLock]. The ordinary preset covers two
     * 128 MiB verifications (256 MiB plus 126 bytes with locking off).
     * Sustained load allows four default workspaces (256 MiB plus 252 bytes with locking off).
     */
    public var workspaceMemoryBudget: MemoryBudgetSetting
        get() = RuntimeDefaults.workspaceBudget(sustained, budgetOverride, workspaceMemoryLock)
        set(value) { budgetOverride = value }

    /** Sets the workspace ceiling. Use [Automatic.AUTOMATIC] for [value] to reset it. */
    public fun workspaceMemoryBudget(value: MemoryBudgetSetting) {
        workspaceMemoryBudget = value
    }

    /**
     * Maximum queue wait including monitor reacquisition, from zero to [Long.MAX_VALUE] nanoseconds.
     * Zero permits immediate admission only.
     * An interrupt observed while waiting rejects the request with [FailureReason.INTERRUPTED]
     * and preserves the thread's interrupt flag.
     */
    public var admissionTimeout: Duration = Duration.ofMillis(Argon2Runtime.DEFAULT_TIMEOUT_MILLIS)
    private var sustained = false
    private var poolingOverride: Boolean? = null
    private var countOverride: Int? = null
    private var memoryOverride: MemoryBudgetSetting = MemorySize.AUTOMATIC

    /** Retain erased private workspaces. Defaults to true only for [sustainedLoad]. */
    public var workspacePooling: Boolean
        get() = RuntimeDefaults.pooling(sustained, poolingOverride)
        set(value) { poolingOverride = value }

    /** Sets the workspace reuse preference to [value], just like assigning [workspacePooling]. */
    public fun workspacePooling(value: Boolean) {
        workspacePooling = value
    }

    /** Restores the pooling default without changing cache limits or expiration. Pass [Automatic.AUTOMATIC] as [value]. */
    @Suppress("UNUSED_PARAMETER")
    public fun workspacePooling(value: Automatic) {
        poolingOverride = null
    }

    /** Maximum idle allocations. The sustained preset follows [maxConcurrentOperations]. */
    public var maxCachedWorkspaces: Int
        get() = countOverride ?: RuntimeDefaults.cachedWorkspaces(sustained, maxConcurrentOperations)
        set(value) { countOverride = value }

    /** Sets the idle workspace count to [value], just like assigning [maxCachedWorkspaces]. */
    public fun maxCachedWorkspaces(value: Int) {
        maxCachedWorkspaces = value
    }

    /** Restores the preset idle entry count without changing the idle byte ceiling. Pass [Automatic.AUTOMATIC] as [value]. */
    @Suppress("UNUSED_PARAMETER")
    public fun maxCachedWorkspaces(value: Automatic) {
        countOverride = null
    }

    /**
     * Idle ceiling. [MemorySize.UNLIMITED] removes only this ceiling. [MemorySize.AUTOMATIC] defaults to two default workspaces with padding for [workspaceMemoryLock].
     * The sustained preset follows [workspaceMemoryBudget].
     */
    public var maxCachedMemory: MemoryBudgetSetting
        get() = RuntimeDefaults.cachedMemory(sustained, memoryOverride, budgetOverride, workspaceMemoryLock)
        set(value) { memoryOverride = value }

    /** Sets the idle byte ceiling without changing the entry limit. Use [Automatic.AUTOMATIC] for [value] to reset it. */
    public fun maxCachedMemory(value: MemoryBudgetSetting) {
        maxCachedMemory = value
    }

    /**
     * Idle lifetime per return from zero to [Long.MAX_VALUE] nanoseconds, 60 seconds by default.
     * With an empty cache the timer parks without polling while an operation can return reusable storage.
     * [Duration.ZERO] disables timed expiry while preserving pressure eviction and shutdown cleanup.
     */
    public var workspaceIdleTimeout: Duration = Argon2Runtime.DEFAULT_WORKSPACE_IDLE_TIMEOUT
    /** Page locking policy for Argon2 workspaces. */
    public var workspaceMemoryLock: MemoryLock = MemoryLock.OFF
    /** Independent page policy for temporary password encodings, snapshots and native staging buffers. */
    public var temporaryMemoryLock: MemoryLock = MemoryLock.OFF
    /** Independent page policy for runtime-managed pepper copies. */
    public var pepperMemoryLock: MemoryLock = MemoryLock.OFF
    /** Independent page policy for native keys returned by deriveSecret. */
    public var derivedKeyMemoryLock: MemoryLock = MemoryLock.OFF
    /** Combined page budget for temporary buffers, peppers and derived secrets with locking enabled. */
    public var sensitiveMemoryBudget: MemoryBudget = Argon2Runtime.DEFAULT_SENSITIVE_MEMORY_BUDGET
    /** Separate ceiling for temporary buffers. [MemorySize.UNLIMITED] leaves the shared ceiling in effect. */
    public var temporaryMemoryBudget: MemoryBudget = MemorySize.UNLIMITED
    /** Separate ceiling for managed pepper copies. [MemorySize.UNLIMITED] leaves the shared ceiling in effect. */
    public var pepperMemoryBudget: MemoryBudget = MemorySize.UNLIMITED
    /** Separate ceiling for native derived secrets. [MemorySize.UNLIMITED] leaves the shared ceiling in effect. */
    public var derivedKeyMemoryBudget: MemoryBudget = MemorySize.UNLIMITED
    /** Cap on the combined workspace and sensitive OS request. [MemorySize.AUTOMATIC] uses enabled budgets. */
    public var memoryLockAllowance: MemoryLockAllowance = MemorySize.AUTOMATIC

    /** Sets the combined OS request cap. Use [Automatic.AUTOMATIC] for [value] to reset it. */
    public fun memoryLockAllowance(value: MemoryLockAllowance) {
        memoryLockAllowance = value
    }
    /** Request a process-wide lock allowance when page locking is enabled. Off by default. */
    public var adjustMemoryLockLimits: Boolean = false
    /** Optional thread-safe observer. Combined listeners isolate multiple failures per dispatch. */
    public var listener: Argon2Listener? = null

    internal fun createArgon2Runtime(): Argon2Runtime = Argon2Runtime.builder().apply {
        sustainedLoad(this@Argon2RuntimeConfig.sustained)
        workersOverride?.let { workerThreads(it) }
        schedulingOverride?.let { workerScheduling(it) }
        slotsOverride?.let { maxConcurrentOperations(it) }
        maxQueuedOperations(this@Argon2RuntimeConfig.maxQueuedOperations)
        workspaceMemoryBudget(budgetOverride)
        admissionTimeout(this@Argon2RuntimeConfig.admissionTimeout)
        poolingOverride?.let { workspacePooling(it) }
        countOverride?.let { maxCachedWorkspaces(it) }
        maxCachedMemory(memoryOverride)
        workspaceIdleTimeout(this@Argon2RuntimeConfig.workspaceIdleTimeout)
        workspaceMemoryLock(this@Argon2RuntimeConfig.workspaceMemoryLock)
        temporaryMemoryLock(this@Argon2RuntimeConfig.temporaryMemoryLock)
        pepperMemoryLock(this@Argon2RuntimeConfig.pepperMemoryLock)
        derivedKeyMemoryLock(this@Argon2RuntimeConfig.derivedKeyMemoryLock)
        sensitiveMemoryBudget(this@Argon2RuntimeConfig.sensitiveMemoryBudget)
        temporaryMemoryBudget(this@Argon2RuntimeConfig.temporaryMemoryBudget)
        pepperMemoryBudget(this@Argon2RuntimeConfig.pepperMemoryBudget)
        derivedKeyMemoryBudget(this@Argon2RuntimeConfig.derivedKeyMemoryBudget)
        memoryLockAllowance(this@Argon2RuntimeConfig.memoryLockAllowance)
        adjustMemoryLockLimits(this@Argon2RuntimeConfig.adjustMemoryLockLimits)
        this@Argon2RuntimeConfig.listener?.let { listener(it) }
    }.build()
}
