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
import com.smushytaco.argonlane.memory.MemoryBudget
import com.smushytaco.argonlane.platform.FailureReason
import com.smushytaco.argonlane.platform.NativeDiagnostics
import com.smushytaco.argonlane.report.AdmissionReport
import com.smushytaco.argonlane.report.OperationReport
import com.smushytaco.argonlane.report.WorkspaceCacheStats

import java.time.Duration

/**
 * Retires this class loader's shared runtime and waits for admitted work to finish.
 * Call at application shutdown. Existing engines continue to reference the retired runtime.
 */
public fun shutdownSharedRuntime(): Unit = Argon2Runtime.shutdownShared()

/** A classified bridge loading failure, or null after successful initialization. */
public val NativeDiagnostics.failureReasonOrNull: FailureReason?
    get() = failureReason().orElse(null)

/**
 * Creates an independently owned runtime from this runtime's configuration.
 * Apply [configure] to the copied Java builder to change or reset individual settings.
 * Use `sustainedLoad(false)` to restore ordinary defaults while preserving explicit overrides.
 * Close the result with `use`. The original runtime is unaffected.
 */
public fun Argon2Runtime.copy(configure: Argon2Runtime.Builder.() -> Unit): Argon2Runtime =
    toBuilder().apply(configure).build()

/** Total admission, execution and release time, excluding callbacks. */
public val OperationReport.totalTime: Duration
    get() = totalTime()

/** Whether the runtime measured a positive queue wait for this admission attempt. */
public val AdmissionReport.waitedInQueue: Boolean
    get() = waitedInQueue()

/** Time spent on admission outside the queue, excluding execution and release. */
public val AdmissionReport.admissionOverhead: Duration
    get() = admissionOverhead()

/** Resolved number of native workers across all scheduling groups. */
public val Argon2Runtime.workerThreads: Int
    get() = workerThreads()

/** Resolved strategy for assigning workers to admitted operations. */
public val Argon2Runtime.workerScheduling: WorkerScheduling
    get() = workerScheduling()

/** Maximum number of operations admitted at once. */
public val Argon2Runtime.maxConcurrentOperations: Int
    get() = maxConcurrentOperations()

/** Maximum number of operations that can wait for admission. */
public val Argon2Runtime.maxQueuedOperations: Int
    get() = maxQueuedOperations()

/** Maximum admission wait. [Duration.ZERO] requires immediate admission. */
public val Argon2Runtime.admissionTimeout: Duration
    get() = admissionTimeout()

/** Point-in-time number of queued operations. */
public val Argon2Runtime.queuedOperations: Int
    get() = statistics().queuedOperations()

/** Idle lifetime per returned workspace. [Duration.ZERO] means no automatic expiration. */
public val Argon2Runtime.workspaceIdleTimeout: Duration
    get() = workspaceIdleTimeout()

/** Whether the runtime retains erased private workspaces for reuse. */
public val Argon2Runtime.workspacePooling: Boolean
    get() = workspacePooling()

/** Configured cache slot limit, also subject to the memory budget. */
public val Argon2Runtime.maxCachedWorkspaces: Int
    get() = maxCachedWorkspaces()

/** Configured idle memory limit before applying the overall budget. */
public val Argon2Runtime.maxCachedMemory: MemoryBudget
    get() = maxCachedMemory()

/** A consistent snapshot of idle private workspaces and cumulative cache counters. */
public val Argon2Runtime.workspaceCacheStats: WorkspaceCacheStats
    get() = workspaceCacheStats()
