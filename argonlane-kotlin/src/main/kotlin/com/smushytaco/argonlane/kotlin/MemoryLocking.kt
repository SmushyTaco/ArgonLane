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

import com.smushytaco.argonlane.Argon2
import com.smushytaco.argonlane.Argon2Runtime
import com.smushytaco.argonlane.Secret
import com.smushytaco.argonlane.lowlevel.Argon2Blocks
import com.smushytaco.argonlane.lowlevel.Argon2Workspace
import com.smushytaco.argonlane.memory.MemoryBudget
import com.smushytaco.argonlane.memory.MemoryLock
import com.smushytaco.argonlane.memory.MemoryLockAllowance
import com.smushytaco.argonlane.memory.MemorySize
import com.smushytaco.argonlane.platform.MemoryLockDiagnostics
import com.smushytaco.argonlane.platform.MemoryLockLimits
import com.smushytaco.argonlane.platform.MemoryLockResult
import com.smushytaco.argonlane.report.SensitiveMemoryStats

/** Original page lock outcome, retained after cleanup. */
public val Secret.memoryLockResult: MemoryLockResult
    get() = memoryLockResult()

/** Snapshot of this runtime's sensitive page usage and lock outcomes. */
public val Argon2Runtime.sensitiveMemoryStats: SensitiveMemoryStats
    get() = sensitiveMemoryStats()

/** Independent page policy for temporary password encodings, snapshots and native staging buffers. */
public val Argon2Runtime.temporaryMemoryLock: MemoryLock
    get() = temporaryMemoryLock()

/** Page reservations and lock outcomes for temporary password encodings, snapshots and native staging buffers. */
public val Argon2Runtime.temporaryMemoryStats: SensitiveMemoryStats
    get() = temporaryMemoryStats()

/** Independent page policy for runtime-managed pepper copies. */
public val Argon2Runtime.pepperMemoryLock: MemoryLock
    get() = pepperMemoryLock()

/** Page reservations and lock outcomes for runtime-managed pepper copies. */
public val Argon2Runtime.pepperMemoryStats: SensitiveMemoryStats
    get() = pepperMemoryStats()

/** Independent page policy for native keys returned by deriveSecret. */
public val Argon2Runtime.derivedKeyMemoryLock: MemoryLock
    get() = derivedKeyMemoryLock()

/** Page reservations and lock outcomes for native keys returned by deriveSecret. */
public val Argon2Runtime.derivedKeyMemoryStats: SensitiveMemoryStats
    get() = derivedKeyMemoryStats()

/** Shared budget for the enabled sensitive categories. */
public val Argon2Runtime.sensitiveMemoryBudget: MemoryBudget
    get() = sensitiveMemoryBudget()

/** Independent budget for temporary buffers. */
public val Argon2Runtime.temporaryMemoryBudget: MemoryBudget
    get() = temporaryMemoryBudget()

/** Independent budget for managed pepper copies. */
public val Argon2Runtime.pepperMemoryBudget: MemoryBudget
    get() = pepperMemoryBudget()

/** Independent budget for native derived secrets. */
public val Argon2Runtime.derivedKeyMemoryBudget: MemoryBudget
    get() = derivedKeyMemoryBudget()

/** Combined process request cap or [MemorySize.AUTOMATIC]. */
public val Argon2Runtime.memoryLockAllowance: MemoryLockAllowance
    get() = memoryLockAllowance()

/** Policy for workspace pages. */
public val Argon2Runtime.workspaceMemoryLock: MemoryLock
    get() = workspaceMemoryLock()

/** Tests one actual workspace lock and unlock within this engine's runtime budget. */
public fun Argon2.probeMemoryLock(): MemoryLockResult = runtime().probeMemoryLock(parameters())

/** Whether the runtime was configured to request memory lock limit adjustment. */
public val Argon2Runtime.adjustMemoryLockLimits: Boolean
    get() = adjustMemoryLockLimits()

/** Initial lock limit request, independent of page lock results. */
public val Argon2Runtime.memoryLockAdjustment: MemoryLockResult
    get() = memoryLockAdjustment()

/** Current process limits and the runtime's initial allowance request. */
public val Argon2Runtime.memoryLockDiagnostics: MemoryLockDiagnostics
    get() = memoryLockDiagnostics()

/**
 * Platform-specific limits, or null if the query failed. Both Unix bounds
 * are [MemoryBudget] values and can be [MemorySize.UNLIMITED].
 */
public val MemoryLockDiagnostics.limitsOrNull: MemoryLockLimits?
    get() = limits.orElse(null)

/** Original lock outcome, also available after closing the workspace. */
public val Argon2Workspace.memoryLockResult: MemoryLockResult
    get() = memoryLockResult()

/** Original lock outcome for this block allocation. */
public val Argon2Blocks.memoryLockResult: MemoryLockResult
    get() = memoryLockResult()

/** Win32 error or Unix errno, null when there is no OS error code. */
public val MemoryLockResult.osErrorOrNull: Int?
    get() = osError().takeIf { it != 0 }
