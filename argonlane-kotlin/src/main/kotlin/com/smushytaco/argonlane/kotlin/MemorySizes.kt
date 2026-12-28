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

@file:Suppress("PropertyName")

package com.smushytaco.argonlane.kotlin

import com.smushytaco.argonlane.Argon2
import com.smushytaco.argonlane.Argon2Runtime
import com.smushytaco.argonlane.config.Argon2Parameters
import com.smushytaco.argonlane.config.VerificationPolicy
import com.smushytaco.argonlane.lowlevel.Argon2Blocks
import com.smushytaco.argonlane.lowlevel.Argon2Workspace
import com.smushytaco.argonlane.memory.*
import com.smushytaco.argonlane.password.PasswordHash
import com.smushytaco.argonlane.report.Statistics

/**
 * Parses this literal or compound expression as an immutable [MemorySize].
 * @throws IllegalArgumentException if the expression is invalid or exceeds the parser limits
 */
public fun String.toMemorySize(): MemorySize = MemorySize.parse(this)

/**
 * Parses this literal or compound expression into a new [MutableMemorySize] accumulator.
 * @throws IllegalArgumentException if the expression is invalid or exceeds the parser limits
 */
public fun String.toMutableMemorySize(): MutableMemorySize = MutableMemorySize.parse(this)

/** Compare the current byte counts, including mixed mutable and immutable amounts. */
public operator fun MemoryAmount.compareTo(other: MemoryAmount): Int = toBytes().compareTo(other.toBytes())

/** Add [amount] in place with overflow checking. */
public operator fun MutableMemorySize.plusAssign(amount: MemoryAmount) {
    add(amount)
}

/** Subtract [amount] in place, rejecting a negative result. */
public operator fun MutableMemorySize.minusAssign(amount: MemoryAmount) {
    subtract(amount)
}

/** Scale in place by a nonnegative [factor] with overflow checking. */
public operator fun MutableMemorySize.timesAssign(factor: Long) {
    multiply(factor)
}

/** Scale in place by a nonnegative [factor] with overflow checking. */
public operator fun MutableMemorySize.timesAssign(factor: Int) {
    multiply(factor.toLong())
}

/** Divide in place by a positive [divisor], rounding down to whole bytes. */
public operator fun MutableMemorySize.divAssign(divisor: Long) {
    divide(divisor)
}

/** Divide in place by a positive [divisor], rounding down to whole bytes. */
public operator fun MutableMemorySize.divAssign(divisor: Int) {
    divide(divisor.toLong())
}

/**
 * The original finite amount, or null for either special token.
 * An accumulator stays live. Call [MemoryAmount.toImmutable] before retaining its size.
 */
public val MemoryBudgetSettingInput.finiteAmountOrNull: MemoryAmount? get() = this as? MemoryAmount

/**
 * The original accumulator for in-place updates, or null for automatic or unlimited.
 * Changes are visible to the caller that supplied the accumulator. Use
 * [MemoryBudgetSettingInput.toMutable] first to work on a separate finite copy.
 */
public val MutableMemoryBudgetSetting.finiteAmountOrNull: MutableMemorySize? get() = this as? MutableMemorySize

/**
 * An immutable snapshot of the current amount, or null for automatic or unlimited.
 * An existing immutable size is returned unchanged.
 */
public val MemoryBudgetSettingInput.finiteSizeOrNull: MemorySize? get() = finiteAmountOrNull?.toImmutable()

/** Parses a finite size expression or the standalone word `unlimited`. */
public fun String.toMemoryBudget(): MemoryBudget = MemoryBudget.parse(this)

/** Parses a finite workspace or cache size, unlimited, or automatic. */
public fun String.toMemoryBudgetSetting(): MemoryBudgetSetting = MemoryBudgetSetting.parse(this)

/** Parses a finite process request cap or automatic. */
public fun String.toMemoryLockAllowance(): MemoryLockAllowance = MemoryLockAllowance.parse(this)

/**
 * Parses a new finite accumulator or the shared `unlimited` token.
 * @throws IllegalArgumentException for invalid or oversized input, including `automatic`
 */
public fun String.toMutableMemoryBudget(): MutableMemoryBudget = MutableMemoryBudget.parse(this)

/**
 * Parses a new workspace or cache accumulator, or a shared `automatic` or `unlimited` token.
 * @throws IllegalArgumentException for invalid or oversized input
 */
public fun String.toMutableMemoryBudgetSetting(): MutableMemoryBudgetSetting = MutableMemoryBudgetSetting.parse(this)

/**
 * Parses a new finite allowance accumulator or the shared `automatic` token.
 * @throws IllegalArgumentException for invalid or oversized input, including `unlimited`
 */
public fun String.toMutableMemoryLockAllowance(): MutableMemoryLockAllowance = MutableMemoryLockAllowance.parse(this)

/** Size in bytes (B). Negative or overflowing sizes are rejected. */
public val Int.bytes: MemorySize get() = MemorySize.ofBytes(toLong())

/** Size in bytes (B). Negative or overflowing sizes are rejected. */
public val Long.bytes: MemorySize get() = MemorySize.ofBytes(this)

/** Size in kilobytes (KB). Negative or overflowing sizes are rejected. */
public val Int.KB: MemorySize get() = MemorySize.ofKB(toLong())

/** Size in kilobytes (KB). Negative or overflowing sizes are rejected. */
public val Long.KB: MemorySize get() = MemorySize.ofKB(this)

/** Size in kibibytes (KiB). Negative or overflowing sizes are rejected. */
public val Int.KiB: MemorySize get() = MemorySize.ofKiB(toLong())

/** Size in kibibytes (KiB). Negative or overflowing sizes are rejected. */
public val Long.KiB: MemorySize get() = MemorySize.ofKiB(this)

/** Size in megabytes (MB). Negative or overflowing sizes are rejected. */
public val Int.MB: MemorySize get() = MemorySize.ofMB(toLong())

/** Size in megabytes (MB). Negative or overflowing sizes are rejected. */
public val Long.MB: MemorySize get() = MemorySize.ofMB(this)

/** Size in mebibytes (MiB). Negative or overflowing sizes are rejected. */
public val Int.MiB: MemorySize get() = MemorySize.ofMiB(toLong())

/** Size in mebibytes (MiB). Negative or overflowing sizes are rejected. */
public val Long.MiB: MemorySize get() = MemorySize.ofMiB(this)

/** Size in gigabytes (GB). Negative or overflowing sizes are rejected. */
public val Int.GB: MemorySize get() = MemorySize.ofGB(toLong())

/** Size in gigabytes (GB). Negative or overflowing sizes are rejected. */
public val Long.GB: MemorySize get() = MemorySize.ofGB(this)

/** Size in gibibytes (GiB). Negative or overflowing sizes are rejected. */
public val Int.GiB: MemorySize get() = MemorySize.ofGiB(toLong())

/** Size in gibibytes (GiB). Negative or overflowing sizes are rejected. */
public val Long.GiB: MemorySize get() = MemorySize.ofGiB(this)

/** Size in terabytes (TB). Negative or overflowing sizes are rejected. */
public val Int.TB: MemorySize get() = MemorySize.ofTB(toLong())

/** Size in terabytes (TB). Negative or overflowing sizes are rejected. */
public val Long.TB: MemorySize get() = MemorySize.ofTB(this)

/** Size in tebibytes (TiB). Negative or overflowing sizes are rejected. */
public val Int.TiB: MemorySize get() = MemorySize.ofTiB(toLong())

/** Size in tebibytes (TiB). Negative or overflowing sizes are rejected. */
public val Long.TiB: MemorySize get() = MemorySize.ofTiB(this)

/** Size in petabytes (PB). Negative or overflowing sizes are rejected. */
public val Int.PB: MemorySize get() = MemorySize.ofPB(toLong())

/** Size in petabytes (PB). Negative or overflowing sizes are rejected. */
public val Long.PB: MemorySize get() = MemorySize.ofPB(this)

/** Size in pebibytes (PiB). Negative or overflowing sizes are rejected. */
public val Int.PiB: MemorySize get() = MemorySize.ofPiB(toLong())

/** Size in pebibytes (PiB). Negative or overflowing sizes are rejected. */
public val Long.PiB: MemorySize get() = MemorySize.ofPiB(this)

/** Size in exabytes (EB). Negative or overflowing sizes are rejected. */
public val Int.EB: MemorySize get() = MemorySize.ofEB(toLong())

/** Size in exabytes (EB). Negative or overflowing sizes are rejected. */
public val Long.EB: MemorySize get() = MemorySize.ofEB(this)

/** Size in exbibytes (EiB). Negative or overflowing sizes are rejected. */
public val Int.EiB: MemorySize get() = MemorySize.ofEiB(toLong())

/** Size in exbibytes (EiB). Negative or overflowing sizes are rejected. */
public val Long.EiB: MemorySize get() = MemorySize.ofEiB(this)

/** Multiplies the byte count by a nonnegative factor with overflow checking. */
public operator fun MemorySize.times(factor: Long): MemorySize = multipliedBy(factor)

/** Multiplies the byte count by a nonnegative factor with overflow checking. */
public operator fun MemorySize.times(factor: Int): MemorySize = multipliedBy(factor.toLong())

/**
 * Multiplies [size] by this factor, returning an immutable size.
 * @throws IllegalArgumentException if the factor is negative
 * @throws ArithmeticException if the result exceeds [MemorySize.MAX]
 */
public operator fun Int.times(size: MemorySize): MemorySize = size.multipliedBy(toLong())

/**
 * Multiplies [size] by this factor, returning an immutable size.
 * @throws IllegalArgumentException if the factor is negative
 * @throws ArithmeticException if the result exceeds [MemorySize.MAX]
 */
public operator fun Long.times(size: MemorySize): MemorySize = size.multipliedBy(this)

/** Divides by a positive integer and rounds down to bytes. [MemorySize.parse] requires exact division. */
public operator fun MemorySize.div(divisor: Long): MemorySize = dividedBy(divisor)

/** Divides by a positive integer and rounds down to bytes. [MemorySize.parse] requires exact division. */
public operator fun MemorySize.div(divisor: Int): MemorySize = dividedBy(divisor.toLong())

/** Requested Argon2 memory cost before lane alignment. */
public val PasswordHash.memory: MemorySize get() = memory()

/** Required allocation charge under the current locking policy. */
public val Argon2.workspaceCharge: MemorySize get() = runtime().workspaceCharge(parameters())

/** Total configured workspace budget including padding. */
public val Argon2Runtime.workspaceMemoryBudget: MemoryBudget get() = workspaceMemoryBudget()

/** Workspace setting before resolving the runtime preset. */
public val Argon2Runtime.workspaceMemoryBudgetSetting: MemoryBudgetSetting get() = workspaceMemoryBudgetSetting()

/** Idle byte setting before resolving the runtime preset. */
public val Argon2Runtime.maxCachedMemorySetting: MemoryBudgetSetting get() = maxCachedMemorySetting()

/** Inclusive ceiling on requested memory. */
public val VerificationPolicy.maxMemory: MemorySize get() = maxMemory()

/** Inclusive encoded password size limit for PHC operations. */
public val VerificationPolicy.maxPasswordSize: MemorySize get() = maxPasswordSize()

/** Logical size of the block storage. */
public val Argon2Workspace.size: MemorySize get() = size()

/** Owned storage including alignment, or zero for borrowed storage. */
public val Argon2Workspace.allocationSize: MemorySize get() = allocationSize()

/** Logical size of the block storage. */
public val Argon2Blocks.size: MemorySize get() = size()

/** Owned storage including alignment, or zero for borrowed storage. */
public val Argon2Blocks.allocationSize: MemorySize get() = allocationSize()

/** Logical workspace size before allocation overhead. */
public val Argon2Parameters.workspaceSize: MemorySize get() = workspaceSize()

/** Extra memory charged for rounding and alignment. */
public val Statistics.workspaceOverhead: MemorySize get() = workspaceOverhead()
