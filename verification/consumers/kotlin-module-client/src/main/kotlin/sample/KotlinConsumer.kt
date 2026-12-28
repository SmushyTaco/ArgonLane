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

@file:JvmName("KotlinConsumer")

package sample

import com.smushytaco.argonlane.Argon2Runtime
import com.smushytaco.argonlane.kotlin.*
import com.smushytaco.argonlane.memory.Automatic.AUTOMATIC
import com.smushytaco.argonlane.memory.MemoryBudgetSettingInput
import com.smushytaco.argonlane.memory.MutableMemoryBudgetSetting
import com.smushytaco.argonlane.migration.*
import com.smushytaco.argonlane.password.VerificationOutcome
import java.lang.foreign.MemorySegment

/** Runs a password round trip through the staged Kotlin extension. */
fun main() {
    val core = Argon2Runtime::class.java.module
    val defaults = "com.smushytaco.argonlane.internal.defaults"
    check(core.isExported(defaults, Argon2RuntimeConfig::class.java.module))
    check(!core.isExported(defaults, object {}.javaClass.module))
    val engine = argon2id { memory = 1.MiB }
    val input = "example".toCharArray()
    val hash = engine.hash(input)
    check(engine.verify(input, hash))
    val pepper = ByteArray(16) { it.toByte() }
    val peppered = engine.withPepper(MemorySegment.ofArray(pepper)) { it.hash(input) }
    check(engine.withPepper(pepper) { it.verify(input, peppered) })
    val limit = "512 KiB".toMemorySize()
    check("1 MiB / 2".toMutableMemorySize().toImmutable() == limit)
    val target = engine.toBuilder().memory(limit).build()
    val stored = hash.parseArgon2Hash()
    val route = passwordMigration(source = engine, destination = engine) {
        policy = migrationPolicy { allowAssociatedDataChange(false) }
    }
    val encoding: RehashEncoding = checkNotNull(stored.planMigrationOrNull(route))
    check(encoding.sourceCharsetOrNull == Charsets.UTF_8 && !encoding.requiresReencoding)
    check(encoding.destinationEncoding == encoding.sourceEncoding)
    val sourceVersion = stored.explicitVersion().orElseThrow()
    check(!hash.needsRehash(engine, sourceVersion, Charsets.UTF_8))
    check(!hash.assessRehash(engine, sourceVersion).recommended())
    check(!stored.needsRehash(engine, sourceVersion))
    check(!stored.canUpgradeAutomatically(engine.migrationWithin()))
    val comparison: CostComparison = stored.assessRehash(target, engine.parameters().version())
    check(comparison.wouldDowngrade && comparison.reductions == setOf(CostReduction.MEMORY))
    check(!stored.needsRehash(target))
    val upgrade: CostOutcome = target.verifyAndRehash(input, hash)
    check(!upgrade.replacementGenerated)
    check(upgrade.wouldDowngrade && upgrade.reductions == setOf(CostReduction.MEMORY))
    check(!upgrade.retainedProfile && !upgrade.wasDowngraded && upgrade.appliedReductions.isEmpty())
    val verification: VerificationOutcome = engine.verifyDetailed(charArrayOf('\u00e9'), Charsets.US_ASCII, hash)
    check(verification.isUnmappable && !verification.isMatch && verification.violationOrNull == null)
    val diagnostics: MigrationDiagnostics = route.planRehash(stored)
    check(diagnostics.deferralReasonOrNull == null && diagnostics.violationOrNull == null)
    check(diagnostics.admissionFailureOrNull == null)
    check("automatic".toMutableMemoryLockAllowance() === AUTOMATIC)
    check("unlimited".toMutableMemoryBudget().isUnlimited)
    val initial: MemoryBudgetSettingInput = "255 MiB".toMutableMemoryBudgetSetting()
    val mutable: MutableMemoryBudgetSetting = initial.toMutable()
    val amount = checkNotNull(mutable.finiteAmountOrNull)
    amount += 1.MiB
    check(initial.finiteSizeOrNull == 255.MiB)
    val budget: MemoryBudgetSettingInput = mutable
    val snapshot = budget.finiteSizeOrNull
    argon2Runtime {
        workspaceMemoryBudget = budget.toImmutable()
        workerThreads(6)
        maxCachedWorkspaces(AUTOMATIC)
        maxCachedMemory(AUTOMATIC)
        sustainedLoad()
        check(maxCachedWorkspaces == 2 && maxCachedMemory == workspaceMemoryBudget)
    }.use {
        amount.clear()
        check(budget.finiteAmountOrNull?.isZero == true)
        check(snapshot == 4 * 64.MiB && it.workspaceMemoryBudget == 4L * 64.MiB)
        check(it.maxCachedWorkspaces() == 2)
    }
    engine.runtime().copy { sustainedLoad().maxConcurrentOperations(AUTOMATIC).workerThreads(6) }.use {
        check(it.maxConcurrentOperations() == 2)
        check(it.runtimeInfo().workerThreads == 6)
    }
}
