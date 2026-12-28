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

package consumer

import com.smushytaco.argonlane.Argon2Runtime
import com.smushytaco.argonlane.config.Algorithm
import com.smushytaco.argonlane.config.KeyId
import com.smushytaco.argonlane.kotlin.*
import com.smushytaco.argonlane.migration.*
import com.smushytaco.argonlane.password.PasswordWriteResult
import java.lang.foreign.Arena
import kotlin.time.Duration.Companion.seconds

/** Runs a password round trip through the staged Kotlin extension. */
@Suppress("KotlinConstantConditions")
fun main() {
    val configured = argon2i {
        check(algorithm == Algorithm.ARGON2I)
        keyId = KeyId.of(byteArrayOf(1))
        clearKeyId()
        clearAssociatedData()
    }
    check(configured.parameters().keyId().isEmpty)
    check(configured.parameters().algorithm() == Algorithm.ARGON2I)
    val cost = 512.KiB.toMutable()
    cost += 512.KiB
    val engine = argon2id {
        memory = cost.toImmutable()
        verificationPolicy = verificationPolicy {
            maxMemory = 128.MiB
            rehashPolicy = RehashPolicy { it.sourceProfile != it.targetProfile }
        }
    }
    cost.clear()
    check(engine.parameters().memory == 1.MiB)
    check(engine.runtime().workerThreads() == Argon2Runtime.defaultWorkerThreads())
    engine.runtime().allocateWorkspace(engine.parameters()).use { space ->
        check(space.allocationSize == engine.workspaceCharge)
        check(engine.runtime().statistics().workspaceOverhead == space.allocationSize - space.size)
    }
    Arena.ofConfined().use { arena ->
        val parameters = engine.parameters()
        val memory = arena.allocateArgon2Memory(parameters)
        check(memory.address() % parameters.workspaceAlignment == 0L)
        check(memory.byteSize() == parameters.workspaceSize.toBytes())
    }
    val input = "example".toCharArray()
    val stored = engine.hashParsed(input)
    check(!stored.needsRehash(engine))
    check(!stored.assessRehash(engine).wouldDowngrade)
    check(stored.keyId.isEmpty)
    check(engine.verifyDetailed(input, stored).violationOrNull == null)
    check(engine.verify(input, stored))
    val tag = stored.tag()
    try {
        input.withEncodedPassword(Charsets.UTF_8) { check(tag.matchesRaw(engine, it, stored.salt())) }
    } finally {
        tag.wipe()
    }
    val floor = engine.parameters().iterations()
    check(engine.calibrateIterations(1.seconds, maximum = floor).iterations() == floor)
    val write: PasswordWriteResult = engine.writeAfterAuthentication(input)
    check(write.isWritten && write.deferralReasonOrNull == null && write.violationOrNull == null)
    check(write.admissionFailureOrNull == null && engine.verify(input, checkNotNull(write.replacementOrNull)))
    check(stored.explicitParametersOrNull == stored.parameters())
    val fields = stored.fields.encode().parseArgon2ParameterFields()
    check(fields.resolve(stored.algorithm(), stored.explicitVersion().orElseThrow(), stored.tagLength.toLong()) == stored.parameters())
    val charsetEngine = argon2id { memory = 1.MiB }
    val legacy = charArrayOf(0xe9.toChar())
    try {
        val old = charsetEngine.hashParsed(legacy, Charsets.ISO_8859_1)
        val conversion = charsetEngine.migrationWithin(Charsets.ISO_8859_1)
        val changes = checkNotNull(old.planMigrationOrNull(conversion)).assessment()
        check(changes.isMigrationRequested && changes.charsetChanged && !changes.engineChanged && !changes.routeChanged)
        check(!changes.migrationIntent.engineChangeRequested && !changes.migrationIntent.routeChangeRequested)
        val migrated = conversion.verifyAndMigrate(legacy, old)
        check(migrated.assessmentOrNull == changes && migrated.deferralReasonOrNull == null)
        check(charsetEngine.verify(legacy, migrated.replacement().orElseThrow()))
    } finally {
        legacy.wipe()
    }
    val migration = engine.migrationWithin()
    val result = migration.verifyAndMigrate(input, stored)
    val summary: MigrationOutcome = result.toReport()
    check(when (summary) {
        is MigrationReport -> summary.assessmentOrNull == result.assessmentOrNull
        is MigrationResult -> false
    })
    check(result.isAuthenticated && result.admissionFailureOrNull == null)
    check(stored.tagLength.toLong() == stored.parameters().outputLength().orElseThrow())
    check(!result.wouldDowngrade && result.reductions.isEmpty())
    check(!result.wasDowngraded && !result.retainedProfile && result.appliedReductions.isEmpty())
    val decision = stored.planMigration(migration)
    check(checkNotNull(decision.assessmentOrNull) == result.assessmentOrNull && decision.deferralReasonOrNull == null)
    check(decision.sourceViolationOrNull == null)
    check(decision.status() == MigrationDecision.Status.CURRENT)
    check(!decision.isSourceBudgetExceeded && decision.admissionFailureOrNull == null)
    check(!decision.wouldDowngrade && decision.reductions.isEmpty())
    val plan = checkNotNull(decision.planOrNull)
    check(plan.replacementProfile == stored.passwordProfile)
    check(plan.hashIfRecommendedOrNull(input) == null)
}
