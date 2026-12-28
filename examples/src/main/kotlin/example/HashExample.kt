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

package example

import com.smushytaco.argonlane.config.Version
import com.smushytaco.argonlane.kotlin.*
import com.smushytaco.argonlane.lowlevel.Argon2Workspace
import com.smushytaco.argonlane.memory.Automatic.AUTOMATIC

/** Checks a password and derives a key with a scoped workspace. */
fun main() {
    val budget = "4 MiB".toMutableMemoryBudgetSetting()
    budget.finiteAmountOrNull?.add(4 * 63.bytes) // Alignment headroom for four workspaces.
    argon2Runtime {
        workspaceMemoryBudget = budget.toImmutable()
        workerThreads(AUTOMATIC)
        maxCachedWorkspaces(AUTOMATIC)
        maxCachedMemory = AUTOMATIC
    }.use { pool ->
        val engine = argon2id {
            runtime = pool
            memory = 1.MiB
        }
        val input = "example".toCharArray()
        val key = ByteArray(32)
        try {
            val stored = engine.hashParsed(input)
            val migration = engine.migrationWithin()
            val result = migration.verifyAndMigrate(input, stored)
            check(result.authenticated())
            check(!result.toReport().wasDowngraded)
            check(!stored.assessRehash(engine, Version.V13).recommended())
            check(!stored.canUpgradeAutomatically(migration))
            engine.withWorkspace { workspace: Argon2Workspace ->
                engine.deriveKeyInto(input, engine.generateSalt(), key, workspace)
            }
        } finally {
            key.wipe()
            input.wipe()
        }
    }
}
