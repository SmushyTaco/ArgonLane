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
import com.smushytaco.argonlane.listener.Argon2Listener
import com.smushytaco.argonlane.memory.Automatic.AUTOMATIC
import com.smushytaco.argonlane.memory.MemoryLock
import com.smushytaco.argonlane.memory.MemorySize
import com.smushytaco.argonlane.platform.FailureReason
import com.smushytaco.argonlane.platform.FailureStage
import com.smushytaco.argonlane.report.AdmissionFailureReport
import com.smushytaco.argonlane.report.AdmissionReport
import com.smushytaco.argonlane.report.OperationReport
import com.smushytaco.argonlane.report.RejectionReport
import org.junit.jupiter.api.Test
import java.time.Duration
import kotlin.test.*

/** Verifies DSL previews and resets against the resulting runtime. */
class RuntimeDslTest {
    /** Previewing automatic values must never turn them into overrides when the preset changes. */
    @Test
    fun runtimePreviewTracksTheBuiltRuntime() {
        for (sustained in listOf(false, true)) {
            for (lock in MemoryLock.entries) {
                val config = Argon2RuntimeConfig().apply {
                    sustainedLoad(!sustained)
                    workerThreads = 8
                    workspaceMemoryLock = lock
                    maxCachedWorkspaces = 7
                    assertEquals(7, maxCachedWorkspaces)
                    maxCachedWorkspaces(AUTOMATIC)
                    workspaceMemoryBudget = MemorySize.UNLIMITED
                    if (!sustained) assertSame(MemorySize.UNLIMITED, maxCachedMemory)
                    workspaceMemoryBudget = AUTOMATIC
                    sustainedLoad(sustained)
                }
                config.createArgon2Runtime().use { runtime ->
                    assertEquals(config.workerThreads, runtime.workerThreads())
                    assertEquals(config.workerScheduling, runtime.workerScheduling())
                    assertEquals(config.maxConcurrentOperations, runtime.maxConcurrentOperations())
                    assertEquals(config.workspacePooling, runtime.workspacePooling())
                    assertEquals(config.maxCachedWorkspaces, runtime.maxCachedWorkspaces())
                    assertEquals(config.maxCachedMemory, runtime.maxCachedMemory())
                    assertEquals(config.workspaceMemoryBudget, runtime.workspaceMemoryBudget())
                }
            }
        }
    }

    @Test
    fun runtimePropertiesExposeResolvedWorkerAndAdmissionSettings() {
        argon2Runtime {
            sustainedLoad()
            workerThreads = 6
            maxConcurrentOperations = 2
            maxQueuedOperations = 7
            admissionTimeout = Duration.ofMillis(125)
        }.use { runtime ->
            assertEquals(6, runtime.workerThreads)
            assertEquals(WorkerScheduling.ISOLATED, runtime.workerScheduling)
            assertEquals(2, runtime.maxConcurrentOperations)
            assertEquals(7, runtime.maxQueuedOperations)
            assertEquals(Duration.ofMillis(125), runtime.admissionTimeout)
            assertEquals(0, runtime.queuedOperations)
        }
    }

    @Test
    fun functionOverloadsAndPropertyAssignmentsShareTheSameOverrides() {
        argon2Runtime {
            workerThreads(6)
            workerScheduling(WorkerScheduling.SHARED)
            maxConcurrentOperations(1)
            workspacePooling(false)
            maxCachedWorkspaces(9)
            maxCachedMemory(7.MiB)
            workspaceMemoryBudget(32.MiB)
            memoryLockAllowance(8.MiB)
            assertEquals(6, workerThreads)
            assertEquals(WorkerScheduling.SHARED, workerScheduling)
            assertEquals(1, maxConcurrentOperations)
            assertFalse(workspacePooling)
            assertEquals(9, maxCachedWorkspaces)
            assertEquals(7.MiB, maxCachedMemory)
            assertEquals(32.MiB, workspaceMemoryBudget)
            assertEquals(8.MiB, memoryLockAllowance)
            maxCachedMemory(AUTOMATIC)
            assertEquals(9, maxCachedWorkspaces)
            maxCachedMemory = 5.MiB
            maxCachedWorkspaces(AUTOMATIC)
            maxConcurrentOperations(AUTOMATIC)
            workerScheduling(AUTOMATIC)
            workspacePooling(AUTOMATIC)
            workspaceMemoryBudget(AUTOMATIC)
            memoryLockAllowance(AUTOMATIC)
            sustainedLoad()
            assertEquals(2, maxCachedWorkspaces)
            assertEquals(5.MiB, maxCachedMemory)
            workerThreads = 8
        }.use { runtime ->
            assertEquals(4, runtime.maxCachedWorkspaces())
            assertEquals(5.MiB, runtime.maxCachedMemory)
            assertSame(AUTOMATIC, runtime.workspaceMemoryBudgetSetting)
            assertSame(AUTOMATIC, runtime.memoryLockAllowance)
            assertTrue(runtime.workspacePooling())
            assertEquals(WorkerScheduling.ISOLATED, runtime.workerScheduling())
        }
    }

    /** Common Kotlin accessors accept a mixed collection of all three admission outcomes. */
    @Test
    fun admissionOverheadExcludesOnlyTheActualQueueInterval() {
        val total = Duration.ofMillis(7)
        val wait = Duration.ofMillis(5)
        val refused = RejectionReport(FailureReason.TIMEOUT, 1.bytes, 1.bytes, total, wait)
        val completed = OperationReport(true, 1.bytes, 1.bytes, total, wait, Duration.ZERO, Duration.ZERO)
        val failure = AdmissionFailureReport(FailureStage.CLEANUP, FailureReason.MEMORY_LOCK, false, 1.bytes, 1.bytes, total, wait)
        val reservation = AdmissionFailureReport(FailureStage.CLEANUP, FailureReason.MEMORY_LOCK, true, 1.bytes, 1.bytes, total, Duration.ZERO)
        for (report in listOf<AdmissionReport>(failure, refused, completed)) {
            assertTrue(report.waitedInQueue)
            assertEquals(Duration.ofMillis(2), report.admissionOverhead)
        }
        assertFalse(reservation.waitedInQueue)
        assertEquals(total, reservation.admissionOverhead)
        val full = RejectionReport(FailureReason.QUEUE_FULL, 0.bytes, 0.bytes, total, Duration.ZERO)
        assertFalse(full.waitedInQueue)
        assertEquals(total, full.admissionOverhead)
    }

    /** Check automatic sizing and explicit overrides against the Java preset. */
    @Test
    fun sustainedLoadUsesTheSameWorkerSizingAsJava() {
        argon2Runtime { sustainedLoad() }.use { runtime ->
            assertEquals(Argon2Runtime.sustainedLoadWorkerThreads(), runtime.workerThreads())
            assertEquals(Argon2Runtime.sustainedLoadSlots(runtime.workerThreads()), runtime.maxConcurrentOperations())
        }
        argon2Runtime {
            workerThreads = 8
            sustainedLoad()
            maxConcurrentOperations = 2
        }.use { runtime ->
            assertEquals(8, runtime.workerThreads())
            assertEquals(2, runtime.maxConcurrentOperations())
        }
    }

    /** Ordinary, sustained and explicitly configured budgets must match Java in both setter orders. */
    @Test
    fun automaticBudgetsFollowLockChangesInTheDsl() {
        val aligned = 64.MiB + 65_535.bytes
        argon2Runtime {
            assertEquals(128.MiB + 126.bytes, maxCachedMemory)
            workspaceMemoryLock = MemoryLock.BEST_EFFORT
            assertEquals(aligned * 2, maxCachedMemory)
            assertEquals(256.MiB + 131_070.bytes, workspaceMemoryBudget)
            sustainedLoad()
            assertEquals(aligned * 4, workspaceMemoryBudget)
            assertEquals(workspaceMemoryBudget, maxCachedMemory)
            workspaceMemoryLock = MemoryLock.OFF
            assertEquals(256.MiB + 252.bytes, workspaceMemoryBudget)
            workspaceMemoryLock = MemoryLock.REQUIRED
        }.use { runtime ->
            assertEquals(aligned * 4, runtime.workspaceMemoryBudget)
            assertEquals(runtime.workspaceMemoryBudget, runtime.maxCachedMemory)
        }
    }

    /** An explicit limit survives a lock change until automatic sizing is restored. */
    @Test
    fun ordinaryBudgetResetUsesCurrentLockPolicy() {
        argon2Runtime {
            workspaceMemoryBudget = 256.MiB
            workspaceMemoryLock = MemoryLock.REQUIRED
            assertEquals(256.MiB, workspaceMemoryBudget)
            workspaceMemoryBudget = MemorySize.AUTOMATIC
            assertEquals(256.MiB + 131_070.bytes, workspaceMemoryBudget)
        }.use { runtime ->
            assertEquals(256.MiB + 131_070.bytes, runtime.workspaceMemoryBudget)
            assertEquals(128.MiB + 131_070.bytes, runtime.maxCachedMemory)
        }
    }

    @Test
    fun runtimeBudgetFollowsPresetUnlessExplicit() {
        argon2Runtime {
            assertEquals(256.MiB + 126.bytes, workspaceMemoryBudget)
            sustainedLoad()
            assertEquals(256.MiB + 252.bytes, workspaceMemoryBudget)
        }.use { runtime ->
            assertEquals(256.MiB + 252.bytes, runtime.workspaceMemoryBudget)
            assertEquals(256.MiB + 252.bytes, runtime.maxCachedMemory)
        }
        argon2Runtime {
            workspaceMemoryBudget = 256.MiB
            sustainedLoad()
        }.use { runtime ->
            assertEquals(256.MiB, runtime.workspaceMemoryBudget)
            assertEquals(256.MiB, runtime.maxCachedMemory)
        }
        argon2Runtime { }.use { runtime ->
            assertEquals(256.MiB + 126.bytes, runtime.workspaceMemoryBudget)
            runtime.toBuilder().sustainedLoad().build().use { copy ->
                assertEquals(256.MiB + 252.bytes, copy.workspaceMemoryBudget)
            }
        }
    }

    /** Cache size follows final settings and explicit overrides survive preset selection. */
    @Test
    fun sustainedLoadResolvesCacheLimitsAndIdleTimeout() {
        argon2Runtime {
            workerThreads = 8
            sustainedLoad()
            maxConcurrentOperations = 2
            workspaceMemoryBudget = 17.MiB
            assertTrue(workspacePooling)
            assertEquals(2, maxCachedWorkspaces)
            assertEquals(17.MiB, maxCachedMemory)
        }.use { runtime ->
            assertTrue(runtime.workspacePooling)
            assertEquals(2, runtime.maxCachedWorkspaces)
            assertEquals(17.MiB, runtime.maxCachedMemory)
            assertEquals(Argon2Runtime.DEFAULT_WORKSPACE_IDLE_TIMEOUT, runtime.workspaceIdleTimeout)
            runtime.toBuilder().workspaceMemoryBudget(23.MiB).build().use { resized ->
                assertEquals(23.MiB, resized.maxCachedMemory)
            }
        }
        argon2Runtime {
            workspacePooling = false
            maxCachedWorkspaces = 1
            sustainedLoad()
            maxCachedMemory = 5.MiB
            workspaceIdleTimeout = Duration.ZERO
        }.use { runtime ->
            assertFalse(runtime.workspacePooling)
            assertEquals(1, runtime.maxCachedWorkspaces)
            assertEquals(5.MiB, runtime.maxCachedMemory)
            assertEquals(Duration.ZERO, runtime.workspaceIdleTimeout)
        }
    }

    @Test
    fun sustainedLoadAndTelemetryMirrorTheJavaContract() {
        val reports = mutableListOf<OperationReport>()
        argon2Runtime {
            workerThreads = 4
            sustainedLoad()
            listener = object : Argon2Listener {
                override fun onCompleted(report: OperationReport) { reports.add(report) }
            }
        }.use { pool ->
            assertEquals(WorkerScheduling.ISOLATED, pool.workerScheduling())
            assertEquals(2, pool.maxConcurrentOperations())
            val engine = argon2 { runtime = pool; memory = 64.KiB }
            val record = engine.hashParsed(byteArrayOf(1, 2, 3))
            assertEquals(record.encode().length, record.encodedLength)
            assertEquals(0, pool.queuedOperations)
            val report = reports.single()
            assertTrue(report.queueTime().isZero)
            assertFalse(report.waitedInQueue)
            assertEquals(report.admissionTime(), report.admissionOverhead)
            assertEquals(report.admissionTime() + report.executionTime() + report.releaseTime(), report.totalTime)
        }
    }

    @Test
    fun runtimeDefaultsAndWorkspaceChargesMatchJava() {
        withRuntime({ workspaceMemoryLock = MemoryLock.BEST_EFFORT }) { pool ->
            assertEquals(Argon2Runtime.defaultWorkerThreads(), pool.workerThreads())
            val engine = argon2 { runtime = pool; memory = 64.KiB }
            assertEquals(pool.workspaceCharge(engine.parameters()), engine.workspaceCharge)
            engine.withWorkspace { space ->
                val current = pool.statistics()
                assertEquals(space.size, current.workspaceSize)
                assertEquals(space.allocationSize, engine.workspaceCharge)
                assertEquals(space.allocationSize - space.size, current.workspaceOverhead)
            }
            assertEquals(0.bytes, pool.statistics().workspaceOverhead)
            val input = "verified".toCharArray()
            val replacement = assertNotNull(engine.writeAfterAuthentication(input).replacementOrNull)
            assertTrue(engine.verify(input, replacement))
        }
    }

    @Test
    fun privateCacheConfigurationAndSnapshot() {
        val mode = WorkerScheduling.ISOLATED
        withRuntime({
            workerScheduling = mode
            workerThreads = 4
            maxConcurrentOperations = 2
            workspacePooling = true
            maxCachedWorkspaces = 1
            maxCachedMemory = 2.MiB
        }) { pool ->
            assertEquals(mode, pool.workerScheduling())
            assertEquals(0L, pool.workspaceCacheStats.unusedCheckouts())
            val engine = argon2id { runtime = pool; memory = 64.KiB }
            val input = "example".toCharArray()
            assertTrue(engine.verify(input, engine.hash(input)))
            assertEquals(1L, pool.workspaceCacheStats.hits())
            assertEquals(1, pool.workspaceCacheStats.idleWorkspaces())
        }
    }

    /** Late worker changes resize only automatic settings, including after copying to Java. */
    @Test
    fun sustainedLoadIsOrderIndependent() {
        argon2Runtime {
            sustainedLoad()
            workerThreads = 6
            assertEquals(2, maxConcurrentOperations)
            assertEquals(2, maxCachedWorkspaces)
        }.use { runtime ->
            assertEquals(2, runtime.maxConcurrentOperations())
            runtime.toBuilder().workerThreads(8).build().use { resized ->
                assertEquals(4, resized.maxConcurrentOperations())
                assertEquals(4, resized.maxCachedWorkspaces)
            }
        }
        argon2Runtime {
            workerScheduling = WorkerScheduling.SHARED
            maxConcurrentOperations = 3
            sustainedLoad()
            workerThreads = 8
            assertEquals(3, maxConcurrentOperations)
            assertEquals(WorkerScheduling.SHARED, workerScheduling)
        }.use { runtime ->
            assertEquals(3, runtime.maxConcurrentOperations())
            assertEquals(WorkerScheduling.SHARED, runtime.workerScheduling())
        }
    }

    @Test
    fun automaticRuntimeSettingsWorkInTheDslAndCopiedBuilders() {
        argon2Runtime {
            workerThreads = 3
            workerScheduling = WorkerScheduling.SHARED
            maxConcurrentOperations = 1
            workspaceMemoryBudget = 16.MiB
            workspacePooling = false
            maxCachedWorkspaces = 1
            maxCachedMemory = 5.MiB
            workerThreads(AUTOMATIC)
            workerScheduling(AUTOMATIC)
            maxConcurrentOperations(AUTOMATIC)
            workspaceMemoryBudget = MemorySize.AUTOMATIC
            workspacePooling(AUTOMATIC)
            maxCachedWorkspaces(AUTOMATIC)
            maxCachedMemory(AUTOMATIC)
            sustainedLoad()
            assertEquals(Argon2Runtime.sustainedLoadWorkerThreads(), workerThreads)
            assertEquals(WorkerScheduling.ISOLATED, workerScheduling)
            workerThreads = 6
            assertEquals(2, maxConcurrentOperations)
            assertEquals(2, maxCachedWorkspaces)
            assertEquals(256.MiB + 252.bytes, maxCachedMemory)
            assertTrue(workspacePooling)
            maxConcurrentOperations = 1
        }.use { original ->
            original.copy { maxConcurrentOperations(AUTOMATIC).workerThreads(8) }.use { resized ->
                assertEquals(4, resized.maxConcurrentOperations())
                assertEquals(4, resized.maxCachedWorkspaces)
                assertEquals(256.MiB + 252.bytes, resized.workspaceMemoryBudget)
                assertTrue(resized.workspacePooling)
            }
            assertEquals(1, original.maxConcurrentOperations())
            assertFalse(original.isClosed)
        }
    }

    /** Switching defaults works on both the Kotlin DSL and copied Java builders. */
    @Test
    fun sustainedLoadCanBeDisabledAndReenabled() {
        argon2Runtime {
            workerThreads = 2
            sustainedLoad()
            sustainedLoad(false)
            assertEquals(WorkerScheduling.SHARED, workerScheduling)
            assertEquals(256.MiB + 126.bytes, workspaceMemoryBudget)
            assertFalse(workspacePooling)
            maxCachedWorkspaces = 1
            sustainedLoad(true)
        }.use { original ->
            assertTrue(original.workspacePooling)
            original.copy { sustainedLoad(false) }.use { copy ->
                assertFalse(copy.workspacePooling)
                assertEquals(WorkerScheduling.SHARED, copy.workerScheduling())
                assertEquals(256.MiB + 126.bytes, copy.workspaceMemoryBudget)
                assertEquals(2, copy.workerThreads())
                assertEquals(1, copy.maxCachedWorkspaces)
            }
        }
        argon2Runtime { sustainedLoad(); sustainedLoad(false) }.use { assertFalse(it.workspacePooling) }
    }

    /** Java runtime limits also apply to the Kotlin DSL. */
    @Test
    fun oversizedRuntimeSettingsRejectWithTheSettingName() {
        val overflow = Duration.ofNanos(Long.MAX_VALUE).plusNanos(1)
        val invalid = mapOf<String, Argon2RuntimeConfig.() -> Unit>(
            "admissionTimeout" to { admissionTimeout = overflow },
            "workspaceIdleTimeout" to { workspaceIdleTimeout = overflow },
            "workspaceMemoryBudget" to { workspaceMemoryBudget = 0.bytes },
            "maxCachedMemory" to { maxCachedMemory = 0.bytes },
        )
        for ([setting, configure] in invalid) {
            val error = assertFailsWith<IllegalArgumentException> { argon2Runtime(configure).close() }
            assertContains(checkNotNull(error.message), setting)
        }
    }
}
