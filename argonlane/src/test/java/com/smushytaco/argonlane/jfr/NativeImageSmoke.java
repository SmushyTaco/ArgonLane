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

package com.smushytaco.argonlane.jfr;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.Argon2ParameterFields;
import com.smushytaco.argonlane.config.Argon2Parameters;
import com.smushytaco.argonlane.exception.AdmissionTimeoutException;
import com.smushytaco.argonlane.exception.MemoryLockException;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.*;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.password.PasswordBuffers;
import com.smushytaco.argonlane.password.PasswordHash;
import com.smushytaco.argonlane.platform.FailureReason;
import com.smushytaco.argonlane.platform.MemoryLockStatus;
import org.jspecify.annotations.NullMarked;

import java.lang.foreign.Arena;
import java.lang.foreign.ValueLayout;
import java.time.Duration;
import java.util.Arrays;

import static com.smushytaco.argonlane.memory.Automatic.AUTOMATIC;

/** Exercises all six event paths without linking the workload itself to JFR or JUnit. */
@NullMarked
public final class NativeImageSmoke {
    private NativeImageSmoke() {}

    /**
     * Runs in a fresh JVM or native executable to include the initial bridge load.
     *
     */
    public static void main() {
        var diagnostic = Argon2Runtime.diagnostics();
        if (!diagnostic.available() || !diagnostic.nativeAccessEnabled())
            throw new AssertionError("Native initialization failed " + diagnostic.failureReason());
        try (var arena = Arena.ofConfined()) {
            var range = arena.allocate(5).fill((byte) 3);
            PasswordBuffers.wipe(range.asSlice(1, 3));
            if (!Arrays.equals(new byte[]{3, 0, 0, 0, 3}, range.toArray(ValueLayout.JAVA_BYTE)))
                throw new AssertionError("Native erasure did not respect slice bounds");
        }
        var params = Argon2Parameters.builder().memory(MemorySize.ofMiB(1)).iterations(2).parallelism(2).build();
        var password = new byte[] {1, 0, 2, 3};
        var salt = new byte[16];
        var out = new byte[32];
        try (var runtime = Argon2Runtime.builder()
                        .workerThreads(2)
                        .workspaceMemoryBudget(MemorySize.parse("(512 KiB + 512 KiB) * 2"))
                        .admissionTimeout(Duration.ofMillis(5))
                        .build();
                var memory = runtime.allocateWorkspace(params)) {
            var engine = Argon2.builder().runtime(runtime).parameters(params).build();
            engine.deriveKeyInto(password, salt, out, memory);
            byte[] first = out.clone();
            try {
                Arrays.fill(out, (byte) 0);
                engine.deriveKeyInto(password, salt, out, memory);
                if (!Arrays.equals(first, out)) throw new AssertionError("Derivation changed");
                // A separate admission exercises private confined scratch even while the reservation is live.
                try (var fresh = Argon2Runtime.builder().workerThreads(2).build()) {
                    Arrays.fill(out, (byte) 0);
                    var privateEngine = engine.toBuilder().runtime(fresh).build();
                    privateEngine.deriveKeyInto(password, salt, out);
                    if (!privateEngine.verifyRaw(password, salt, out))
                        throw new AssertionError("Packed verification failed");
                    if (privateEngine.verifyRaw(new byte[257], salt, out))
                        throw new AssertionError("Extended staging accepted a mismatch");
                    if (!Arrays.equals(first, out)) throw new AssertionError("Confined derivation changed");
                }
            } finally {
                Arrays.fill(first, (byte) 0);
            }

            // Two padded 1 MiB workspaces exceed the 2 MiB budget. No scheduler race or sleep is needed.
            try {
                engine.deriveKeyInto(password, salt, out);
                throw new AssertionError("Unreserved operation passed admission");
            } catch (AdmissionTimeoutException timeout) {
                if (timeout.reason() != FailureReason.TIMEOUT) throw timeout;
            }

            // An unlocked workspace is always rejected by a runtime requiring locked pages.
            try (var strict = Argon2Runtime.builder().workerThreads(1)
                    .workspaceMemoryLock(MemoryLock.REQUIRED).adjustMemoryLockLimits(true)
                    .workspaceMemoryBudget(MemorySize.ofMiB(2)).build();
                    var unlocked = Argon2Workspace.allocate(params)) {
                var limits = strict.memoryLockDiagnostics();
                if (!limits.query().succeeded() || limits.limits().isEmpty()
                        || !limits.requestedAllowance().equals(strict.workspaceMemoryBudget())
                        || strict.memoryLockAdjustment().status() == MemoryLockStatus.NOT_REQUESTED
                        || strict.probeMemoryLock(params).status() == MemoryLockStatus.NOT_REQUESTED)
                    throw new AssertionError("Missing lock diagnostics");
                var other = engine.toBuilder().runtime(strict).build();
                try {
                    other.deriveKeyInto(password, salt, out, unlocked);
                    throw new AssertionError("Unlocked storage accepted");
                } catch (MemoryLockException failure) {
                    if (failure.reason() != FailureReason.MEMORY_LOCK) throw failure;
                }
            }
        } finally {
            Arrays.fill(password, (byte) 0);
            Arrays.fill(out, (byte) 0);
        }
        // Exercise the high-level API in the same executable as the telemetry checks.
        try (var runtime = Argon2Runtime.builder().workerThreads(1)
                .maxConcurrentOperations(AUTOMATIC).workerScheduling(AUTOMATIC)
                .workspacePooling(AUTOMATIC).maxCachedWorkspaces(AUTOMATIC)
                .workspaceMemoryBudget(MemoryBudgetSetting.parse("unlimited"))
                .maxCachedMemory(MemoryBudgetSetting.parse("automatic"))
                .memoryLockAllowance(MemoryLockAllowance.parse("automatic"))
                .sensitiveMemoryBudget(MemoryBudget.parse("unlimited"))
                .temporaryMemoryBudget(MemorySize.ofMiB(1))
                .pepperMemoryBudget(MemorySize.ofKiB(64))
                .derivedKeyMemoryBudget(MemorySize.ofKiB(64))
                .temporaryMemoryLock(MemoryLock.BEST_EFFORT)
                .pepperMemoryLock(MemoryLock.BEST_EFFORT)
                .derivedKeyMemoryLock(MemoryLock.BEST_EFFORT).build()) {
            if (!runtime.workspaceMemoryBudget().isUnlimited()
                    || runtime.maxCachedWorkspaces() != Argon2Runtime.DEFAULT_MAX_CACHED_WORKSPACES
                    || runtime.workspacePooling()
                    || runtime.maxCachedMemorySetting() != AUTOMATIC
                    || runtime.memoryLockAllowance() != MemorySize.AUTOMATIC)
                throw new AssertionError("Budget settings did not round trip");
            var engine = Argon2.builder().parameters(params).runtime(runtime).build();
            char[] input = "synthetic".toCharArray();
            try {
                engine.validatePasswordHashing();
                try (var pepper = runtime.copySecret(salt);
                        var key = engine.withSecret(pepper).deriveSecret(input, salt, 32)) {
                    if (key.memoryLockResult().status() == MemoryLockStatus.NOT_REQUESTED
                            || runtime.pepperMemoryStats().reservedMemory().toBytes() == 0
                            || runtime.derivedKeyMemoryStats().reservedMemory().toBytes() == 0
                            || runtime.temporaryMemoryStats().reservedMemory().toBytes() != 0)
                        throw new AssertionError("Missing sensitive lock outcome");
                }
                if (runtime.sensitiveMemoryStats().reservedMemory().toBytes() != 0)
                    throw new AssertionError("Leaked sensitive allocation");
                var stored = engine.hashParsed(input);
                var assessment = engine.assessRehash(stored);
                var versionless = PasswordHash.parse(
                        stored.encode().replace("$v=" + params.version().number(), ""));
                if (versionless.hasExplicitVersion() || !versionless.parameters(params.version()).equals(stored.parameters()))
                    throw new AssertionError("Unexpected PHC revision");
                if (!versionless.fields().equals(params.fields())
                        || !versionless.fields().equals(Argon2ParameterFields.parse(params.encodeParams())))
                    throw new AssertionError("Unexpected PHC parameter fields");
                if (versionless.memory().toKiBExact() != stored.memory().toKiBExact() || versionless.tagLength() != stored.tagLength()
                        || versionless.saltLength() != stored.saltLength())
                    throw new AssertionError("Unexpected PHC metadata");
                var result = PasswordMigration.within(engine).verifyAndMigrate(input, stored);
                if (result.status() != MigrationStatus.CURRENT || !assessment.equals(result.assessment().orElseThrow())
                        || assessment.recommended() || assessment.wouldDowngrade() || !assessment.reductions().isEmpty())
                    throw new AssertionError("Unexpected migration outcome");
            } finally {
                Arrays.fill(input, '\0');
            }
        }
    }
}
