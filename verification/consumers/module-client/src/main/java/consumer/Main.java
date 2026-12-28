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

package consumer;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.memory.*;
import com.smushytaco.argonlane.migration.*;
import com.smushytaco.argonlane.password.VerificationOutcome;

import java.security.Provider;
import java.util.List;
import java.util.ServiceLoader;

import static com.smushytaco.argonlane.memory.Automatic.AUTOMATIC;

/** Runs a round trip through the staged library. */
public final class Main {
    private Main() {}

    /**
     * Checks the installed provider and exercises native extraction and verification.
     *
     * @param args expected ArgonLane release version
     */
    @SuppressWarnings("UnnecessaryLocalVariable")
    static void main(String[] args) {
        var provider =
                ServiceLoader.load(Provider.class).stream()
                        .filter(p -> p.type().getName().endsWith(".ArgonLaneProvider"))
                        .findFirst()
                        .orElseThrow()
                        .get();
        if (!args[0].equals(provider.getVersionStr())) {
            throw new AssertionError("Expected ArgonLane " + args[0] + ", got " + provider.getVersionStr());
        }
        if (provider.getService("KDF", "Argon2id") == null) throw new AssertionError();
        var mutable = MutableMemoryBudget.parse("1 MiB * 3");
        if (!(mutable instanceof MutableMemorySize amount)) throw new AssertionError("Expected a finite budget");
        var automatic = MutableMemoryLockAllowance.parse("automatic");
        if (automatic != MutableMemorySize.AUTOMATIC
                || MutableMemoryBudgetSetting.parse("unlimited") != MutableMemorySize.UNLIMITED)
            throw new AssertionError("Unexpected memory token");
        MemoryBudgetInput limit = mutable;
        MemoryLockAllowanceInput allowance = automatic;
        MutableMemoryBudget copy = limit.toMutable();
        MutableMemoryLockAllowance preset = allowance.toMutable();
        var snapshot = mutable.finiteSize().orElseThrow();
        try (var runtime = Argon2Runtime.builder().workerThreads(6).sustainedLoad()
                .sensitiveMemoryBudget(limit.toImmutable()).memoryLockAllowance(allowance.toImmutable())
                .maxConcurrentOperations(AUTOMATIC).maxCachedWorkspaces(AUTOMATIC)
                .maxCachedMemory(AUTOMATIC).build()) {
            amount.clear();
            if (!limit.finiteAmount().orElseThrow().isZero()
                    || !snapshot.equals(copy.toImmutable()) || preset != AUTOMATIC
                    || !snapshot.equals(MemorySize.ofMiB(3))
                    || !runtime.sensitiveMemoryBudget().equals(snapshot)
                    || automatic.finiteSize().isPresent()
                    || !runtime.memoryLockAllowance().isAutomatic())
                throw new AssertionError("Unexpected memory input snapshot");
            if (runtime.maxCachedWorkspaces() != 2 || runtime.maxCachedMemorySetting() != AUTOMATIC)
                throw new AssertionError("Unexpected automatic cache settings");
        }
        var engine = Argon2.builder().memory(MemorySize.ofMiB(1)).build();
        var input = "example".toCharArray();
        var stored = engine.hash(input);
        if (!engine.verify(input, stored)) throw new AssertionError();
        var target = engine.toBuilder().iterations(engine.parameters().iterations() + 1).build();
        CostComparison comparison = target.assessRehash(stored);
        if (comparison.wouldDowngrade()) throw new AssertionError("Unexpected proposed reduction");
        var upgrade = target.verifyAndRehash(input, stored);
        VerificationOutcome verification = upgrade;
        if (!verification.matches() || verification.unmappable() || verification.violation().isPresent())
            throw new AssertionError("Unexpected upgrade verification status");
        var report = MigrationReport.from(PasswordMigration.within(target).verifyAndMigrate(input, stored));
        MigrationDiagnostics diagnostics = report;
        if (diagnostics.deferralReason().isPresent() || diagnostics.violation().isPresent()
                || diagnostics.admissionFailure().isPresent())
            throw new AssertionError("Unexpected migration refusal");
        for (var outcome : List.<CostOutcome>of(upgrade, report)) {
            if (!outcome.replacementGenerated() || outcome.retainedProfile() || outcome.downgraded())
                throw new AssertionError("Expected an upgrade without reductions");
        }
    }
}
