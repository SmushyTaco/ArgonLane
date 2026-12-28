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

package example;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.Argon2Runtime;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.memory.MutableMemoryBudgetSetting;
import com.smushytaco.argonlane.memory.MutableMemorySize;
import com.smushytaco.argonlane.migration.MigrationDecision;
import com.smushytaco.argonlane.migration.MigrationReport;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.password.PasswordBuffers;

import static com.smushytaco.argonlane.memory.Automatic.AUTOMATIC;

/** Runs a round trip through the Java library. */
public final class HashExample {
    private HashExample() {}

    /**
     * Checks a new credential against the same engine migration policy.
     */
    static void main() {
        var input = "example".toCharArray();
        var budget = MutableMemoryBudgetSetting.parse("4 MiB");
        if (budget instanceof MutableMemorySize size) {
            size.add(MemorySize.ofBytes(4 * 63L)); // Alignment headroom for four workspaces.
        }
        try (var runtime = Argon2Runtime.builder()
                .workspaceMemoryBudget(budget.toImmutable())
                .workerThreads(AUTOMATIC)
                .maxCachedWorkspaces(AUTOMATIC)
                .maxCachedMemory(AUTOMATIC)
                .build()) {
            var engine = Argon2.builder().runtime(runtime).memory(MemorySize.ofMiB(1)).build();
            var stored = engine.hashParsed(input);
            var migration = PasswordMigration.within(engine);
            var result = migration.verifyAndMigrate(input, stored);
            if (!result.authenticated()) throw new AssertionError();
            var report = MigrationReport.from(result);
            if (report.downgraded()) throw new AssertionError("Unexpected reduction");
            // The source profile is known to use Argon2 1.3.
            if (engine.needsRehash(stored, Version.V13)) throw new AssertionError("Unexpected rewrite");
            var decision = migration.planRehash(stored);
            if (decision.status() != MigrationDecision.Status.CURRENT) throw new AssertionError(decision.status());
        } finally {
            PasswordBuffers.wipe(input);
        }
    }
}
