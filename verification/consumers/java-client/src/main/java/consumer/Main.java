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
import com.smushytaco.argonlane.config.Argon2ParameterFields;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.lowlevel.Argon2Blocks;
import com.smushytaco.argonlane.lowlevel.Argon2Workspace;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.*;
import com.smushytaco.argonlane.password.PasswordBuffers;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.password.PasswordProfile;
import com.smushytaco.argonlane.password.PasswordWriteResult;

import java.lang.foreign.Arena;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/** Runs a round trip through the staged library. */
public final class Main {
    private Main() {}

    /** Exercises native extraction and verification. */
    @SuppressWarnings("DataFlowIssue")
    static void main() {
        var engine = Argon2.builder().memory(MemorySize.ofMiB(1)).build();
        var parameters = engine.parameters();
        try (var arena = Arena.ofConfined();
                var workspace = Argon2Workspace.wrap(arena.allocate(
                        parameters.workspaceSize().toBytes(), Argon2Blocks.BLOCK_ALIGNMENT))) {
            if (workspace.blockCount() != parameters.blockCount()) throw new AssertionError("Unexpected block count");
        }
        var input = "example".toCharArray();
        var stored = engine.hashParsed(input);
        var policy = VerificationPolicy.builder().maxMemory(MemorySize.ofMiB(1)).maxPasswordSize(MemorySize.ofBytes(1)).build();
        var limited = engine.toBuilder().verificationPolicy(policy).build();
        if (limited.verifyAndRehash(input, stored).violation().orElseThrow() != PasswordPolicyViolation.PASSWORD_LENGTH)
            throw new AssertionError("Missing verification diagnostic");
        if (!engine.verify(input, stored)) throw new AssertionError();
        byte[] tag = stored.tag();
        try {
            if (!engine.verifyRaw(input, StandardCharsets.UTF_8, stored.salt(), tag))
                throw new AssertionError("Raw tag mismatch");
        } finally {
            PasswordBuffers.wipe(tag);
        }
        var measured = engine.calibrateIterations(Duration.ofSeconds(1), parameters.iterations());
        if (measured.iterations() != parameters.iterations()) throw new AssertionError("Iteration ceiling changed");
        PasswordWriteResult write = engine.writeAfterAuthentication(input);
        if (!write.written() || write.deferralReason().isPresent() || write.admissionFailure().isPresent()
                || write.violation().isPresent() || !engine.verify(input, write.replacement().orElseThrow()))
            throw new AssertionError("Invalid replacement");
        var sourceVersion = stored.explicitVersion().orElseThrow();
        if (engine.needsRehash(stored.encode(), sourceVersion) || engine.assessRehash(stored.encode(), sourceVersion).recommended())
            throw new AssertionError("Unexpected recommendation for current PHC text");
        var fields = Argon2ParameterFields.parse(stored.fields().encode());
        var resolved = fields.resolve(stored.algorithm(), sourceVersion,
                stored.parameters().outputLength());
        if (!stored.parameters().equals(resolved)) throw new AssertionError("Parameter fields changed");
        var latin = StandardCharsets.ISO_8859_1;
        var utf = StandardCharsets.UTF_8;
        var legacy = new char[]{0xe9};
        try {
            var legacyHash = engine.hashParsed(legacy, latin);
            var updated = PasswordMigration.within(engine, latin, utf).verifyAndMigrate(legacy, legacyHash);
            if (!engine.verifyDetailed(legacy, utf, updated.replacement().orElseThrow()).matches())
                throw new AssertionError("Charset migration failed");
        } finally {
            PasswordBuffers.wipe(legacy);
        }
        var migration = PasswordMigration.within(engine);
        var rerouted = migration.toBuilder().destination(engine.toBuilder().build()).routeChanged(true).build();
        var changes = rerouted.planRehash(stored).plan().orElseThrow().assessment();
        if (!changes.migrationIntent().engineChangeRequested() || !changes.migrationIntent().routeChangeRequested())
            throw new AssertionError("Missing migration intent");
        if (!changes.migrationRequested() || !changes.engineChanged() || !changes.routeChanged() || changes.charsetChanged())
            throw new AssertionError("Expected only an engine and route change");
        var result = migration.verifyAndMigrate(input, stored);
        MigrationOutcome outcome = MigrationReport.from(result);
        boolean summarized = switch (outcome) {
            case MigrationReport report -> report.assessment().equals(result.assessment());
            case MigrationResult _ -> false;
        };
        if (!summarized) throw new AssertionError("Missing credential-free comparison");
        if (!result.authenticated() || result.admissionFailure().isPresent()) throw new AssertionError();
        if (result.retainedProfile() || result.downgraded() || !result.appliedReductions().isEmpty())
            throw new AssertionError("Unexpected changes on a current record");
        if (result.wouldDowngrade() || !result.reductions().isEmpty()
                || stored.tagLength() != stored.parameters().outputLength().orElseThrow())
            throw new AssertionError("Unexpected authenticated comparison or tag length");
        if (migration.canUpgradeAutomatically(stored)) throw new AssertionError("Current record needs no rewrite");
        var decision = migration.planRehash(stored);
        if (decision.deferralReason().isPresent() || result.deferralReason().isPresent()
                || !decision.assessment().orElseThrow().equals(result.assessment().orElseThrow()))
            throw new AssertionError("Missing or inconsistent comparison");
        if (decision.status() != MigrationDecision.Status.CURRENT || decision.admissionFailure().isPresent())
            throw new AssertionError();
        if (decision.sourceViolation().isPresent()) throw new AssertionError("Unexpected source rejection");
        if (decision.wouldDowngrade() || !decision.reductions().isEmpty()
                || !stored.parameters(stored.explicitVersion().orElseThrow()).equals(stored.parameters()))
            throw new AssertionError("Unexpected profile comparison");
        var plan = decision.plan().orElseThrow();
        plan.validateReplacement();
        if (!plan.replacementProfile().equals(PasswordProfile.from(stored))
                || plan.hashIfRecommended(input).isPresent()) throw new AssertionError("Unexpected rehash");
    }
}
