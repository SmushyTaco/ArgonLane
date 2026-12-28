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

package com.smushytaco.argonlane.internal.migration.bridge;

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.config.VerificationPolicy;
import com.smushytaco.argonlane.memory.MemorySize;
import com.smushytaco.argonlane.migration.*;
import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.platform.FailureReason;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** Checks metadata preservation while adapting destination writes and Spring prefixes. */
@NullMarked
class MigrationResultsTest {
    private static final RehashAssessment ROTATION = new RehashAssessment(
            Set.of(RehashReason.KEY_ROTATION), true, Set.of(CostReduction.MEMORY));
    private final Argon2 engine = Argon2.builder().parallelism(1).memory(MemorySize.ofKiB(8)).iterations(1)
            .verificationPolicy(VerificationPolicy.builder().maxPasswordSize(MemorySize.ofBytes(1)).build()).build();

    /** A prefix changes only the external credential, including on a retained rotation. */
    @Test
    void preservesThePlannedProfileAndDistinguishesLegacyWrites() {
        var write = engine.writeAfterAuthentication(new byte[]{1});
        var planned = MigrationResults.planned(write, ROTATION, true);
        var routed = MigrationResults.prefixed(planned, "{id}");
        assertEquals(MigrationStatus.MIGRATED, routed.status());
        assertEquals("{id}" + write.replacement().orElseThrow(), routed.replacement().orElseThrow());
        assertEquals(write.replacement(), planned.replacement());
        assertSame(ROTATION, routed.assessment().orElseThrow());
        assertEquals(ROTATION.reductions(), routed.reductions());
        assertTrue(routed.retainedProfile());
        assertFalse(routed.downgraded());
        assertEquals(MigrationResult.migrated(routed.replacement().orElseThrow()),
                MigrationResults.legacy(write, "{id}"));
    }

    /** A deferred write keeps diagnostics and never claims that the plan was applied. */
    @Test
    void preservesRefusalsWithoutAddingAnEncoderPrefix() {
        var write = engine.writeAfterAuthentication(new byte[2]);
        var planned = MigrationResults.planned(write, ROTATION, true);
        assertEquals(MigrationDeferralReason.PASSWORD_TOO_LONG, planned.deferralReason().orElseThrow());
        assertEquals(PasswordPolicyViolation.PASSWORD_LENGTH, planned.violation().orElseThrow());
        assertSame(ROTATION, planned.assessment().orElseThrow());
        assertFalse(planned.retainedProfile());
        assertSame(planned, MigrationResults.prefixed(planned, "{id}"));
        assertEquals(MigrationResult.rejected(PasswordPolicyViolation.PASSWORD_LENGTH),
                MigrationResults.legacy(write, "{id}"));
        var busy = MigrationResult.admissionRejected(FailureReason.BUDGET_EXCEEDED);
        assertSame(busy, MigrationResults.prefixed(busy, "{id}"));
    }
}
