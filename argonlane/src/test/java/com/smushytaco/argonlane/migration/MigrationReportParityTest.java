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

package com.smushytaco.argonlane.migration;

import com.smushytaco.argonlane.password.PasswordPolicyViolation;
import com.smushytaco.argonlane.platform.FailureReason;
import org.jspecify.annotations.NullMarked;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.*;

/** Checks the contract shared by core migration results and credential-free reports. */
@NullMarked
class MigrationReportParityTest {
    private static final List<Set<CostReduction>> REDUCTIONS = List.of(Set.of(), Set.of(CostReduction.MEMORY));

    /** Spring reports only authenticated outcomes. A replacement belongs exclusively to the core result. */
    @Test
    void authenticatedOutcomesAgreeOnValidationAndReductions() {
        var outcomes = outcomes();
        var assessments = assessments();
        int checked = 0;
        int accepted = 0;
        for (var outcome : outcomes) {
            for (var assessment : assessments) {
                // Vary the summary independently to include contradictions with the assessment.
                for (var reductions : REDUCTIONS) {
                    for (boolean retained : List.of(false, true)) {
                        var input = new Input(outcome, assessment, reductions, retained);
                        if (input.checkParity()) accepted++;
                        checked++;
                    }
                }
            }
        }
        // Guard against accidentally shrinking the matrix or both constructors rejecting every case.
        assertEquals(17_952, checked);
        assertEquals(92, accepted);
    }

    /** Combines every deferral reason with representative source, destination and admission details. */
    @SuppressWarnings("ExtractMethodRecommender")
    private static List<Outcome> outcomes() {
        var reasons = new ArrayList<Optional<MigrationDeferralReason>>();
        reasons.add(Optional.empty());
        for (var reason : MigrationDeferralReason.values()) reasons.add(Optional.of(reason));
        var violations = List.of(Optional.<PasswordPolicyViolation>empty(), Optional.of(PasswordPolicyViolation.PASSWORD_LENGTH),
                Optional.of(PasswordPolicyViolation.MEMORY_COST), Optional.of(PasswordPolicyViolation.MISSING_VERSION));
        var admissions = List.of(Optional.<FailureReason>empty(), Optional.of(FailureReason.TIMEOUT));
        var outcomes = new ArrayList<Outcome>();
        for (var status : List.of(MigrationStatus.CURRENT, MigrationStatus.MIGRATED, MigrationStatus.DEFERRED)) {
            for (var reason : reasons) {
                for (var violation : violations) {
                    for (var admission : admissions) {
                        outcomes.add(new Outcome(status, reason, violation, admission));
                    }
                }
            }
        }
        return outcomes;
    }

    /** Builds all 16 comparison fixtures explicitly so invalid assessments fail during setup. */
    private static List<Optional<RehashAssessment>> assessments() {
        var assessments = new ArrayList<Optional<RehashAssessment>>();
        assessments.add(Optional.empty());
        for (var reductions : REDUCTIONS) {
            assessments.add(Optional.of(new RehashAssessment(Set.of(), false, reductions)));
            assessments.add(Optional.of(new RehashAssessment(Set.of(RehashReason.CHARSET_CHANGE), false, reductions)));
            for (var reasons : List.of(Set.of(RehashReason.KEY_ROTATION), Set.of(RehashReason.ENGINE_CHANGE),
                    Set.of(RehashReason.CUSTOM_POLICY), Set.of(RehashReason.KEY_ROTATION, RehashReason.CUSTOM_POLICY),
                    Set.of(RehashReason.KEY_ROTATION, RehashReason.ENGINE_CHANGE))) {
                assessments.add(Optional.of(new RehashAssessment(reasons, true, reductions)));
            }
        }
        for (var reason : List.of(RehashReason.ROUTE_CHANGE, RehashReason.CHARSET_CHANGE)) {
            assessments.add(Optional.of(new RehashAssessment(Set.of(reason), true, Set.of())));
        }
        return assessments;
    }

    /** Shared outcome fields independent of the proposed profile change. */
    @SuppressWarnings("java:S6665")
    private record Outcome(MigrationStatus status, Optional<MigrationDeferralReason> reason,
            Optional<PasswordPolicyViolation> violation, Optional<FailureReason> admission) {}

    /** One combination of constructor arguments, included in assertion failures for reproduction. */
    @SuppressWarnings("java:S6665")
    private record Input(Outcome outcome, Optional<RehashAssessment> assessment,
            Set<CostReduction> reductions, boolean retained) {
        /** Returns whether both constructors accepted this combination. */
        boolean checkParity() {
            var replacement = outcome.status == MigrationStatus.MIGRATED
                    ? Optional.of("replacement") : Optional.<String>empty();
            MigrationResult result;
            Supplier<String> context = this::toString;
            try {
                result = new MigrationResult(outcome.status, replacement, outcome.reason, outcome.violation,
                        outcome.admission, reductions, retained, assessment);
            } catch (IllegalArgumentException _) {
                assertThrows(IllegalArgumentException.class, this::report, context);
                return false;
            }
            var report = assertDoesNotThrow(this::report, context);
            assertEquals(report, MigrationReport.from(result), context);
            // Derive the expected result from the actual replacement, independently of the shared helper.
            Set<CostReduction> applied = replacement.isEmpty() || retained ? Set.of() : reductions;
            for (CostOutcome view : List.of(result, report)) {
                assertEquals(replacement.isPresent(), view.replacementGenerated(), context);
                assertEquals(retained, view.retainedProfile(), context);
                assertEquals(reductions, view.reductions(), context);
                assertEquals(!reductions.isEmpty(), view.wouldDowngrade(), context);
                assertEquals(applied, view.appliedReductions(), context);
                assertEquals(!applied.isEmpty(), view.downgraded(), context);
            }
            return true;
        }

        /** Creates the report from the original inputs without relying on the core result. */
        private MigrationReport report() {
            return new MigrationReport(outcome.status, outcome.reason, outcome.violation, outcome.admission,
                    reductions, retained, assessment);
        }
    }
}
