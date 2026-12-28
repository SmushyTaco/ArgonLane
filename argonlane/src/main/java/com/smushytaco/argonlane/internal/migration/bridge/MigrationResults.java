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

import com.smushytaco.argonlane.migration.MigrationResult;
import com.smushytaco.argonlane.migration.MigrationStatus;
import com.smushytaco.argonlane.migration.RehashAssessment;
import com.smushytaco.argonlane.password.PasswordWriteResult;
import org.jspecify.annotations.Nullable;

import java.util.Optional;
import java.util.Set;

/** Converts authenticated writes and adapts their encoded replacement for Spring routing. */
public final class MigrationResults {
    private MigrationResults() {}

    /**
     * Carries the comparison into a planned write, including when writing was deferred.
     * @param write result of writing the selected profile
     * @param assessment source and destination comparison
     * @param retained whether the plan selected the original costs
     * @return migration outcome with retention recorded only for a completed write
     */
    public static MigrationResult planned(PasswordWriteResult write, RehashAssessment assessment, boolean retained) {
        return fromWrite(write, assessment, retained, "");
    }

    /**
     * Adapts an authenticated external credential without claiming a profile comparison.
     * @param write destination write result
     * @param prefix target encoder prefix
     * @return migration outcome with a prefixed replacement when present
     */
    public static MigrationResult legacy(PasswordWriteResult write, String prefix) {
        return fromWrite(write, null, false, prefix);
    }

    private static MigrationResult fromWrite(PasswordWriteResult write, @Nullable RehashAssessment assessment,
            boolean retained, String prefix) {
        var replacement = write.replacement();
        if (!prefix.isEmpty() && replacement.isPresent()) replacement = Optional.of(prefix + replacement.orElseThrow());
        return new MigrationResult(write.written() ? MigrationStatus.MIGRATED : MigrationStatus.DEFERRED,
                replacement, write.deferralReason(), write.violation(), write.admissionFailure(),
                assessment == null ? Set.of() : assessment.reductions(), write.written() && retained,
                Optional.ofNullable(assessment));
    }

    /**
     * Adds an encoder prefix without changing any details of the migration decision.
     * @param result original outcome
     * @param prefix destination encoder prefix
     * @return the original outcome when no replacement is present, otherwise the routed outcome
     */
    public static MigrationResult prefixed(MigrationResult result, String prefix) {
        if (result.replacement().isEmpty()) return result;
        return new MigrationResult(result.status(), Optional.of(prefix + result.replacement().orElseThrow()),
                result.deferralReason(), result.violation(), result.admissionFailure(),
                result.reductions(), result.retainedProfile(), result.assessment());
    }
}
