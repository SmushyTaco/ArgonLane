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

import com.smushytaco.argonlane.Argon2;
import com.smushytaco.argonlane.config.Version;
import com.smushytaco.argonlane.internal.Passwords;
import com.smushytaco.argonlane.password.PasswordEncoding;
import com.smushytaco.argonlane.password.PasswordHash;
import org.jspecify.annotations.NullMarked;

/** Exercises individual planning steps before migration preflight or explicit approval. */
@NullMarked
public final class RehashPlanFixture {
    private RehashPlanFixture() {}

    /**
     * Builds a UTF-8 plan before the route enforces its permissions and destination preflight.
     *
     * @param writer destination engine
     * @param stored parsed source record
     * @param revision source revision to confirm or supply
     * @return plan with the selected write identifier
     * @throws IllegalArgumentException if the revision conflicts with the record
     */
    public static RehashPlan plan(Argon2 writer, PasswordHash stored, Version revision) {
        var source = stored.parameters(revision);
        var passwords = new Passwords(writer);
        var target = passwords.writeParameters(writer.parameters(), false);
        return passwords.plan(stored, source, target, MigrationIntent.NONE, PasswordEncoding.UTF_8, PasswordEncoding.UTF_8);
    }

    /** Applies the same explicit cost-reduction approval as a migration route. */
    public static RehashPlan approve(RehashPlan plan) {
        return plan.withApprovedCostReduction();
    }
}
