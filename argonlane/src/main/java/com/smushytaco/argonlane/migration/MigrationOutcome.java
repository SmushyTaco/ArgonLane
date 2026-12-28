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

import java.util.Optional;

/**
 * Shared observations about an attempted credential migration. A {@link MigrationResult}
 * may contain a replacement awaiting storage. Use {@link MigrationReport#from(MigrationResult)}
 * to create a credential-free summary of an authenticated result for observers.
 * A summary alone does not establish that a replacement was persisted.
 */
public sealed interface MigrationOutcome extends CostOutcome, MigrationDiagnostics permits MigrationResult, MigrationReport {
    /**
     * Returns the migration status.
     *
     * @return the outcome of authentication and migration
     */
    MigrationStatus status();

    /**
     * Returns the assessment that informed the migration decision.
     *
     * @return the original comparison when available, even if the write was deferred
     */
    Optional<RehashAssessment> assessment();

    /**
     * Reports generation even when a credential-free report omits the replacement.
     *
     * @return true exactly for {@link MigrationStatus#MIGRATED}
     */
    @Override
    default boolean replacementGenerated() {
        return status() == MigrationStatus.MIGRATED;
    }
}
