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

package com.smushytaco.argonlane.spring;

import com.smushytaco.argonlane.migration.MigrationReport;

/**
 * Receives a credential-free core {@link MigrationReport} after Spring account checks succeed.
 * Implementations must be thread-safe. Runtime exceptions from observers are ignored.
 */
@FunctionalInterface
public interface MigrationListener {
    /**
     * Reports a successful login. Migrated credentials have already been persisted.
     *
     * @param report status, profile retention, observed cost reductions and any deferral reason,
     *               policy violation or admission failure
     */
    void onMigration(MigrationReport report);
}
