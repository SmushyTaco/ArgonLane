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

/**
 * Engine and route changes requested before the policy decision.
 * Charset changes are tracked independently by {@link RehashContext#charsetChanged()}.
 * Use {@link RehashContext#migrationRequested()} in a policy callback and
 * {@link RehashAssessment#migrationRequested()} on the outcome to include all three kinds of change.
 * An intent describes the request before authorization and grants no permissions.
 */
public enum MigrationIntent {
    /** No engine or route change. A charset change can still request a rewrite. */
    NONE,
    /** A different engine was requested. */
    ENGINE_CHANGE,
    /** The current engine was asked to rewrite even a current record, typically to retire a route. */
    ROUTE_CHANGE,
    /** Both an engine change and a route rewrite were requested. */
    ENGINE_AND_ROUTE_CHANGE;

    /**
     * Checks the original request independently of policy approval.
     *
     * @return whether the request selects a different engine
     */
    public boolean engineChangeRequested() {
        return this == ENGINE_CHANGE || this == ENGINE_AND_ROUTE_CHANGE;
    }

    /**
     * Checks for a requested route rewrite, including a same-engine alias.
     *
     * @return whether the request changes the credential route
     */
    public boolean routeChangeRequested() {
        return this == ROUTE_CHANGE || this == ENGINE_AND_ROUTE_CHANGE;
    }

    /**
     * @param charsetChanged whether the source and destination encodings differ
     * @return whether the engine, route or encoding requests a rewrite, independently of approval
     */
    boolean requestsMigration(boolean charsetChanged) {
        return this != NONE || charsetChanged;
    }

    /** Combines the independent engine and route requests. */
    static MigrationIntent of(boolean engine, boolean route) {
        if (engine) return route ? ENGINE_AND_ROUTE_CHANGE : ENGINE_CHANGE;
        return route ? ROUTE_CHANGE : NONE;
    }
}
