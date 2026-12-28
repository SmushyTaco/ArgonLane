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

/**
 * Explicit permissions for moving between separately configured password encoders.
 * These apply to cross-encoder migrations, independently of verification limits.
 *
 * @param allowPepperRemoval permit dropping an existing pepper source
 * @param allowAssociatedDataChange permit moving between associated-data contexts
 * @param allowCrossEngineCostReduction permit lower costs only between distinct engine instances
 */
public record MigrationPolicy(boolean allowPepperRemoval, boolean allowAssociatedDataChange,
        boolean allowCrossEngineCostReduction) {
    /**
     * Returns the conservative migration defaults.
     *
     * @return policy with all optional permissions disabled
     */
    public static MigrationPolicy defaults() {
        return builder().build();
    }

    /**
     * Copies the current permissions for modification.
     *
     * @return a new independent builder
     */
    public Builder toBuilder() {
        return builder().allowPepperRemoval(allowPepperRemoval)
                .allowAssociatedDataChange(allowAssociatedDataChange).allowCrossEngineCostReduction(allowCrossEngineCostReduction);
    }

    /**
     * Starts with all permissions disabled.
     *
     * @return a fresh builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /** Builder for opt-in migration permissions. */
    public static final class Builder {
        private boolean pepperRemoval;
        private boolean dataChange;
        private boolean crossEngineCostReduction;

        private Builder() {}

        /**
         * Controls migration from a peppered writer to a writer without a pepper.
         *
         * @param value whether to permit removal
         * @return this builder
         */
        public Builder allowPepperRemoval(boolean value) {
            pepperRemoval = value;
            return this;
        }

        /**
         * Controls migration across public context boundaries.
         *
         * @param value whether to permit changing associated data
         * @return this builder
         */
        public Builder allowAssociatedDataChange(boolean value) {
            dataChange = value;
            return this;
        }

        /**
         * Permits lower costs when the source and destination are distinct
         * {@link Argon2} instances, including during key rotation.
         * A route or charset change on the same instance does not qualify. A custom
         * veto still blocks the lower target, and destination limits always apply.
         *
         * @param value whether to permit lowering costs
         * @return this builder
         */
        public Builder allowCrossEngineCostReduction(boolean value) {
            crossEngineCostReduction = value;
            return this;
        }

        /**
         * Freezes the permissions.
         *
         * @return the immutable policy
         */
        public MigrationPolicy build() {
            return new MigrationPolicy(pepperRemoval, dataChange, crossEngineCostReduction);
        }
    }
}
