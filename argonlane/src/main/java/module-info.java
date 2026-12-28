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

import org.jspecify.annotations.NullMarked;

/** Argon2 password hashing, key derivation and native workspaces. */
@NullMarked
module com.smushytaco.argonlane {
    requires static jdk.jfr;
    requires static org.jspecify;

    exports com.smushytaco.argonlane;
    exports com.smushytaco.argonlane.config;
    exports com.smushytaco.argonlane.exception;
    exports com.smushytaco.argonlane.listener;
    exports com.smushytaco.argonlane.lowlevel;
    exports com.smushytaco.argonlane.memory;
    exports com.smushytaco.argonlane.migration;
    exports com.smushytaco.argonlane.password;
    exports com.smushytaco.argonlane.platform;
    exports com.smushytaco.argonlane.report;

    exports com.smushytaco.argonlane.internal.defaults to com.smushytaco.argonlane.kotlin;
    exports com.smushytaco.argonlane.internal.migration.bridge to com.smushytaco.argonlane.spring;
}
