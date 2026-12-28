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

/** Spring Security Argon2 authentication. */
// Spring publishes automatic modules whose types are part of this API.
@SuppressWarnings("requires-transitive-automatic")
@NullMarked
module com.smushytaco.argonlane.spring {
    requires static org.jspecify;
    // Spring's automatic modules use this facade without declaring a JPMS dependency.
    requires org.apache.commons.logging;
    requires transitive com.smushytaco.argonlane;
    requires transitive spring.security.crypto;
    requires transitive spring.security.core;

    exports com.smushytaco.argonlane.spring;
    exports com.smushytaco.argonlane.spring.exception;
}
