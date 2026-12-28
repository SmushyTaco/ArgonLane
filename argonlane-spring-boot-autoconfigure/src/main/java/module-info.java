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

/** Spring Boot configuration of ArgonLane. */
// Spring publishes automatic modules whose types are part of this API.
@SuppressWarnings("requires-transitive-automatic")
@NullMarked
module com.smushytaco.argonlane.boot {
    requires static org.jspecify;
    requires transitive com.smushytaco.argonlane.spring;
    requires transitive spring.boot;
    requires spring.boot.autoconfigure;
    requires spring.context;
    requires spring.core;
    requires spring.beans;
    requires static micrometer.core;

    opens com.smushytaco.argonlane.boot to
            spring.core,
            spring.beans,
            spring.context,
            spring.boot;

    exports com.smushytaco.argonlane.boot;
}
