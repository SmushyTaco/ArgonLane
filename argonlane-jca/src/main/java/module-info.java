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

import com.smushytaco.argonlane.jca.ArgonLaneProvider;
import org.jspecify.annotations.NullMarked;

import java.security.Provider;

/** JCA key factories and Java 25 KDF services. */
@NullMarked
module com.smushytaco.argonlane.jca {
    requires static org.jspecify;
    requires transitive com.smushytaco.argonlane;

    provides Provider with
            ArgonLaneProvider;

    exports com.smushytaco.argonlane.jca;
}
