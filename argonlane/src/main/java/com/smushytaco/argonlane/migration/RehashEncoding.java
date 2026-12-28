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

import com.smushytaco.argonlane.password.PasswordEncoding;

import java.nio.charset.Charset;
import java.util.Optional;

/**
 * Source and destination encodings considered by a rehash policy or selected for a plan.
 * Both describe text or both describe opaque bytes. A charset change requires the original
 * characters even when a particular password would encode identically.
 * This view alone does not establish authentication or authorize a replacement.
 */
public sealed interface RehashEncoding permits RehashContext, RehashPlan {
    /**
     * Describes the original input representation.
     * @return the source encoding or the binary marker
     */
    PasswordEncoding sourceEncoding();

    /**
     * Describes the intended replacement representation.
     * @return the destination encoding or the binary marker
     */
    PasswordEncoding destinationEncoding();

    /**
     * Returns the original charset when the source is text.
     * @return empty for opaque bytes
     */
    default Optional<Charset> sourceCharset() {
        return sourceEncoding().charset();
    }

    /**
     * Returns the intended charset when the destination is text.
     * @return empty for opaque bytes
     */
    default Optional<Charset> destinationCharset() {
        return destinationEncoding().charset();
    }

    /**
     * Compares the encodings independently of the password contents.
     * @return true when the source and destination use different charsets
     */
    default boolean charsetChanged() {
        return !sourceEncoding().equals(destinationEncoding());
    }
}
