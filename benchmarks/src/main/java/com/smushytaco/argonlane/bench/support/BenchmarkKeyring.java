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

package com.smushytaco.argonlane.bench.support;

import com.smushytaco.argonlane.Secret;
import com.smushytaco.argonlane.config.KeyId;
import com.smushytaco.argonlane.password.PepperKeyring;
import org.jspecify.annotations.NullMarked;

import java.util.Optional;

/** Single-key benchmark fixture that opens a fresh synthetic pepper for each matching lookup. */
@NullMarked
public final class BenchmarkKeyring implements PepperKeyring {
    private final KeyId id = KeyId.of(new byte[]{1});

    /** Creates a keyring for one benchmark fixture. */
    public BenchmarkKeyring() {}

    /** {@inheritDoc} */
    @Override
    public KeyId currentKeyId() { return id; }

    /** {@inheritDoc} */
    @Override
    public Optional<Secret> open(KeyId requested) {
        return id.equals(requested) ? Optional.of(Secret.copyOf(new byte[32])) : Optional.empty();
    }
}
