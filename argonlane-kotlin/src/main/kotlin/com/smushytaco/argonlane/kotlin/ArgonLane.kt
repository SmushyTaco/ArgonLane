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

package com.smushytaco.argonlane.kotlin

import com.smushytaco.argonlane.Argon2
import com.smushytaco.argonlane.Argon2Runtime
import com.smushytaco.argonlane.config.Algorithm
import com.smushytaco.argonlane.config.Argon2Parameters
import com.smushytaco.argonlane.config.VerificationPolicy

/** Restricts configuration receivers to the innermost ArgonLane block. */
@DslMarker
public annotation class ArgonLaneDsl

/**
 * Builds [Argon2] with a freely selectable variant, including one supplied by a profile.
 *
 * @throws IllegalArgumentException if a nonempty static key ID and a keyring are both configured
 */
public fun argon2(configure: Argon2Config.() -> Unit = {}): Argon2 =
    Argon2Config().apply(configure).createArgon2()

/** Builds [Argon2Parameters] with a scoped configuration. */
public fun argon2Parameters(configure: Argon2ParametersConfig.() -> Unit = {}): Argon2Parameters =
    Argon2ParametersConfig().apply(configure).createArgon2Parameters()

/** Builds [Argon2Runtime] with a scoped configuration. */
public fun argon2Runtime(configure: Argon2RuntimeConfig.() -> Unit = {}): Argon2Runtime =
    Argon2RuntimeConfig().apply(configure).createArgon2Runtime()

/** Builds [VerificationPolicy] with a scoped configuration. */
public fun verificationPolicy(configure: VerificationPolicyConfig.() -> Unit = {}): VerificationPolicy =
    VerificationPolicyConfig().apply(configure).createVerificationPolicy()

/**
 * Creates an Argon2id engine. The block starts with [Algorithm.ARGON2ID] selected.
 *
 * @throws IllegalArgumentException if the block selects a different variant directly or through a profile,
 * or combines a nonempty static key ID with a keyring
 */
public fun argon2id(configure: Argon2Config.() -> Unit = {}): Argon2 =
    Argon2Config(Algorithm.ARGON2ID).apply(configure).createArgon2()

/**
 * Creates an Argon2i engine. The block starts with [Algorithm.ARGON2I] selected.
 *
 * @throws IllegalArgumentException if the block selects a different variant directly or through a profile,
 * or combines a nonempty static key ID with a keyring
 */
public fun argon2i(configure: Argon2Config.() -> Unit = {}): Argon2 =
    Argon2Config(Algorithm.ARGON2I).apply(configure).createArgon2()

/**
 * Creates an Argon2d engine. The block starts with [Algorithm.ARGON2D] selected.
 *
 * @throws IllegalArgumentException if the block selects a different variant directly or through a profile,
 * or combines a nonempty static key ID with a keyring
 */
public fun argon2d(configure: Argon2Config.() -> Unit = {}): Argon2 =
    Argon2Config(Algorithm.ARGON2D).apply(configure).createArgon2()
