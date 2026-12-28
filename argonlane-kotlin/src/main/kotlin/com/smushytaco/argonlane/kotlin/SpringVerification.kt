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
import com.smushytaco.argonlane.migration.MigrationPolicy
import com.smushytaco.argonlane.migration.MigrationReport
import com.smushytaco.argonlane.password.PasswordEncoding
import com.smushytaco.argonlane.password.PasswordProfile
import com.smushytaco.argonlane.spring.*
import org.springframework.security.authentication.AuthenticationProvider
import org.springframework.security.core.userdetails.UserDetailsService
import org.springframework.security.crypto.password.PasswordEncoder
import java.nio.charset.Charset

/**
 * Creates a verification-only adapter borrowing this engine. Requires the optional
 * `argonlane-spring-security` artifact. No write profile or current key is required.
 */
public fun Argon2.asPasswordVerifier(): ArgonLanePasswordVerifier = ArgonLanePasswordVerifier.of(this)

/** Creates a read-only Spring route with the trusted original [charset]. */
public fun Argon2.asPasswordVerifier(charset: Charset): ArgonLanePasswordVerifier =
    ArgonLanePasswordVerifier.of(this, charset)

/** Creates a Spring adapter that reads and writes credentials using [charset]. */
public fun Argon2.asPasswordEncoder(charset: Charset = Charsets.UTF_8): ArgonLanePasswordEncoder =
    ArgonLanePasswordEncoder.of(this, charset)

/**
 * Authenticates via [users] and applies replacements through an atomic [updates] callback.
 * Missing accounts use [timingProfile]. [onMigration] receives a credential-free
 * report after successful login and any required update. Requires the Spring Security adapter.
 */
public fun ArgonLanePasswordMigrator.asAuthenticationProvider(
    users: UserDetailsService,
    updates: PasswordUpdateService,
    timingProfile: PasswordProfile,
    onMigration: (MigrationReport) -> Unit = {},
): AuthenticationProvider = authenticationProvider(users, updates, timingProfile, onMigration)

/**
 * Selects [verifier] as the sole bare Argon2 route, replacing any previous bare route.
 * [configure] starts with all permissions disabled and replaces the router defaults.
 */
public fun ArgonLaneEncoders.Builder.acceptBareArgon2(
    verifier: ArgonLanePasswordVerifier,
    configure: MigrationPolicy.Builder.() -> Unit,
): ArgonLaneEncoders.Builder = acceptBareArgon2(verifier, migrationPolicy(configure))

/**
 * Registers [encoder] under [name] with its own permissions. [configure] starts
 * with every permission disabled and replaces the router default for this ID.
 */
public fun ArgonLaneEncoders.Builder.registerRoute(
    name: String,
    encoder: ArgonLanePasswordEncoder,
    configure: MigrationPolicy.Builder.() -> Unit,
): ArgonLaneEncoders.Builder = register(name, encoder, migrationPolicy(configure))

/**
 * Registers a verification-only [verifier] under [name] without consulting a write key.
 * [configure] starts with all permissions disabled and replaces the router default for this ID.
 */
public fun ArgonLaneEncoders.Builder.registerRoute(
    name: String,
    verifier: ArgonLanePasswordVerifier,
    configure: MigrationPolicy.Builder.() -> Unit,
): ArgonLaneEncoders.Builder = register(name, verifier, migrationPolicy(configure))

/**
 * Registers a third-party encoder with independent UTF-16 limits on the password and
 * stored payload, excluding the route prefix. Both limits must be positive.
 */
public fun ArgonLaneEncoders.Builder.registerRoute(
    name: String,
    encoder: PasswordEncoder,
    maxPasswordChars: Int,
    maxEncodedLength: Int,
): ArgonLaneEncoders.Builder = register(name, encoder, maxPasswordChars, maxEncodedLength)

/**
 * Builds a tagged migrator with the two historical Spring Argon2 aliases.
 * [sourceCharset] is independent of this writer. Use [configure] to customize additional routes.
 */
public fun ArgonLanePasswordEncoder.withSpringArgon2Aliases(
    sourceCharset: Charset = Charsets.UTF_8,
    configure: ArgonLaneEncoders.Builder.() -> Unit = {},
): ArgonLanePasswordMigrator =
    ArgonLaneEncoders.delegating(this).springArgon2Aliases(sourceCharset).apply(configure).build()

/**
 * The verification-only adapter used by this encoder for bare PHC records.
 * Each access returns the same instance with the encoder's engine and password encoding.
 * Ownership of the runtime and any borrowed secret stays with the caller.
 */
public val ArgonLanePasswordEncoder.verifier: ArgonLanePasswordVerifier
    get() = verifier()

/** The typed character encoding of this Spring writer. */
public val ArgonLanePasswordEncoder.passwordEncoding: PasswordEncoding.Text
    get() = encoding()

/** The typed character encoding of this Spring read route. */
public val ArgonLanePasswordVerifier.passwordEncoding: PasswordEncoding.Text
    get() = encoding()
