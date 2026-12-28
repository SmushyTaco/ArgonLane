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
import com.smushytaco.argonlane.migration.PasswordMigration
import com.smushytaco.argonlane.password.PasswordEncoding

import java.nio.charset.Charset

/**
 * Creates permissions for moving between ArgonLane encoders. All changes require opt-in.
 *
 * @param allowPepperRemoval permit migration to an unpeppered writer
 * @param allowAssociatedDataChange permit changing the public context
 * @param allowCrossEngineCostReduction permit lower costs only between distinct [Argon2] instances
 */
public fun migrationPolicy(
    allowPepperRemoval: Boolean = false,
    allowAssociatedDataChange: Boolean = false,
    allowCrossEngineCostReduction: Boolean = false,
): MigrationPolicy = MigrationPolicy(allowPepperRemoval, allowAssociatedDataChange, allowCrossEngineCostReduction)

/**
 * Configures a fresh migration policy with all permissions initially disabled.
 * @param configure explicit permissions for this policy only
 * @return the immutable policy built after [configure] returns
 */
public fun migrationPolicy(configure: MigrationPolicy.Builder.() -> Unit): MigrationPolicy =
    MigrationPolicy.builder().apply(configure).build()

/** Optional encoding, policy and routing settings for [passwordMigration]. */
@ArgonLaneDsl
public class PasswordMigrationConfig internal constructor() {
    /** Trusted password encoding of the original record. */
    public var sourceCharset: Charset
        get() = sourceEncoding.value()
        set(value) { sourceEncoding = PasswordEncoding.text(value) }

    /** Validated source encoding reused when configuring the migration. */
    public var sourceEncoding: PasswordEncoding.Text = PasswordEncoding.UTF_8

    /** Encoding of replacements, independent of the source encoding. */
    public var destinationCharset: Charset
        get() = destinationEncoding.value()
        set(value) { destinationEncoding = PasswordEncoding.text(value) }

    /** Validated destination encoding reused when configuring the migration. */
    public var destinationEncoding: PasswordEncoding.Text = PasswordEncoding.UTF_8

    /** Independent permissions for protection changes, denied by default. */
    public var policy: MigrationPolicy = MigrationPolicy.defaults()

    /** Signal a change of credential route, including a same-engine alias, subject to policy. */
    public var routeChanged: Boolean = false

    internal fun create(source: Argon2, destination: Argon2): PasswordMigration =
        PasswordMigration.builder().source(source).destination(destination)
            .sourceEncoding(sourceEncoding).destinationEncoding(destinationEncoding)
            .policy(policy).routeChanged(routeChanged).build()
}

/**
 * Builds a migration borrowing both engines. Keep them usable throughout the migration.
 * Pass the same engine twice for an ordinary upgrade or set [PasswordMigrationConfig.routeChanged]
 * to request a rewrite for a route change even when the engine is unchanged.
 *
 * @param source engine that verifies the original credential
 * @param destination engine that writes any replacement
 * @param configure optional settings, initially UTF-8 in both directions with default migration permissions
 * @return the configured migration
 */
public fun passwordMigration(
    source: Argon2,
    destination: Argon2,
    configure: PasswordMigrationConfig.() -> Unit = {},
): PasswordMigration = PasswordMigrationConfig().apply(configure).create(source, destination)
