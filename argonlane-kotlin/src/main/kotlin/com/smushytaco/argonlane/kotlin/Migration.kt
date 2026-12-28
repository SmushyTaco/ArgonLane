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
import com.smushytaco.argonlane.config.Version
import com.smushytaco.argonlane.migration.*
import com.smushytaco.argonlane.password.PasswordEncoding
import com.smushytaco.argonlane.password.PasswordHash
import com.smushytaco.argonlane.password.PasswordPolicyViolation
import com.smushytaco.argonlane.password.PasswordProfile
import com.smushytaco.argonlane.platform.FailureReason
import java.nio.charset.Charset

/** Protected settings the target would lower. Empty when comparison was skipped. */
public val CostComparison.reductions: Set<CostReduction>
    get() = reductions()

/** Whether the proposed target would lower a protected setting, even after a veto or deferral. */
public val CostComparison.wouldDowngrade: Boolean
    get() = wouldDowngrade()

/** Whether a replacement was generated, independently of persistence or inclusion in a report. */
public val CostOutcome.replacementGenerated: Boolean
    get() = replacementGenerated()

/** Whether key rotation preserved the source profile in the generated replacement. */
public val CostOutcome.retainedProfile: Boolean
    get() = retainedProfile()

/**
 * Protected settings lowered in the generated replacement. Empty for deferred writes and retained profiles.
 * A same-engine key rotation can apply reductions only with explicit custom policy approval.
 * A change of route or charset alone does not grant approval.
 */
public val CostOutcome.appliedReductions: Set<CostReduction>
    get() = appliedReductions()

/** Whether the generated replacement lowered a protected setting, independently of persistence. */
public val CostOutcome.wasDowngraded: Boolean
    get() = downgraded()

/** True when the original request selected a different engine, even after a veto. */
public val MigrationIntent.engineChangeRequested: Boolean
    get() = engineChangeRequested()

/** True when the original request selected a route rewrite, even after a veto. */
public val MigrationIntent.routeChangeRequested: Boolean
    get() = routeChangeRequested()

/** The engine's PHC profile, without resolving a current write key. */
public val Argon2.passwordProfile: PasswordProfile
    get() = PasswordProfile.from(this)

/** Extracts the profile of a trusted explicit-version hash. */
public val PasswordHash.passwordProfile: PasswordProfile
    get() = PasswordProfile.from(this)

/** Extracts a trusted record's profile with [effectiveVersion] for an omitted revision. */
public fun PasswordHash.passwordProfile(effectiveVersion: Version): PasswordProfile =
    PasswordProfile.from(this, effectiveVersion)

/** Creates a same-engine upgrade check with default protections. */
public fun Argon2.migrationWithin(): PasswordMigration = PasswordMigration.within(this)

/**
 * Migrates legacy records to a distinct [destination]. Route replacements to that writer on later logins.
 * @throws IllegalArgumentException if [destination] is this engine
 */
public fun Argon2.migrationTo(destination: Argon2): PasswordMigration = PasswordMigration.between(this, destination)

/** Checks ordinary rewrite eligibility using [migration]'s source encoding without authenticating. */
public fun PasswordHash.canUpgradeAutomatically(migration: PasswordMigration): Boolean =
    migration.canUpgradeAutomatically(this)

/** Checks ordinary rewrite eligibility with a trusted [sourceCharset] without authenticating. */
public fun PasswordHash.canUpgradeAutomatically(migration: PasswordMigration, sourceCharset: Charset): Boolean =
    migration.canUpgradeAutomatically(this, sourceCharset)

/** Checks ordinary rewrite eligibility for binary or text [encoding] without authenticating. */
public fun PasswordHash.canUpgradeAutomatically(migration: PasswordMigration, encoding: PasswordEncoding): Boolean =
    migration.canUpgradeAutomatically(this, encoding)

/**
 * Checks source metadata and replacement eligibility using [migration]. Authenticate before using any plan.
 * @throws IllegalStateException if write key selection encounters a closed destination runtime
 */
public fun PasswordHash.planMigration(migration: PasswordMigration): MigrationDecision = migration.planRehash(this)

/** True when the stored profile exceeds the source runtime's fixed budget, regardless of current load. */
public val MigrationDecision.isSourceBudgetExceeded: Boolean
    get() = status() == MigrationDecision.Status.SOURCE_BUDGET_EXCEEDED

/** Selected plan for current or recommended decisions, otherwise null. */
public val MigrationDecision.planOrNull: RehashPlan?
    get() = plan().orElse(null)

/** Original comparison even when preflight deferred the plan, or null if unavailable. */
public val MigrationDecision.assessmentOrNull: RehashAssessment?
    get() = assessment().orElse(null)

/** First source metadata violation for a disallowed record, otherwise null. */
public val MigrationDecision.sourceViolationOrNull: PasswordPolicyViolation?
    get() = sourceViolation().orElse(null)

/** Reason a plan or write was deferred, or null if no deferral was reported. */
public val MigrationDiagnostics.deferralReasonOrNull: MigrationDeferralReason?
    get() = deferralReason().orElse(null)

/** Destination constraint that rejected the proposed write, independent of source verification. */
public val MigrationDiagnostics.violationOrNull: PasswordPolicyViolation?
    get() = violation().orElse(null)

/** Admission failure during planning or writing, or null for other outcomes. */
public val MigrationDiagnostics.admissionFailureOrNull: FailureReason?
    get() = admissionFailure().orElse(null)

/**
 * Returns only the selected plan from [migration] when no detailed outcome is needed.
 * @throws IllegalStateException if write key selection encounters a closed destination runtime
 */
public fun PasswordHash.planMigrationOrNull(migration: PasswordMigration): RehashPlan? =
    planMigration(migration).planOrNull

/** Whether the original credential authenticated, including deferred migrations. */
public val MigrationResult.isAuthenticated: Boolean
    get() = authenticated()

/**
 * Creates a credential-free summary without storing a replacement.
 * @throws IllegalArgumentException if authentication failed
 */
public fun MigrationResult.toReport(): MigrationReport = MigrationReport.from(this)

/** Encoded credential to persist atomically, or null if the stored value should be retained. */
public val MigrationResult.replacementOrNull: String?
    get() = replacement().orElse(null)

/** Original comparison even when the write was deferred, or null if unavailable. */
public val MigrationOutcome.assessmentOrNull: RehashAssessment?
    get() = assessment().orElse(null)

/** Plans with [sourceCharset] for this record only, retaining the destination of [migration]. */
public fun PasswordHash.planMigration(migration: PasswordMigration, sourceCharset: Charset): MigrationDecision =
    migration.planRehash(this, sourceCharset)

/** Returns a plan for [sourceCharset] or null when [migration] has no executable plan. */
public fun PasswordHash.planMigrationOrNull(migration: PasswordMigration, sourceCharset: Charset): RehashPlan? =
    planMigration(migration, sourceCharset).planOrNull

/** Copies this migration and applies [configure] to the preconfigured builder. Both engines remain borrowed. */
public fun PasswordMigration.copy(configure: PasswordMigration.Builder.() -> Unit): PasswordMigration =
    toBuilder().apply(configure).build()

/** Plans a migration using [encoding]. Binary input cannot be transcoded. */
public fun PasswordHash.planMigration(migration: PasswordMigration, encoding: PasswordEncoding): MigrationDecision =
    migration.planRehash(this, encoding)

/** Returns the plan for [encoding], or null if [migration] has no plan. */
public fun PasswordHash.planMigrationOrNull(migration: PasswordMigration, encoding: PasswordEncoding): RehashPlan? =
    planMigration(migration, encoding).planOrNull
