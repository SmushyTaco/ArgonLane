# Password migration

[API guide](API.md) | [Password verification](passwords.md)

Start with [engine migration](#migrating-between-engines) to upgrade a stored hash during login. For legacy records, check the [source encoding](#charset-migration) and [version policy](#migrating-versionless-argon2-v10-hashes) before choosing a migration route.

## Charset migration

Select the source encoding from trusted account metadata. The algorithm parameters in a PHC record cannot identify it. Use the original characters at login. A stored hash alone cannot be converted.

```java
import static java.nio.charset.StandardCharsets.*;
import com.smushytaco.argonlane.migration.PasswordMigration;
import com.smushytaco.argonlane.password.PasswordBuffers;

// Use this route only for existing Latin-1 credentials.
var migration = PasswordMigration.within(engine, ISO_8859_1, UTF_8);
try {
    var result = migration.verifyAndMigrate(password, stored);
    if (!result.authenticated()) {
        // Reject this login.
    } else {
        result.replacement().ifPresent(next -> {
            // Atomically replace the unchanged record and mark its encoding as UTF-8.
        });
    }
} finally {
    PasswordBuffers.wipe(password);
}
```

For distinct engines use `PasswordMigration.between(previous, ISO_8859_1, current, UTF_8)`. The builder accepts `sourceCharset(...)` and `destinationCharset(...)` independently, each defaulting to UTF-8. The overload `verifyAndMigrate(password, charset, stored)` overrides only the source for this call. Both a parsed hash and a string work. A migration with different charsets rejects `byte[]` passwords because it requires the original characters.

Use the same trusted encoding for metadata checks and login. `engine.assessRehash(stored, charset)` and `engine.needsRehash(stored, charset)` accept PHC text or a parsed record. They set both policy encodings to `charset`. Use `engine.assessRehash(parsed, sourceVersion, charset)` if the source verifier established the revision separately.

`migration.canUpgradeAutomatically(stored)` accepts either PHC text or a parsed `PasswordHash`. Pass the parsed object directly to avoid encoding and parsing it again. Both forms accept an optional `Charset` or `PasswordEncoding` argument. In Kotlin, use `parsed.canUpgradeAutomatically(migration)`, `parsed.canUpgradeAutomatically(migration, sourceCharset)` or `parsed.canUpgradeAutomatically(migration, encoding)`.

For a change of encoding, `migration.planRehash(parsed, sourceCharset)` and `migration.canUpgradeAutomatically(parsed, sourceCharset)` override the source for one record, just like `verifyAndMigrate(password, sourceCharset, stored)`. Automatic upgrades return false across encodings. The authenticated migration can still write a replacement. A metadata plan alone never proves a password match.

```java
var route = migration.toBuilder().sourceCharset(ISO_8859_1).build();
var decision = route.planRehash(parsed);
// The original migration keeps its settings. Both routes borrow the same engines.
```

ArgonLane snapshots those characters and authenticates before encoding a replacement. Unrepresentable source input fails authentication. Malformed UTF-16 raises `MalformedPasswordException` in core. If the destination cannot represent the authenticated password, the result is `DEFERRED` with `DESTINATION_ENCODING_UNSUPPORTED`. Excess destination bytes produce `PASSWORD_TOO_LONG`. Keep the existing credential in either case. On success use the destination route for future logins. Always update the hash and encoding marker together, conditional on both original values still matching.

## Encoding-aware rehash plans

A PHC string cannot tell you how the password was encoded. Use the trusted record or route to choose the input type. When you supply a password, `verifyAndAssess`, `verifyAndRehash` and `verifyAndMigrate` report raw `byte[]` input as binary, even if those bytes happen to be valid UTF-8. Character calls report the charset they actually use.

When only metadata is available, engine checks default to UTF-8 and migration checks default to the configured source charset. For records created from raw bytes, declare that explicitly.

```java
import com.smushytaco.argonlane.password.PasswordEncoding;
```

```java
var binary = PasswordEncoding.binary();
var assessment = engine.assessRehash(parsed, binary);
var decision = route.planRehash(parsed, binary);
boolean automatic = route.canUpgradeAutomatically(parsed, binary);
```

Use a route with matching source and destination charsets for binary records. A route configured to change charsets rejects binary planning and verification and returns `false` for automatic upgrade eligibility.

Configure a migration with `sourceCharset(charset)` and `destinationCharset(charset)`, or reuse a validated `PasswordEncoding.Text` with `sourceEncoding(text)` and `destinationEncoding(text)`. The Kotlin DSL supports the same four property names. Each pair refers to the same setting, so the last assignment wins. A decode-only charset is rejected immediately. Builder copies and Spring routes share immutable encoding descriptions. Each operation creates its own encoder when needed.

The sealed `RehashEncoding` interface exposes `sourceEncoding()`, `destinationEncoding()` and `charsetChanged()` on both `RehashContext` and `RehashPlan`. A context describes the proposed write. A plan describes the selected write. Neither proves that authentication succeeded.

```java
static boolean requiresCharacters(RehashEncoding encoding) {
    return encoding.charsetChanged();
}
```

A change of charset requires the original characters even when the password is ASCII. Binary input has no source or destination charset and never requests re-encoding. In Kotlin, import `com.smushytaco.argonlane.kotlin.*` to read `sourceEncoding`, `destinationEncoding`, `sourceCharsetOrNull`, `destinationCharsetOrNull` and `requiresReencoding` on either type. Recompile Kotlin consumers after updating because the shared properties now use the interface receiver.

A custom policy can test `context.sourceEncoding().isBinary()` or compare against `PasswordEncoding.text(ISO_8859_1)`. The `sourceCharset()` and `destinationCharset()` accessors return `Optional<Charset>` on both types. Use `context.sourceCharset().filter(ISO_8859_1::equals).isPresent()` when matching a specific charset. Comparing the optional directly to a `Charset` always returns false.

`charsetChanged()` detects a conversion. `migrationRequested()` on the context includes that change. `RehashReason.CHARSET_CHANGE` requests a rewrite even for ASCII-only input and equal Argon2 parameters. Both encodings stay attached to the plan through key rotation, profile retention and approved cost changes.

| Plan | Accepted input after authentication |
| --- | --- |
| Binary | Original bytes only |
| Same text encoding | Original characters or their bytes in that encoding |
| Different text encodings | Original characters only, encoded by the plan for the destination |

An explicit charset passed to either plan write method must match the planned destination. Only execute a plan following successful authentication.

## Migrating between engines

`MigrationPolicy.builder().allowCrossEngineCostReduction(true)` permits a lower target only when the source and destination are distinct `Argon2` instances. Kotlin uses `migrationPolicy(allowCrossEngineCostReduction = true)`. The permission defaults to false. Two independently built engines qualify even if their settings are identical. Changing just the route ID or charset on one engine leaves its cost protections in place. A custom rehash policy can separately approve or veto a target.

Use `PasswordMigration` when a legacy engine reads the original credential and another writes the replacement. The source resolves missing versions and opens only the historical pepper. Verification happens before the destination selects a key or evaluates a rehash callback. Distinct engines request a rewrite even at equal cost because their fixed peppers can differ. The default policy protects pepper use, associated data and costs independently. For a single engine, use `PasswordMigration.within(engine)` for ordinary upgrades. The `between` factory requires two distinct engine instances. Use it only for credentials still on the old route. After saving the replacement, direct later logins to the new route. Reapplying the legacy migration can request another rewrite even for identical settings.

Use the builder to specify custom permissions or to signal a route change with `routeChanged(true)`. Changing the route grants no extra permissions. Kotlin offers `engine.migrationWithin()`, `previousEngine.migrationTo(currentEngine)` and `passwordMigration(source = previousEngine, destination = currentEngine)`. Both engine arguments are required. For a route change that uses the same engine, pass `passwordMigration(engine, engine) { routeChanged = true }`.

```java
var migration = PasswordMigration.between(previousEngine, currentEngine);
MigrationResult result = migration.verifyAndMigrate(password, stored);
```

Pass a `char[]` (or `byte[]` for unchanged encodings) and either a PHC string or a parsed `PasswordHash`. A migration result has one of four outcomes. Reject `AUTHENTICATION_FAILED`, keep the original for `CURRENT` or `DEFERRED`, and persist the bare PHC replacement for `MIGRATED` only if the record is unchanged. Read failures propagate. Expected write refusals preserve authentication and report a reason. For password length and destination policy deferrals, `result.violation()` identifies the exact rejected constraint. The result, status and reason types live in `com.smushytaco.argonlane.migration`.

```kotlin
val migration = passwordMigration(source = previousEngine, destination = currentEngine)
val result = migration.verifyAndMigrate(password, stored)
```

For manual planning, authenticate with the source first. Then call `MigrationDecision decision = migration.planRehash(parsed)`. This metadata operation checks the source's limits, effective version, associated data and required key ID before contacting the writer. It cannot check a password or establish that a historical key is available.

| `decision.status()` | What the caller can do |
|---|---|
| `CURRENT` | Keep the existing credential. The selected plan is available for inspection. |
| `RECOMMENDED` | Use `decision.plan().orElseThrow()` immediately after authentication. The proposed profile passed destination preflight. |
| `DEFERRED` | Keep the credential and inspect `decision.deferralReason()`. A rejected destination policy also supplies `decision.violation()`. |
| `SOURCE_DISALLOWED` | `sourceViolation()` identifies the first rejected metadata constraint. There is no plan and the writer was never consulted. |
| `SOURCE_BUDGET_EXCEEDED` | The record passes source policy but requires more workspace than the source runtime's total budget. There is no plan and the writer was never consulted. |

## Shared migration diagnostics

`MigrationDiagnostics` is the sealed interface for destination refusals. It covers a `MigrationDecision` from planning, a `PasswordWriteResult` from an externally authenticated write, and both `MigrationOutcome` types. Read `deferralReason()` for the category, `violation()` for the destination policy constraint and `admissionFailure()` for a resource refusal. Each returns an optional value. Only `MigrationDecision.sourceViolation()` identifies a rejected source profile.

```java
MigrationDiagnostics diagnostics = migration.planRehash(stored);
var refusal = diagnostics.deferralReason();
```

Empty diagnostics do not establish authentication or a completed write. Check the concrete result's status or write indicator. Pass a `MigrationReport` to observers that must never receive a credential.

## Reporting a migration

Import `MigrationReport` from `com.smushytaco.argonlane.migration` in both Java and Kotlin. The former Spring package no longer contains this type. Core exposes the sealed `MigrationOutcome` interface with exactly two implementations.

- `MigrationResult` describes an attempt. It can represent failed authentication or hold a credential awaiting storage.
- `MigrationReport` describes an authenticated outcome and omits the credential. Creating a report neither performs nor confirms storage. Spring sends the report after the required update succeeds.

Use `MigrationReport.from(result)` in Java or `result.toReport()` in Kotlin. Both reject failed authentication. When reporting a completed update, first persist any replacement atomically and check the result. Pass the report itself to observers. A variable typed as `MigrationOutcome` can still refer to a result containing a credential.

```java
MigrationReport report = MigrationReport.from(authenticatedResult);
boolean reduced = report.downgraded();
```

```kotlin
val report = authenticatedResult.toReport()
val reduced = report.wasDowngraded
```

Kotlin exposes `deferralReasonOrNull`, `violationOrNull` and `admissionFailureOrNull` on `MigrationDiagnostics`. The `assessmentOrNull` property remains available on `MigrationDecision` and `MigrationOutcome`. Recompile Kotlin callers after updating the extension receivers.

```kotlin
val diagnostics: MigrationDiagnostics = authenticatedResult.toReport()
val reason = diagnostics.deferralReasonOrNull
val destinationConstraint = diagnostics.violationOrNull
```

`MigrationDecision`, `MigrationResult` and `MigrationReport` expose the original `Optional<RehashAssessment>` through `assessment()`. Read `assessment().orElseThrow().reasons()` when a comparison is present to see the `RehashReason` values behind a proposed rewrite. Read `deferralReason()` for the `MigrationDeferralReason` that prevented a plan or write. A recommendation can survive a failed write, so use `status()` to decide what happened.

| Outcome | Assessment |
| --- | --- |
| Current or migrated Argon2 credential | Present, even if the comparison found no changes. |
| Policy veto, protected cost reduction, or failed preflight after comparison | Present even when `plan()` is empty. |
| Write or encoding refusal after comparison | Present, including any approved engine and route changes. |
| Failed authentication, early refusal before comparison, or external legacy verifier | Empty. |

Reading these values never reselects a key or invokes policy. A separate call to `planRehash` starts a new evaluation, so use the assessment attached to the outcome you want to inspect. Planning alone never authenticates a password.

The source budget check compares the full allocation charge, including alignment space, with the total runtime limit. Temporary reservations and queued operations affect execution only. After the source metadata and key-ID requirements pass, live verification checks the fixed budget before opening a pepper key. An impossible request throws `ResourceLimitException` with `BUDGET_EXCEEDED`, even when the key service is offline. After successful authentication, a destination budget refusal defers the replacement with `ADMISSION_REJECTED` and `BUDGET_EXCEEDED`. This includes a refusal by either the shared sensitive memory budget or the temporary memory budget while converting to the destination charset. The result keeps any proposed cost reductions and contains no replacement. A refusal while acquiring a snapshot needed for source verification still throws `ResourceLimitException`. This includes the shared snapshot used when both encodings are the same. Planning and execution check the selected profile, encoded length and fixed budget before opening the destination pepper. Planning does not change rejection statistics. A live budget refusal counts once.

For `ADMISSION_REJECTED`, inspect `admissionFailure()` on the decision, result or Spring report. Planning can detect `BUDGET_EXCEEDED` and `KEY_SELECTION_CAPACITY_EXCEEDED` on the destination. Metadata-only planning leaves rejection counters unchanged. Execution can also report `QUEUE_FULL`, `TIMEOUT` or `INTERRUPTED`. Releasing reservations can free capacity for queued work. A permanent budget refusal requires changing the profile or budget. Interruption preserves the thread's interrupt flag. To construct a deferred result with an admission cause, use `MigrationResult.admissionRejected(cause)`.

The plan borrows the destination engine and contains no password or opened key. A plan selects the write ID once. Admission and key availability can still change at execution time. The metadata-only `assessRehash` method cannot determine whether a fixed pepper would be removed.

Use `decision.sourceViolation()` (Kotlin `sourceViolationOrNull`) for `SOURCE_DISALLOWED` and `decision.violation()` for a destination policy refusal. For example, `MEMORY_COST` is a configured policy limit. `SOURCE_BUDGET_EXCEEDED` is a separate runtime limit and carries no policy violation. `MISSING_VERSION` means the record has no revision and the verifier has no compatibility setting. `MISSING_KEY_ID` means a keyring requires an identifier that the record omits. Planning never opens a historical key. Authentication keeps its existing general statuses.

## Proposed and applied cost reductions

Use the sealed `CostComparison` interface to inspect the proposed target in a `RehashContext`, `RehashAssessment`, `MigrationDecision` or any `CostOutcome`. Its `reductions()` and `wouldDowngrade()` describe the comparison before policy approval or profile retention. A deferred decision keeps any comparison already made. Reading it never calls the policy or selects a key again.

The sealed `CostOutcome` interface covers `UpgradeResult` and both kinds of `MigrationOutcome`. Use `replacementGenerated()` to check whether the operation produced a hash. This works even on a credential-free `MigrationReport`. Generation alone does not confirm storage. Pass a report to observers that must never receive credentials, since a `CostOutcome` reference can also hold a result containing a hash.

```java
CostComparison proposal = engine.assessRehash(stored);
boolean proposed = proposal.wouldDowngrade();

CostOutcome outcome = engine.verifyAndRehash(password, stored);
boolean generated = outcome.replacementGenerated();
boolean applied = outcome.downgraded();
```

These are separate evaluations. For a single login, read both the proposal and the applied changes from the same outcome. In Kotlin, import `com.smushytaco.argonlane.kotlin.*` and use the shared properties.

```kotlin
val outcome: CostOutcome = engine.verifyAndRehash(password, stored)
val proposal: CostComparison = outcome
val proposed = proposal.reductions
val applied = outcome.appliedReductions
if (outcome.replacementGenerated && outcome.retainedProfile) {
    check(!outcome.wasDowngraded)
}
```

Suppose a valid record requests 128 MiB and the writer requests 64 MiB. In each case `reductions()` contains only `CostReduction.MEMORY` and `wouldDowngrade()` returns true.

| Outcome | `replacementGenerated()` | `retainedProfile()` | `appliedReductions()` | `downgraded()` |
| --- | --- | --- | --- | --- |
| Current or deferred, no replacement | false | false | Empty | false |
| Rotation preserves 128 MiB | true | true | Empty | false |
| Approved replacement uses 64 MiB | true | false | MEMORY | true |

`UpgradeResult` and `MigrationResult` describe generated replacements awaiting persistence. The Spring listener receives a `MigrationReport` after persistence. A rejected write never counts as retention. A rotation can also retain a profile after a policy veto when the writer proposed an increase. Early refusals, failed authentication and third-party credentials without a comparable source have empty reduction sets.

A fresh `UpgradeResult` replacement must include an explicit version, even when the original hash was versionless. For `KEY_ROTATION` it must also carry a nonempty key ID. Retaining the source profile or approving the target through a custom policy leaves both requirements in force.

If you construct `UpgradeResult` directly, its third argument is the retention flag. Set it only when a mandatory key rotation preserved different source settings. If the target would lower any protected setting during rotation, the constructor requires `retainedProfile = true` unless the assessment includes `RehashReason.CUSTOM_POLICY`. A failed verification, unchanged credential or explicitly approved target cannot report retention.

The full `MigrationResult` and `MigrationReport` constructors end with the proposed reductions, a retention flag and an optional assessment. The shorter constructors create summaries without an assessment. The records copy the reductions and check that they agree with any assessment. The assessment participates in record equality. Only a migrated credential can report retention. A `COST_REDUCTION` deferral requires a nonempty set. A failed authentication requires an empty set and no assessment. A `CURRENT` outcome cannot carry a pending migration request.

For a completed key rotation with an assessment, both constructors reject an applied reduction on the same engine unless `CUSTOM_POLICY` approved the target. A new route or charset does not grant that approval. The same retention rule applies to `UpgradeResult`, where even an `ENGINE_CHANGE` reason cannot authorize lower costs. For example, rotating a key on the same engine from a 128 MiB source to a proposed 64 MiB target normally requires `retainedProfile = true`. The result lists `MEMORY` in the proposed reductions and leaves `appliedReductions()` empty.

Across distinct engines, the migration can retain the source profile or apply a reduction authorized by custom policy or `allowCrossEngineCostReduction(true)`. The `ENGINE_CHANGE` reason records the engine change only. The migration code checks the permission separately. Summaries without an assessment cannot validate the reason for a reduction. Deferred writes never apply reductions and must leave `retainedProfile` false.

For example, `MigrationResult.deferred(MigrationDeferralReason.PEPPER_REMOVAL)` has no observed reductions. Passing a nonempty set for that reason throws `IllegalArgumentException`. A later refusal such as `WRITE_KEY_UNAVAILABLE` can preserve proposed reductions from a completed comparison. In both cases `appliedReductions()` is empty.

When a comparison is available, both constructors check `deferralReason.acceptsAssessment(comparison)`. The rules depend on when the deferral occurred.

| Deferral | Required comparison when supplied |
| --- | --- |
| `POLICY_DECLINED` | A requested migration or observed rewrite reason without approval |
| `COST_REDUCTION` | An unapproved comparison with at least one protected reduction |
| `PEPPER_REMOVAL`, `ASSOCIATED_DATA_CHANGE`, `INVALID_TEXT` | No assessment or reductions, including in summaries, because comparison has not run |
| `DESTINATION_ENCODING_UNSUPPORTED` | An approved charset conversion |
| `PASSWORD_TOO_LONG`, `DESTINATION_POLICY_REJECTED`, `WRITE_KEY_UNAVAILABLE`, `ADMISSION_REJECTED` | An approved rewrite |

An early key selection or admission failure can precede comparison. Leave the assessment empty in that case. External verifiers and summaries without comparison data also use an empty assessment.

Kotlin callers use `hash.planMigration(migration)`, then inspect `status()`, `reductions`, `wouldDowngrade`, `isSourceBudgetExceeded`, `planOrNull`, `assessmentOrNull`, `deferralReasonOrNull`, `violationOrNull` and `admissionFailureOrNull`. Use `hash.planMigrationOrNull(migration)` when only the plan matters.

`replacementProfile()` describes the exact costs, salt length, tag length and public key ID that would be written. `retainsProfile()` (Kotlin `preservesSourceProfile`) identifies a rotation that keeps different source settings because of cost protection or a policy veto. It returns false when the effective settings already match. The destination context still applies. `validateReplacement()` checks the selected profile against PHC and verification limits and the total runtime workspace budget. It does not open a key, reserve memory or guarantee future admission.

Both plan write methods check the input type and any explicit charset first. For valid inputs, `hashIfRecommended` returns an empty optional without encoding or hashing when the decision declines replacement. The former `RehashPlan.hash` overloads have been removed. Use `hashAfterApproval(password)` only if you independently authorized the replacement, such as a change of route ID with identical settings. Both paths enforce destination write limits. Neither authenticates the password.

The Java builder and Kotlin DSL copy `allowedAlgorithms` and `allowedVersions` when you assign them. You can safely reuse or clear the original sets before calling `build()` or leaving the DSL block. Assign a set again to pick up changes. An empty set inherits the engine’s algorithm or version.

Set the verification ceiling with `VerificationPolicy.builder().maxMemory(MemorySize.ofMiB(128))` or `maxMemory(MemorySize.ofKiB(131072))`. The last assignment wins. Read `maxMemory()` for the exact requested ceiling. `maxPasswordSize()` measures encoded bytes. The runtime memory budget is separate.

Every policy setting has a matching accessor. Use `toBuilder()` for a modified copy. `versionlessAs()` and `rehashPolicy()` return optionals. `VerificationPolicy.builder()` configures `allowedAlgorithms(...)`, `allowedVersions(...)`, `maxEncodedLength(int)`, `maxMemory(MemorySize)`, `maxIterations(long)`, `maxParallelism(int)`, `maxSaltLength(int)`, `maxTagLength(int)`, `maxPasswordSize(MemorySize)`, `versionlessAs(Version)`, `rehashPolicy(RehashPolicy)`, `acceptUnpeppered(boolean)` and `build()`. The application chooses finite ceilings independently of new-hash parameters. Both hashing and verification apply these limits. They accept the selected algorithm and version by default and require the configured associated data to match the record. For a different context, create a separate engine. Verification always uses the accepted stored costs. Raw derivation may support lengths outside the PHC representation.

## Migrating versionless Argon2 v1.0 hashes

Argon2 v1.0 (`Version.V10`, PHC `v=16`) overwrites memory blocks on every pass. The default [v1.3](https://www.rfc-editor.org/rfc/rfc9106.html#section-3.2) (`Version.V13`, PHC `v=19`) also mixes in the old destination block with XOR after the first pass. Both include the revision in the initial hash, so editing the PHC version field would invalidate the tag even for a single pass.

Use this policy only for records whose original writer is known to have omitted the version when using v1.0. This example assumes the same Argon2 variant and matching associated data. The engine continues writing v1.3.

```java
var policy = VerificationPolicy.builder()
        .versionlessAs(Version.V10)
        .allowedVersions(Version.V10, Version.V13)
        .build();
var engine = Argon2.builder().version(Version.V13).verificationPolicy(policy).build();
var result = PasswordMigration.within(engine).verifyAndMigrate(password, stored);
if (result.authenticated()) {
    result.replacement().ifPresent(updated -> {
        // Persist updated only if the stored credential has not changed since it was read.
    });
}
```

`versionlessAs` supplies a missing revision. It leaves explicit versions untouched. With only this setting, a v1.3 engine still rejects v1.0 with `VerificationStatus.DISALLOWED`. The source violation from `planRehash` changes from `MISSING_VERSION` to `VERSION`. The allowlist above permits both inferred and explicit v1.0 records as well as the v1.3 replacement. Limit this policy to the affected accounts and remove it once migration is complete.

The equivalent Kotlin policy uses the same two settings.

```kotlin
val policy = verificationPolicy {
    versionlessAs = Version.V10
    allowedVersions = setOf(Version.V10, Version.V13)
}
```
