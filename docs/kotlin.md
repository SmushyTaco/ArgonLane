# Kotlin

[API guide](API.md)

Kotlin extensions share the `com.smushytaco.argonlane.kotlin` package. A single wildcard import
covers the DSL, memory arithmetic, scoped resources, verification and migration. If you called
top-level Kotlin functions directly from Java in a development build, recompile against the new
file classes. For example, `getAdmissionOverhead` now belongs to `RuntimeKt`.

All Java operations remain callable from Kotlin. The optional module adds builders, scoped helpers and a Kotlin result view. DSL properties mirror their Java builder names. No additional native dependency.

```kotlin
val engine = argon2id {
    memory = 64.MiB
    iterations = 3
    parallelism = 4
    saltLength = 16
}

val encoded = engine.hash(password)
val result = engine.verifyAndAssess(password, encoded)
val assessment = result.assessmentOrNull

engine.withDerivedKey(password, salt, 32) { bytes ->
    // Temporary key is wiped when this scope exits.
}
engine.withWorkspace { memory ->
    engine.deriveKeyInto(password, salt, output, memory)
}
```

The module provides `argon2 { }`, `argon2id { }`, `argon2i { }`, `argon2d { }`, `argon2Parameters { }`, `argon2Runtime { }`, `verificationPolicy { }`, `String.parseArgon2Hash()`, `String.parseArgon2HashOrNull()`, `withDerivedKey`, `withDerivedSecret`, `withBlocks`, `withWorkspace` and `withPepper`. `Verification.isMatch`, `AssessedVerification.isMatch`, `AssessedVerification.assessmentOrNull`, `AssessedVerification.requiresRehash` and `UpgradeResult.replacementOrNull` expose the outcome in Kotlin. Use `profile(engine.passwordProfile)` in the DSL to copy the parameters and salt length. For versionless records, use `hash.passwordProfile(effectiveVersion)`. The DSL accepts `secret` and `keyring`. The last non-null assignment wins. `withBlocks` uses the runtime memory budget and lock policy and `withDerivedSecret` accepts either password type. Both helpers close storage on normal and exceptional exit. `PasswordHash.explicitVersionOrNull` and `NativeDiagnostics.failureReasonOrNull` expose optional fields. Callers must not retain or return a borrowed key. Synchronous methods block. Kotlin services should dispatch to a bounded executor and await completion before cleanup. Spring users can pass the resulting engine to the security adapter.

Use `engine.withPepper(pepper) { scoped -> ... }` with a `ByteArray` or a live, nonempty `MemorySegment` accessible to the calling thread. The runtime copies exactly the supplied bytes, including for a read-only slice, under its pepper locking policy and applicable memory budgets. The copy is wiped and closed when the block returns or throws. Keep the scoped engine inside the block. You still own the original bytes and any arena backing them.

```kotlin
fun verifyWithPepper(
    engine: Argon2,
    password: CharArray,
    stored: String,
    pepper: java.lang.foreign.MemorySegment,
): Boolean = engine.withPepper(pepper) { scoped ->
    scoped.verify(password, stored)
}
```

On a result or Spring report, `reductions` and `wouldDowngrade` describe the configured target. Read `appliedReductions`, `wasDowngraded` and `retainedProfile` for the replacement outcome. If migration defers a proposed reduction in memory cost, `wouldDowngrade` is true, `wasDowngraded` is false and `appliedReductions` is empty.

Use `withRuntime({ workspaceMemoryBudget = 128.MiB }) { runtime -> ... }` to close an owned pool on scope exit. `engine.withSecret(secret) { view -> ... }` borrows the secret for the view. The caller still owns it. Assessments expose `isRecommended`, `wouldDowngrade` and `needsKeyRotation`.

The named factories `argon2id`, `argon2i` and `argon2d` set `algorithm` before the configuration block starts. A matching assignment or profile is valid. Assigning another algorithm or copying a conflicting profile throws `IllegalArgumentException` immediately, before any settings from that profile are copied. Use `argon2 { }` or `argon2Parameters { }` when the caller needs to choose the variant.

Kotlin callers can copy a trusted profile with `argon2 { profile(hash.passwordProfile) }` or specify a missing revision with `hash.passwordProfile(Version.V13)`. The core Kotlin extensions expose `MigrationResult.isAuthenticated`, `assessmentOrNull`, `wouldDowngrade`, `replacementOrNull`, `deferralReasonOrNull`, `violationOrNull` and `admissionFailureOrNull`.

Kotlin callers can use named arguments or a builder block to create the same migration policy. Each block starts with all permissions disabled. The `registerRoute` and `acceptBareArgon2` extensions use this same builder.

```kotlin
val named = migrationPolicy(allowAssociatedDataChange = true)
val configured = migrationPolicy {
    allowAssociatedDataChange(true)
}
check(named == configured)
```

Only enable this permission for a deliberate change of associated data.

With the optional `argonlane-spring-security` artifact on the classpath, use `encoder.verifier` to reuse the [Spring encoder's verification-only adapter](spring-security.md#verification-only-authentication). It keeps the encoder's charset, policy, pepper configuration and runtime. Each access returns the same instance.

```kotlin
val encoder = engine.asPasswordEncoder(Charsets.ISO_8859_1)
val verifier = encoder.verifier
val matches = verifier.matches(rawPassword, stored)
```

For a verification-only service, `engine.asPasswordVerifier(charset)` creates an adapter directly. Omitting the charset selects UTF-8. The base Kotlin API remains usable without Spring.

For an externally verified password, `writeAfterAuthentication` returns a `PasswordWriteResult`. Kotlin exposes `isWritten`, `replacementOrNull`, `deferralReasonOrNull`, `violationOrNull` and `admissionFailureOrNull`. Reserve `isAuthenticated` for the result of a migration that performed verification.

## Nullable configuration properties

Import `com.smushytaco.argonlane.kotlin.*` to read optional Java settings as Kotlin values.

| Kotlin property | Type | Meaning of `null` |
| --- | --- | --- |
| `Argon2Parameters.outputLengthOrNull` | `Long?` | Raw derivations can choose their output length in bytes. |
| `VerificationPolicy.versionlessAsOrNull` | `Version?` | Verification rejects PHC records that omit the version. |
| `VerificationPolicy.rehashPolicyOrNull` | `RehashPolicy?` | The engine uses its default rehash rules. |
| `PasswordEncoding.charsetOrNull` | `Charset?` | The password consists of opaque bytes. |

## Kotlin password helpers

```kotlin
import com.smushytaco.argonlane.kotlin.*
import kotlin.time.Duration.Companion.milliseconds

val engine = argon2id()
val report = engine.calibrateIterations(250.milliseconds, maximum = 6)
val matches = expectedTag.matchesRaw(engine, password, salt, Charsets.ISO_8859_1)
```

`matchesRaw` also accepts a `ByteArray` password or a `CharArray` with the default UTF-8 encoding. Kotlin duration targets must be positive and finite. `password.withEncodedPassword(charset) { bytes -> ... }` and `engine.withDerivedKey(password, charset, salt, 32) { key -> ... }` erase the temporary bytes on exit. Never retain those arrays. Use `wipe()` on caller-owned byte or character arrays, writable byte or character buffers and memory segments.

The runtime DSL accepts explicit values and `AUTOMATIC` through [all eight functions](runtime.md#resetting-individual-runtime-settings). Property assignment still works for explicit values. The three memory properties also accept `AUTOMATIC` directly. For an `Int`, `Boolean` or `WorkerScheduling` property, use the function form to reset it. No compiler plugin is required.

```kotlin
import com.smushytaco.argonlane.memory.Automatic.AUTOMATIC
import com.smushytaco.argonlane.kotlin.argon2Runtime
import com.smushytaco.argonlane.kotlin.copy

argon2Runtime {
    workerThreads = 6
    maxConcurrentOperations(1)
    maxConcurrentOperations(AUTOMATIC)
    maxCachedWorkspaces(1)
    maxCachedMemory = AUTOMATIC
    sustainedLoad()
}.use { runtime ->
    check(runtime.maxConcurrentOperations() == 2)
    check(runtime.maxCachedWorkspaces() == 1)
    runtime.copy {
        workerThreads(8).maxCachedWorkspaces(AUTOMATIC)
    }.use { resized ->
        check(resized.maxCachedWorkspaces() == 4)
    }
}
```

`runtime.copy { }` exposes the Java builder and gives the copy independent workers, counters and resources. The original keeps its explicit one-entry limit.

## Kotlin rehash checks

Import `com.smushytaco.argonlane.kotlin.*`. Use `needsRehash(engine)` for a yes-or-no recommendation or `assessRehash(engine)` for the full assessment. Both extensions support `String` and `PasswordHash` receivers and the same optional arguments as Java, following `engine`. Both inspect metadata without authenticating the password. They use UTF-8 for the policy context. Pass the original charset or a `PasswordEncoding` explicitly for other encodings.

```kotlin
val hash = encoded.parseArgon2Hash()
val assessment = hash.assessRehash(engine)
val recommended = assessment.isRecommended
val wouldReduceCosts = assessment.wouldDowngrade
```

For a versionless record, the default overloads require a configured `versionlessAs` policy. When a trusted source has already established the revision, supply it after the engine. A conflicting explicit revision throws `IllegalArgumentException`.

```kotlin
val rewrite = encoded.needsRehash(engine, Version.V10, Charsets.ISO_8859_1)
val details = hash.assessRehash(engine, Version.V10, PasswordEncoding.binary())
```

For `verifyAndRehash`, read `wouldDowngrade` and `reductions` for the proposal, then `wasDowngraded` and `appliedReductions` for the actual replacement. The `replacementGenerated` and `retainedProfile` properties work on any `CostOutcome`, including Java records.

```kotlin
val result = engine.verifyAndRehash(password, stored)
if (result.retainedProfile) {
    // Rotation kept the original settings, even if the writer proposed a reduction.
    check(result.appliedReductions.isEmpty())
    check(!result.wasDowngraded)
}
```

## Kotlin charset migration

Use `violationOrNull` on `Verification`, `AssessedVerification` or `UpgradeResult` to inspect a policy refusal. Read `hash.keyId` directly, including for versionless records. In `argon2Parameters` and engine configuration blocks, `clearAssociatedData()` resets only the public context. `clearKeyId()` resets only the key selector.

```kotlin
val policy = verificationPolicy { maxMemory = 128.MiB }
val engine = argon2id { verificationPolicy = policy }
val check = engine.verifyDetailed(password, stored)
val rejectedConstraint = check.violationOrNull
```

The shared `VerificationOutcome` extensions work with all three authentication results. Recompile Kotlin callers to pick up the new receiver.

```kotlin
val outcome: VerificationOutcome = engine.verifyAndAssess(password, stored)
val authenticated = outcome.isMatch
val outsideCharset = outcome.isUnmappable
val rejectedConstraint = outcome.violationOrNull
```

Pass both engines directly to `passwordMigration`. When updating existing calls, move the `source` and `destination` assignments out of the DSL block and into the argument list. The compiler now checks that both are present. Both engines are borrowed and must remain usable throughout the migration.

Use `passwordMigration(source = previous, destination = current)` for UTF-8 in both directions and the default policy. Pass the same engine twice for ordinary upgrades. To request a rewrite after a route change on that same engine, use `passwordMigration(engine, engine) { routeChanged = true }`. The optional block also accepts encoding and policy settings.

```kotlin
val migration = passwordMigration(source = previous, destination = current) {
    sourceCharset = Charsets.ISO_8859_1
    destinationCharset = Charsets.UTF_8
}
val result = migration.verifyAndMigrate(password, stored)
if (result.isAuthenticated) {
    result.replacementOrNull?.let { next ->
        // Persist next and its destination encoding together if the original still matches.
    }
}
```

Use `stored.assessRehash(engine, charset)` or `stored.needsRehash(engine, charset)` for a single encoding. For a record with a distinct source encoding use `stored.planMigration(route, charset)` or `stored.planMigrationOrNull(route, charset)`. To reuse those settings, `route.copy { sourceCharset(charset) }` preserves the destination, permissions and route-change request.

The same assessment and planning extensions accept `PasswordEncoding.binary()` or `charset.asPasswordEncoding()`. Read `sourceCharsetOrNull` and `destinationCharsetOrNull` on either a plan or a policy context. Both are null for binary input. When `plan.requiresReencoding` is true, pass the original `CharArray` to `hashIfRecommendedOrNull`.

For one engine use `engine.migrationWithin(Charsets.ISO_8859_1)`. For different engines use `previous.migrationTo(current, Charsets.ISO_8859_1)`. Both default the destination to UTF-8. `withDerivedSecret` and `hashIfRecommendedOrNull` also accept an explicit charset after the password.
