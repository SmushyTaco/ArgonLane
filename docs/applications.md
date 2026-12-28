# Application guide

[API guide](API.md) · [Getting started](../README.md)

## Credential verification and migration

Store the entire PHC string, including the version, costs, salt and tag. Default writes use Argon2id v1.3 with 64 MiB, three passes, four lanes, a random 16-byte salt and a 32-byte tag. `verifyAndRehash` can return a fresh replacement after successful authentication. Update the database only if the stored value still matches the one you checked.

Use `verify` for a yes/no check or `verifyDetailed` for an authentication status. Neither requires a current write key. Use `verifyAndAssess` to evaluate migration policy after a match. Use `assessRehash` to inspect migration reasons without authenticating. `reductions()` identifies the protected settings the target would lower. Custom policies can compare `context.sourceProfile()` and `context.targetProfile()` including salt length and the resolved PHC tag length. For versionless PHC records, pass the known source revision to `hash.parameters(version)` or configure `versionlessAs` on the verifier. The resolved revision must also be allowed by the verification policy. See [migrating versionless v1.0 hashes](migration.md#migrating-versionless-argon2-v10-hashes). `hash.parameters()` requires an explicit stored revision. Use `hash.fields()` to inspect just the PHC parameters. `Argon2ParameterFields.parse(text)` parses those fields without guessing the variant, revision or output length. Read `hash.algorithm()`, `hash.memory()`, `hash.iterations()`, `hash.parallelism()`, `hash.associatedData()`, `hash.saltLength()` and `hash.tagLength()` directly even when the revision is absent. When a key rotates, `verifyAndRehash` preserves a stronger stored profile unless explicitly authorized to change it. On the returned `UpgradeResult`, `wouldDowngrade()` describes the proposed change and `downgraded()` describes the generated replacement. Use `retainedProfile()` to see whether rotation kept the original settings. A custom policy returning `false` keeps the original hash settings even when the proposed costs are higher. Rotation still uses the new key and a fresh salt.

A rotating keyring supplies its own write ID. If a copied engine or profile has a static key ID, use `engine.toBuilder().clearKeyId().keyring(keys).build()`. This leaves stored credentials and their historical key IDs intact.

Use `PasswordMigration.within(engine)` for ordinary upgrades. For a legacy route use [`PasswordMigration.between(source, destination)`](migration.md#migrating-between-engines). After persisting a replacement, route later logins to the destination. A deferred migration preserves a valid login. The [shared cost interfaces](migration.md#proposed-and-applied-cost-reductions) distinguish the proposal from the generated replacement. Use `CostComparison.reductions()` and `wouldDowngrade()` for the configured target. On an `UpgradeResult`, `MigrationResult` or credential-free `MigrationReport`, use `CostOutcome.replacementGenerated()` to check whether a hash was produced and `appliedReductions()` or `downgraded()` to see which costs decreased. A key rotation can preserve the stronger stored profile, in which case `retainedProfile()` is true and no reduction was applied. For manual planning, `planRehash` returns a `MigrationDecision` with a status and an optional plan. `SOURCE_DISALLOWED` identifies a source metadata rejection. Read `decision.sourceViolation()` for its cause. `SOURCE_BUDGET_EXCEEDED` means the stored credential requires more workspace than the source runtime permits. Inspect `PasswordPolicyException.violation()` for typed write failures.

[VerificationOutcome](passwords.md#shared-verification-outcomes) exposes the original authentication result from `verifyDetailed`, `verifyAndAssess` and `verifyAndRehash`. Read `matches()` and `unmappable()` directly on any of the three results. Use [MigrationDiagnostics](migration.md#shared-migration-diagnostics) to inspect destination refusals during planning, writing or migration.

`verifyDetailed` distinguishes a mismatch, a malformed record, an out-of-policy record and an unknown pepper key. For `DISALLOWED` results, `violation()` identifies the first rejected constraint, such as `MEMORY_COST` or `PASSWORD_LENGTH`. Kotlin exposes `violationOrNull`. The same diagnostic is available after `verifyAndAssess` and `verifyAndRehash`. Infrastructure failures raise `Argon2Exception` with a stage and reason. Give callers a generic authentication response and handle operational errors separately.

When a separate verifier has already authenticated a legacy password, `writeAfterAuthentication` returns a `PasswordWriteResult`. Check `written()` for a generated replacement or `deferralReason()` for a deferral. Only the verifier establishes identity. For Argon2 credentials, use `PasswordMigration.verifyAndMigrate` to verify and apply migration policy together. Inspect `assessment()` for the original comparison when available and `deferralReason()` for why an update was deferred. Spring forwards the same comparison to its credential-free migration listener. An assessment's `migrationIntent()` preserves the original engine and route request even after a veto. Check `engineChanged()` and `routeChanged()` for approval and `status()` for the outcome.

## Kotlin and raw keys

```kotlin
import com.smushytaco.argonlane.kotlin.*

val engine = argon2id { memory = 64.MiB }
val salt = engine.generateSalt()
engine.withDerivedKey(password, salt, 32) { bytes ->
    // Initialize the cipher here. The temporary byte array is cleared on exit.
}
```

The `argon2id`, `argon2i` and `argon2d` factories select their variant before the block runs and reject conflicting assignments or profiles. Use `argon2 { profile(trustedProfile) }` to let a profile select the variant.

For encrypted data, persist the salt, exact input parameters and format version with the ciphertext. Changing the parameters changes the derived key. Keep a password verifier separate from any encryption key.

## Spring Security

Use `argonlane-spring-security` for a standalone encoder. On the module path the adapter resolves Commons Logging automatically. Your application chooses the logging backend. With `argonlane-spring-boot-starter`, opt in through configuration. Existing encoder beans take precedence.

```yaml
argonlane:
  enabled: true
  password-encoder:
    mode: delegating
    write-id: argonlane
    spring-argon2-aliases: true
    spring-argon2-charset: UTF-8
    accept-bare-argon2: true
    upgrade-legacy-ids: true
```

This example requests migration of legacy identifiers after successful authentication. The two historical Spring aliases default to UTF-8 independently of the writer. See [Spring charset routes](spring-security.md#spring-charset-routes) for custom encodings. It writes `{argonlane}` hashes and accepts the historical Spring Argon2 identifiers and bare Argon2 records within policy. Use `direct` to write bare PHC strings. Register each legacy encoder directly or use `.register("legacy", ArgonLanePasswordVerifier.of(previousEngine))` for a read-only route. An optional third argument sets a complete migration policy for that route, overriding the router default. For unprefixed records from a different engine, select a dedicated verifier with `.acceptBareArgon2(ArgonLanePasswordVerifier.of(previousEngine))`. An optional second argument sets the bare route's migration policy. Adapters sharing the same engine follow the alias setting. The builder rejects nested ArgonLane migrators so route protections stay in effect. Password changes need a persistent `UserDetailsPasswordService` or equivalent. When a source permits longer passwords than the destination or its limits are unknown, automatic migration is skipped. Use `ArgonLanePasswordMigrator.verifyAndMigrate(password, stored)` to check the actual credential. A deferred migration keeps the successful authentication and leaves the original record intact. See [migration examples](spring-security.md).

For credential-free reporting, use `MigrationReport.from(result)` in Java or `result.toReport()` in Kotlin after authentication. Both types implement [`MigrationOutcome`](migration.md#reporting-a-migration) in the core module. Only the result can contain a replacement. Converting it to a report leaves storage to the caller.

For Spring logins with automatic migration, register `migrator.authenticationProvider(users, updates, timingProfile)` with your authentication manager. The update service must atomically replace the original credential only if it still matches. A concurrent change raises `StaleCredentialException` and stops fallback through Spring’s provider manager. Expected migration deferrals, including unavailable write keys, preserve authentication. An optional `MigrationListener` receives a credential-free `MigrationReport` with the outcome, observed cost reductions and any deferral reason, policy violation or admission failure. For `ADMISSION_REJECTED`, read `admissionFailure()` on the decision, result or report to distinguish budget, queue, timeout and interruption failures. See [the provider example](spring-security.md#migration-aware-authentication).

For verification-only services use `ArgonLanePasswordVerifier.of(engine)` or enable the starter with `argonlane.password-encoder.mode=verifier-only`. This controls Spring adapter registration. The underlying `Argon2` bean can still hash and upgrade credentials. To authenticate through Spring, register `verifier.authenticationProvider(users, timingProfile)` as an `AuthenticationProvider` bean. Use `PasswordProfile.from(representativeHash)` to preserve the salt length and costs of a trusted record for unknown-user checks. This path never requests a write key. See the [Spring guide](spring-security.md) for configuration and migration permissions.

## Additional capabilities

- [Calibrate iterations](configuration.md#iteration-calibration) on a representative machine with `engine.calibrateIterations(Duration.ofMillis(250))`. Check the median, `meetsTarget()` and the stopping reason in `limit()` before applying the result.
- [Verify a raw tag](low-level.md#raw-tag-verification) with `engine.verifyRaw(password, salt, tag)` when the original parameters and tag length are known. For stored PHC strings, use `verify`.
- [Migrate a legacy encoding](migration.md#charset-migration) with `PasswordMigration.within(engine, ISO_8859_1, UTF_8)`. Verify with the original password characters, then store the returned replacement together with its new encoding or Spring route ID.
- [Use an explicit charset](passwords.md#character-encodings-and-erasure) for legacy records. Text defaults to UTF-8. If a legacy charset cannot represent a valid password, verification returns `false` and detailed checks report `UNMAPPABLE`. For raw bytes, pass `PasswordEncoding.binary()` to [metadata checks](migration.md#encoding-aware-rehash-plans). Changing a charset requires the original characters. `PasswordBuffers.wipe` clears caller-owned arrays, remaining buffer ranges and memory segments.
- Choose Argon2id, Argon2i or Argon2d and v1.0 or v1.3. Supply salts, secret peppers, public key IDs and associated data.
- Use arrays, byte buffers or memory segments. Reuse exact-sized workspaces or lease a prefix with `workspace.view(engine.parameters())`, request page locking and inspect explicitly filled blocks. For caller-owned memory, use `Argon2Blocks.BLOCK_ALIGNMENT` in Java or `arena.allocateArgon2Memory(parameters)` in Kotlin.
- The ordinary runtime releases private scratch after each call. Enable [private workspace reuse](runtime.md#admission-and-private-workspace-reuse) with `workspacePooling(true)` or `sustainedLoad()`. The preset caches up to one erased workspace per admission slot within the configured memory budget. Each idle entry expires after 60 seconds by default. With pooling off or a zero timeout, no expiration timer runs. Explicit cache settings, including `workspacePooling(false)`, take precedence.
- At application unload, close owned runtimes and call `Argon2Runtime.shutdownShared()` if you own the class loader and use its shared pool. The Kotlin equivalent is `shutdownSharedRuntime()`.
- Shared workers are the default. For sustained traffic, try `Argon2Runtime.builder().sustainedLoad().build()`, the Kotlin DSL's `sustainedLoad()` or Spring Boot's `argonlane.runtime.sustained-load=true`. On JVMs with at least eight visible processors this selects four isolated groups of two workers. Each request uses one group, which can increase single-request latency. Explicit worker, scheduling and concurrency settings win in either order. Automatic slot counts follow the final worker count, even after `toBuilder()`. Use `maxConcurrentOperations(AUTOMATIC)` to clear an explicit slot count. [Reset any of eight settings](runtime.md#resetting-individual-runtime-settings) independently in Java, Kotlin or Spring Boot, including the cache entry count and byte limit. With locking off, the preset budgets exactly 256 MiB plus 252 bytes for four aligned default workspaces. The ordinary budget of 256 MiB plus 126 bytes fits two simultaneous verifications at the default 128 MiB ceiling. Its optional cache retains up to 128 MiB plus 126 bytes. Automatic limits account for the selected locking policy. Explicit budgets always take precedence. [Check how many worker groups fit your workspace budget](runtime.md#choosing-a-worker-scheduling-mode) and [benchmark both modes](benchmarks.md#mixed-workspace-latency) with your expected concurrency.
- [Consumer input types](memory.md#consumer-input-types) let your own builder accept mutable sizes and supported special values. Choose [mutable-only settings](memory.md#mutable-only-settings) for in-place arithmetic. Use `toMutable()` for an independent accumulator and `toImmutable()` to capture a setting for ArgonLane. Both preserve automatic and unlimited tokens.
- Use [explicit memory sizes](memory.md#memory-sizes) from `com.smushytaco.argonlane.memory`. In Java, write `.memory(MemorySize.ofMiB(64))`. In Kotlin, import `com.smushytaco.argonlane.kotlin.MiB` and write `memory = 64.MiB`. Spring Boot accepts single sizes and arithmetic expressions. For four aligned 64 MiB workspaces with locking off, use `argonlane.runtime.workspace-memory-budget=(64MiB + 63B) * 4`. See the [Spring Boot guide](spring-boot.md).
- Bound memory, active derivations, queue size, wait time and Rayon workers. Java, Kotlin and Spring Boot default to at most four workers, limited by the processors visible to the JVM. Use `runtime.workspaceCharge(parameters)` to [size the budget](runtime.md#sizing-a-workspace-budget) including alignment overhead. Inspect logical and charged bytes through statistics or Micrometer.
- Use `argonlane-jca` for Java 25 KDF and SecretKeyFactory. **Oracle provider authentication** requires a JCE-signed provider. See [provider signing](../CONTRIBUTING.md#provider-signing) before deploying on a JVM enforcing this requirement. The direct API and Spring adapter operate independently.

Configure [sensitive memory locking](memory-locking.md#sensitive-pages) independently for temporary password buffers (`temporaryMemoryLock`), managed peppers (`pepperMemoryLock`) and native derived keys (`derivedKeyMemoryLock`). All three default to `OFF`. Enabled categories share 1 MiB by default. You can also [cap individual categories](memory-locking.md#shared-and-individual-budgets) or disable any of the four ceilings with `MemorySize.UNLIMITED`. Choose [automatic, finite, or unlimited workspace and cache budgets](runtime.md#automatic-and-unlimited-settings). The finite defaults track the preset. `memoryLockAllowance` caps one combined OS request for all enabled locks. Use `runtime.copySecret(...)` and `engine.deriveSecret(...)` with try-with-resources.

For startup checks, use `Argon2Runtime.diagnostics()` before creating an engine. It reports load failures and tries a one-page lock. To test a full workspace, use `runtime.probeMemoryLock(parameters)`. Use `runtime.memoryLockDiagnostics()` to inspect the process limits. [Opt-in limit adjustment](memory-locking.md) supports Windows, Linux, macOS and FreeBSD. Call `engine.validatePasswordHashing()` to check a PHC write profile without computing a hash.

## Java Flight Recorder

ArgonLane has six opt-in events for native loading, computation, queue waits, admission rejections, failures and workspace usage. Runtime listeners distinguish capacity refusals from operational failures during admission. The computation event includes workspace release and recycling. Download [argonlane.jfc](argonlane.jfc) or use the copy in this repository.

```sh
java --enable-native-access=ALL-UNNAMED -XX:StartFlightRecording=settings=docs/argonlane.jfc,filename=argonlane.jfr,dumponexit=true -jar app.jar
jfr print --events "com.smushytaco.argonlane.*" argonlane.jfr
```

The events omit credentials, derived bytes and password match results. See the [recording guide](diagnostics.md#java-flight-recorder) for event fields, timing and Native Image support.

## Build

Use Temurin 25, stable Rust, Cargo, Clang, LLD and the LLVM archive tools. Windows builds use the MSVC ABI with LLVM’s lld-link. On Windows use `gradlew.bat` in place of `./gradlew`.

```sh
./gradlew build prepareKotlinIdeaImport preparePlatformTests
./gradlew :argonlane-consumers:check
```

The first command runs the test suites and documentation checks, builds the nested Boot example and stages the publications. The second tests Java, Kotlin and Spring against those artifacts on both the class path and the module path, including Boot startup, authentication and migration.

The consumer suite inspects all six published module descriptors and runs the Java and Kotlin clients in a `jlink` image without external JARs, JFR, JSpecify or Spring. The Java client discovers the JCA provider through `ServiceLoader`. The Spring Boot client runs on a full JDK and in a [hybrid `jlink` runtime](spring-boot.md#hybrid-jlink-runtime) with core linked into the image and the Spring JARs on the external module path. CI repeats the JPMS suite on the GraalVM JVM for Linux x64 and ARM64, macOS ARM64 and Windows x64.

Open `build/dokka/html/index.html` for the combined API reference.
