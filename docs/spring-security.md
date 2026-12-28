# Spring Security

[API guide](API.md) | [Runnable Spring Security example](../examples/src/main/java/example/SpringSecurityExample.java)

The Spring Security adapter resolves the Commons Logging facade (`org.apache.commons.logging`) on the module path. The Spring Boot starter inherits this dependency. Your application chooses the logging backend. The adapter adds no backend and needs no extra `--add-modules` flag for Commons Logging. If you replace the facade itself on the module path, the replacement must provide that module name.

`ArgonLanePasswordEncoder` implements [PasswordEncoder](https://docs.spring.io/spring-security/reference/api/java/org/springframework/security/crypto/password/PasswordEncoder.html). It has `defaults()`, `of(Argon2)`, `builder()`, `springSecurity52()` and `springSecurity58()` factories. The latter two reproduce historical *write* settings for interoperability tests. Ordinary verification reads the settings from the stored PHC string.

```java
@Bean
PasswordEncoder passwordEncoder() {
    return ArgonLanePasswordEncoder.defaults();
}
```

The encoder writes bare PHC text beginning with `$argon2id$`. `encode`, `matches` and `upgradeEncoding` follow the target Spring Security null and empty-input contracts. `encode("")` produces a hash, but Spring never authenticates an empty password. A malformed or out-of-policy hash cannot authenticate. Operational failures are distinguishable from user mistakes. No matching by encoding a second time with a random salt.

```java
@Bean(destroyMethod = "close")
Argon2Runtime argonRuntime() {
    return Argon2Runtime.builder()
        .workerThreads(4)
        .maxConcurrentOperations(2)
        .maxQueuedOperations(8)
        .admissionTimeout(Duration.ofMillis(250))
        .build();
}

@Bean
PasswordEncoder passwordEncoder(Argon2Runtime runtime) {
    return ArgonLanePasswordEncoder.builder()
        .runtime(runtime)
        .memory(MemorySize.ofMiB(64))
        .iterations(3)
        .parallelism(4)
        .saltLength(16)
        .outputLength(32)
        .build();
}
```

The Spring builder supports fixed secrets and rotating keyrings, plus `clearKeyId()`, `clearAssociatedData()` and `withoutSecret()` for resetting borrowed settings. Kotlin can use `ArgonLanePasswordEncoder.of(argon2id { ... })` without a second DSL. Run blocking derivations off reactive event loops.

## Existing databases

| Stored form | How to verify |
| --- | --- |
| `$argon2id$v=19$...` | Direct encoder, or explicit bare-PHC route in mixed mode |
| `{argon2}$argon2id$...` | Delegate ID `argon2` |
| `{argon2@SpringSecurity_v5_8}$argon2id$...` | Delegate ID `argon2@SpringSecurity_v5_8` |
| `{bcrypt}...` or other algorithms | Keep the corresponding existing encoders while these records exist |
| Unknown IDs | Reject. Do not silently route to an arbitrary fallback. |

```java
@Bean
PasswordEncoder passwordEncoder() {
    var argon = ArgonLanePasswordEncoder.defaults();
    Map<String, PasswordEncoder> encoders = new HashMap<>();
    encoders.put("argonlane", argon);
    encoders.put("argon2", argon);
    encoders.put("argon2@SpringSecurity_v5_8", argon);
    encoders.put("bcrypt", new BCryptPasswordEncoder());
    return new DelegatingPasswordEncoder("argonlane", encoders);
}
```

Pick one of the three bean examples. The standard delegate above assumes prefixed records. It writes `{argonlane}$argon2id$...`. For mixed bare and prefixed records, use `ArgonLaneEncoders.delegating(argon).writeId("argonlane").springArgon2Aliases().acceptBareArgon2().register("bcrypt", bcrypt).build()`. Its bare route checks the PHC prefix and rejects unknown IDs. Registering both historical aliases with `springArgon2Aliases()` leaves the builder unchanged if either ID is already taken.

For `matches`, `upgradeEncoding` and `verifyAndMigrate`, the router checks the selected source's encoded length limit before reading password characters or parsing the PHC payload. The limit counts the payload alone. If the reader allows 100 characters, a 100-character hash fits both bare and behind `{old}`. A 101-character hash fails on either route, even if the writer accepts longer hashes. The standalone verifier enforces its own limit too.

For unprefixed credentials from an older engine, use `acceptBareArgon2(ArgonLanePasswordVerifier.of(previousEngine))`. Supply a second `MigrationPolicy` argument to replace the default permissions for that route. Kotlin also supports `acceptBareArgon2(previousEngine.asPasswordVerifier()) { allowCrossEngineCostReduction(false) }`. The last bare-route selection wins. The no-argument overload selects the writer's verifier again. Each bare record goes to exactly one verifier, with no retry against another engine. Successful migrations write the configured prefix. For a rolling migration first deploy readers that accept the new format everywhere. Check column length and remove old encoders only when all affected accounts are migrated. Keep the old write ID if older deployments still need to verify new records.

The ArgonLane helper's `upgradeLegacyIds(true)` also requests an upgrade when only an accepted alias or bare format differs. The default is false. Two adapters wrapping the same engine instance with the same encoding count as aliases, including verification-only adapters. An explicit registration under the write ID is allowed only for the same engine, charset and effective migration policy as the writer. Opaque encoders, separate engines and conflicting policies are rejected at build time. A distinct engine requests a rewrite even at equal cost because its fixed pepper can differ. All protection checks still apply. Third-party routes retain their own verification rules. Spring's separate `upgradeEncoding` and `encode` calls cannot preserve settings that differ from the writer's profile or share a selected key ID. Automatic upgrades therefore skip rotations requiring retained settings. Use `verifyAndMigrate` or the migration-aware provider to perform those rotations with a single write-key selection.

Spring's standard delegating encoder may request an upgrade simply because the identifier changed. Avoid inadvertently lowering costs on high-cost legacy records. Use a compatible write policy, inventory existing profiles first or keep their existing ID. Use the library helper's explicit rehash policy when cost preservation is required.

`upgradeEncoding` indicates whether a hash needs refreshing. Persistence requires wiring an updating `UserDetailsPasswordService` to `DaoAuthenticationProvider` or using the application's equivalent. Persist only after successful authentication, preferably with a compare-and-set update. Test concurrent logins and password changes. A pepper rotation needs the old secret until affected records are replaced or reset.

Upstream references cover [Spring's identifiers](https://github.com/spring-projects/spring-security/blob/main/crypto/src/main/java/org/springframework/security/crypto/factory/PasswordEncoderFactories.java), [Argon2 encoding](https://github.com/spring-projects/spring-security/blob/main/crypto/src/main/java/org/springframework/security/crypto/argon2/Argon2EncodingUtils.java) and [the authentication update path](https://github.com/spring-projects/spring-security/blob/main/core/src/main/java/org/springframework/security/authentication/dao/DaoAuthenticationProvider.java).

## Spring charset routes

The direct Spring encoder and verifier expose their configured `PasswordEncoding.Text` through `encoding()` in Java and `passwordEncoding` in Kotlin. Their `charset()` accessors still return a `Charset`. Custom rehash policies see the text encoding selected by the matching Spring route.

`springArgon2Aliases()` reads `{argon2}` and `{argon2@SpringSecurity_v5_8}` as UTF-8, even when the writer uses another charset. For custom historical data, `springArgon2Aliases(ISO_8859_1)` sets both source encodings. Register each ID separately if their encodings differ. Bare records still follow the writer unless given a dedicated verifier. In Kotlin, `engine.asPasswordEncoder().withSpringArgon2Aliases()` builds a tagged migrator. Its optional `sourceCharset` argument controls the aliases.

Assign a distinct ID to each encoding. A read-only verifier needs no write key. Register the old ID directly or through an `ArgonLaneEncoderCustomizer` in Boot delegating mode.

```java
var writer = ArgonLanePasswordEncoder.of(engine, UTF_8);
var legacy = ArgonLanePasswordVerifier.of(engine, ISO_8859_1);
var router = ArgonLaneEncoders.delegating(writer)
        .writeId("argon2-utf8")
        .register("argon2-latin1", legacy)
        .build();
var result = router.verifyAndMigrate(password, storedWithPrefix);
```

A successful replacement includes `{argon2-utf8}`. Store it intact. For unprefixed legacy records select `acceptBareArgon2(legacy)`. The router never tries multiple encodings. `upgradeEncoding` declines cross-charset rewrites because it receives no characters to test for representability or length. Use the credential-aware migration call or authentication provider. `ArgonLanePasswordEncoder.builder().charset(...)`, Kotlin `engine.asPasswordEncoder(charset)` and `engine.asPasswordVerifier(charset)` select one route encoding.

## Cross-encoder migrations

`ArgonLaneEncoders.Builder.build()` resolves migration settings once for each registered ArgonLane reader, including aliases, the write ID and any bare PHC route. Reusing the builder leaves earlier routers unchanged. A router consults the keyring at request time, so rotating the active key takes effect without rebuilding. It never caches credentials or authentication results.

On an Argon2 route, malformed UTF-16 fails authentication. When a third-party verifier authenticates malformed text such as an unpaired UTF-16 surrogate, migration defers with `INVALID_TEXT`. Valid text outside the writer's charset produces `DESTINATION_ENCODING_UNSUPPORTED`. Neither outcome generates a replacement.

Spring's `verifyAndMigrate` propagates exceptions from the rehash policy and salt generator unchanged. Even if a callback throws `MalformedPasswordException`, the caller receives the original exception. Handle it as a callback failure instead of counting it as a failed login or a deferred write.

Register a verification-only adapter or the underlying `ArgonLanePasswordEncoder` for each legacy ID. The verification-only route can use a retired keyring or an engine whose current write profile exceeds its read limits. Passing another `ArgonLanePasswordMigrator` to `register` throws `IllegalArgumentException` before changing the routing table. A route registered with a separate ArgonLane encoder can verify its own records without authorizing replacement. The router checks the source pepper configuration and stored associated data against the writer. These permissions default to false. An application can opt in for a trusted set of legacy routes.

```java
var encoder = ArgonLaneEncoders.delegating(writer)
        .migrationPolicy(MigrationPolicy.defaults())
        .register("legacy", ArgonLanePasswordVerifier.of(previousEngine))
        .register("renamed", previousEncoder,
                MigrationPolicy.builder().allowAssociatedDataChange(true).build())
        .register("protected", retiredVerifier, MigrationPolicy.defaults())
        .build();
```

Two-argument registrations inherit the router's default at build time. The three-argument overload accepts either an ArgonLane encoder or verifier. Its policy replaces the complete default for that ID, regardless of registration order. Pass `MigrationPolicy.defaults()` to deny all optional changes on a route even if the router allows some. Opaque third-party encoders cannot use route policies.

Kotlin's `registerRoute` starts each block with all permissions disabled.

```kotlin
val router = ArgonLaneEncoders.delegating(writer)
    .registerRoute("renamed", previousEncoder) { allowAssociatedDataChange(true) }
    .registerRoute("protected", retiredVerifier) {}
    .build()
```

For versionless records the source verifier supplies the effective revision. The writer uses it for both cost comparisons and policy callbacks. Start with `MigrationPolicy.defaults()` and use `toBuilder()` to copy existing permissions. Third-party encoders are opaque and need separate review.

The following rules apply to ArgonLane routes.

1. Removing a pepper or changing associated data requires its own permission. Cost approval grants neither.
2. A custom rehash approval permits the configured costs. A veto blocks an ordinary rewrite. Mandatory rotation still uses the new key, preserving source settings even when the proposed costs increase.
3. `allowCrossEngineCostReduction(true)` also applies during key rotation between distinct engines. Two Spring adapters wrapping the same `Argon2` instance remain aliases, even with `upgradeLegacyIds(true)`. This permission cannot override a custom veto. Core and Spring retain the selected key ID.
4. By default, a cost reduction defers migration unless mandatory rotation can preserve the source settings. Destination policy and resource limits always apply. If a retained profile violates the destination policy, the explicit migration defers the replacement.

## Credential-aware migration

For third-party encoders, `register("legacy", encoder)` defaults to 4096 UTF-16 units each for the password and stored payload. To override both independently use `register("legacy", encoder, 1024, 512)` or Kotlin's `registerRoute`. The payload limit excludes the prefix. Oversized input fails authentication before delegation. Choose bounds that admit existing credentials and separately validate embedded costs in the third-party verifier.

Spring validates its private character copy once for an ArgonLane source and reuses the UTF-8 byte count when encoding it. The source byte limit still applies in the selected charset. The router clears the copy on every exit. A malformed source returns `AUTHENTICATION_FAILED`. Exceptions raised by policy callbacks or salt generation propagate to the caller. A change of charset performs a separate destination encoding after authentication.

For third-party routes, Spring validates the credential with the registered verifier before calling `destination.writeAfterAuthentication(password)`. That core operation accepts `char[]` or `byte[]`, selects one write key ID, checks the proposed PHC size and fixed budget, and only then requests a salt. The returned `PasswordWriteResult` has no authentication status or source assessment. Its `deferralReason()` uses the same `MigrationDeferralReason` enum as migration decisions and results. If the temporary memory budget refuses the initial byte snapshot or text encoding, `deferralReason()` reports `ADMISSION_REJECTED` and `admissionFailure()` reports `BUDGET_EXCEEDED`. The writer never requests a salt for that refusal. After a match, Spring converts the write outcome into a `MigrationResult` and prefixes a replacement exactly once.

| Write outcome | How to handle it |
| --- | --- |
| `written() == true` | `replacement().orElseThrow()` contains a bare PHC string awaiting persistence. Save it only if the original credential is unchanged. |
| `PASSWORD_TOO_LONG` or `DESTINATION_POLICY_REJECTED` | Inspect `violation()` for the exact constraint. |
| `WRITE_KEY_UNAVAILABLE` | The key provider could not select or open the write key, or returned a closed secret. Keep the original credential. |
| `ADMISSION_REJECTED` | Inspect `admissionFailure()` for the runtime refusal. |

A deferred write has an empty `replacement()` and a populated `deferralReason()`. A successful write has no deferral details. Salt generator failures propagate to the caller.

**Only call this method after an external verifier has authenticated the password.** It assumes authentication succeeded and cannot compare source settings. Never use its result to establish identity. For Argon2 sources, use `PasswordMigration.verifyAndMigrate` to authenticate and apply source-profile protections.

The delegating builder returns an `ArgonLanePasswordMigrator` that also implements Spring's `PasswordEncoder`. Boot publishes it in delegating mode. Spring's automatic `upgradeEncoding` sees only the stored record. It returns false when the source has a higher password ceiling or unknown limits, rotation requires retained settings, the write ID is unavailable, or the proposed profile fails preflight. Spring calls `encode` separately. The key or available resources can change between calls. Use the explicit operation below instead when the submitted credential is available.

```java
MigrationResult result = encoder.verifyAndMigrate(password, stored);
switch (result.status()) {
    case AUTHENTICATION_FAILED -> denyLogin();
    case CURRENT -> completeLogin();
    case DEFERRED -> {
        recordDeferral(result.deferralReason().orElseThrow());
        completeLogin();
    }
    case MIGRATED -> {
        if (replaceIfUnchanged(stored, result.replacement().orElseThrow())) {
            completeLogin();
        } else {
            denyLogin();
        }
    }
}
```

These application callbacks are illustrative. Check authentication before granting access and apply your normal account checks. A migration result is not a database write. Compare the original credential atomically before replacing it. The optional replacement already includes the writer's Spring prefix. Never log it. A mismatch has neither a reason nor a replacement. When migration is deferred, retain the existing hash. Reasons cover the byte ceiling in the destination charset, invalid legacy text, protected costs, context or pepper changes, a custom veto, an unavailable write key or rejected admission. A destination that cannot read its proposed replacement, for example after a longer public key ID exceeds the encoded length limit, reports `DESTINATION_POLICY_REJECTED`. Ordinary PHC writes throw `PasswordPolicyException`, a subtype of `IllegalArgumentException`, for these policy violations. Inspect `exception.violation()` (Kotlin `exception.violation`) for the `PasswordPolicyViolation` instead of matching exception text. The encoded byte ceiling applies to the selected charset. Verification still returns a rejected status for out-of-policy input. Failures reading the original key or authenticating via a backend propagate.

## Migration-aware authentication

Register the returned provider with your authentication manager for username and password logins. Supply a trusted timing profile so a missing account incurs synthetic verification without selecting or opening a pepper. The optional listener receives a credential-free `MigrationReport` after a successful login decision and any required update.

```java
@Bean
AuthenticationProvider migrationProvider(ArgonLanePasswordMigrator migrator,
        UserDetailsService users, PasswordUpdateService updates, PasswordProfile timingProfile) {
    return migrator.authenticationProvider(users, updates, timingProfile,
            report -> recordMigrationMetric(report.status(), report.assessment(), report.deferralReason(), report.violation(),
                    report.admissionFailure()));
}
```

Implement `PasswordUpdateService.replaceIfUnchanged(user, expected, replacement)` as a single conditional database update. Match the account and the complete verified value using an exact comparison. Store the complete replacement, including its prefix. Return true only if exactly one row changed. Return false for a stale credential. The provider raises `StaleCredentialException`, an `AccountStatusException` that stops Spring's `ProviderManager` from trying another provider or its parent. Require a fresh login. Propagate storage errors. Never log either hash. The metric callback above is application code and can be omitted.

Account checks run before persistence. A deferred replacement leaves the credential untouched and the login succeeds. Spring preserves the comparison when adding the route prefix and when reporting the persisted update. The report includes the status, optional assessment, profile retention flag, observed cost reductions, optional deferral reason and, where applicable, the exact `PasswordPolicyViolation` or admission `FailureReason`. An unsuccessful authentication or a failed update produces no report. Runtime exceptions from the listener are ignored. Use this provider instead of enabling a second DAO password-upgrade path for the same accounts.

Kotlin callers can use `migrator.asAuthenticationProvider(users, updates, timingProfile) { report -> … }` with `report.assessmentOrNull`, `report.deferralReasonOrNull`, `report.violationOrNull` and `report.admissionFailureOrNull`. The core extensions include `profile.tagLength`, `hash.planMigrationOrNull(migration)`, `plan.preservesSourceProfile`, `plan.replacementProfile` and `plan.hashIfRecommendedOrNull(password)` for both `CharArray` and `ByteArray`.

## Verification-only authentication

If you already have an `ArgonLanePasswordEncoder`, use `encoder.verifier()` to get the same read-only adapter the encoder uses for `matches`. It shares the engine, charset, verification policy, pepper configuration and runtime. Repeated calls return the same instance. The verifier borrows these resources and needs no separate cleanup.

```java
ArgonLanePasswordVerifier verifier = encoder.verifier();
boolean matches = verifier.matches(raw, stored);
```

The verifier accepts bare PHC records. For records with an encoder ID such as `{argonlane}`, use the delegating router. If you only need verification, inject `ArgonLanePasswordVerifier` or create one with `ArgonLanePasswordVerifier.of(engine, charset)`. The single-argument factory defaults to UTF-8. To authenticate through Spring, register this provider with the authentication manager.

```java
@Bean
AuthenticationProvider authenticationProvider(ArgonLanePasswordVerifier verifier,
                                              UserDetailsService users) {
    var timingProfile = PasswordProfile.rfc9106LowMemory();
    return verifier.authenticationProvider(users, timingProfile);
}
```

Choose a trusted representative `PasswordProfile` for synthetic work. `PasswordProfile.from(storedHash)` preserves the actual salt and output lengths. The one-argument overload uses the engine profile, including its configured salt length. Missing users trigger a synthetic verification under the same runtime and verification limits. The provider preserves Spring account checks, never writes credentials and needs no current key. Different record costs can still produce different timings. This provider is also appropriate when a restrictive password ceiling would reject the dummy credential that Spring's standard DAO provider encodes. In that case, use it explicitly for verification and keep writes separate.
