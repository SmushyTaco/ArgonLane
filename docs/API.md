# ArgonLane 1.0 API guide

[Quick start](#quick-start) | [Distribution](#distribution) | [Package guide](#package-guide) | [Runnable examples](../examples/README.md)

## Guides

The [application guide](applications.md) covers credential migration, Kotlin key derivation, Spring Security, runtime configuration and JFR.

| Guide | Topics |
| --- | --- |
| [Engine configuration](configuration.md) | Parameters, limits, profiles and calibration |
| [Memory sizes and budgets](memory.md) | Units, expressions, mutable sizes and typed settings |
| [Password hashes and verification](passwords.md) | PHC records, policies, text encodings and pepper handling |
| [Password migration](migration.md) | Rehashing, charset changes, cost comparisons and key rotation |
| [Key derivation and low-level memory](low-level.md) | Raw tags, blocks and caller-owned workspaces |
| [Runtime and resource management](runtime.md) | Scheduling, admission, pooling and listeners |
| [Memory locking](memory-locking.md) | Sensitive buffers, workspace pages, lock budgets and process limits |
| [Diagnostics and errors](diagnostics.md) | Runtime information, native diagnostics, failure reporting, Flight Recorder and the bridge contract |
| [Kotlin](kotlin.md) | DSL, extension functions and scoped operations |
| [Java Cryptography Architecture](jca.md) | Provider registration, key specifications and signing |
| [Spring Security](spring-security.md) | Encoders, credential migration and authentication |
| [Spring Boot starter](spring-boot.md) | Configuration properties, metrics and hybrid jlink images |
| [RustCrypto correspondence](rustcrypto.md) | Mapping between the native implementation and JVM APIs |

For local development, see the [build instructions](../CONTRIBUTING.md#building-from-source),
[cross-compilation guide](cross-compilation.md) and [benchmarks](benchmarks.md).

## Distribution

Use group `com.smushytaco`, base package `com.smushytaco.argonlane` and project name `ArgonLane`. The primary Java type is `Argon2`. Each published module has a JPMS descriptor. Examples assume imports. In signature lists, braces such as `{byte[], char[]}` mean one overload per type, lengths are bytes unless specified, and builders return themselves from each setter.

| Artifact | What it adds |
| --- | --- |
| `argonlane` | Java API, FFM bridge, native binaries, PHC strings, resource policies and diagnostics |
| `argonlane-kotlin` | Idiomatic DSL and extensions for the complete Java API |
| `argonlane-jca` | JCA factories and Java 25 KDF services |
| `argonlane-spring-security` | Standalone Spring Security encoder and migration helpers |
| `argonlane-spring-boot-autoconfigure` | Configuration properties, conditional beans and optional metrics |
| `argonlane-spring-boot-starter` | Spring Boot convenience dependency |
| `argonlane-bom` | Align versions across modules |

`argonlane-native` is a build-only Rust project. Core requires neither Spring nor the Kotlin runtime. It ships native libraries by target, without requiring users to install Rust. Enable native access on the class path with `--enable-native-access=ALL-UNNAMED` or grant just `--enable-native-access=com.smushytaco.argonlane` on the module path. No automatic fallback to another algorithm or provider.

The CI matrix targets Windows, Linux (glibc and musl), macOS and FreeBSD on x64 and ARM64. The [Linux musl guide](cross-compilation.md#linux-musl) covers Alpine deployment and loader selection. Check the workflow results for the specific revision before deploying it.

## Package guide

The core module exports the packages below. Java and Kotlin wildcard imports cover a single package. For example, import `com.smushytaco.argonlane.Argon2` for the engine and `com.smushytaco.argonlane.password.PasswordHash` for parsed credentials.

| Package | Use it for |
| --- | --- |
| `com.smushytaco.argonlane` | `Argon2`, `Argon2Runtime` and `Secret` |
| `com.smushytaco.argonlane.config` | Algorithms, versions, parameters, limits, key IDs, associated data and verification policy |
| `com.smushytaco.argonlane.exception` | Core exceptions, including native failures and password policy errors |
| `com.smushytaco.argonlane.listener` | `Argon2Listener` callbacks |
| `com.smushytaco.argonlane.lowlevel` | `Argon2LowLevel`, `Argon2Blocks` and `Argon2Workspace` for explicit memory management |
| `com.smushytaco.argonlane.memory` | Memory sizes, units, budgets, locking policies, allowances and automatic settings |
| `com.smushytaco.argonlane.migration` | `PasswordMigration`, `MigrationDecision`, `RehashPlan`, `CostComparison`, `CostOutcome`, `MigrationDiagnostics`, `MigrationOutcome`, `MigrationResult`, `MigrationReport` and migration policies |
| `com.smushytaco.argonlane.password` | PHC records, `VerificationOutcome`, `PasswordWriteResult`, password profiles, keyrings, policy violations and verification outcomes |
| `com.smushytaco.argonlane.platform` | `RuntimeInfo`, `NativeDiagnostics`, memory lock diagnostics, failure stages and reasons |
| `com.smushytaco.argonlane.report` | Operation, rejection and admission failure reports and runtime statistics |

The Kotlin extensions remain in `com.smushytaco.argonlane.kotlin`. The Spring Security adapter exposes `StaleCredentialException` in `com.smushytaco.argonlane.spring.exception`. Packages under `com.smushytaco.argonlane.internal` are outside the public API. JPMS grants only `com.smushytaco.argonlane.spring` access to the internal migration bridge for legacy routing and text checks. Migration validators and profile comparisons remain private to core. Only the Kotlin module receives access to the internal defaults package. Its DSL previews use the same rules as the Java runtime and recompute automatic limits as settings change. Applications on the classpath should also use the public packages.

## Quick start

```java
// password is a caller-owned char[]. Obtain it without creating extra strings where possible.
var argon = Argon2.id();
String stored = argon.hash(password);
UpgradeResult result = argon.verifyAndRehash(password, stored);
boolean ok = result.matches();
if (ok && result.replacement().isPresent()) {
    String replacement = result.replacement().orElseThrow().encode();
    // Atomically replace the verified value. Reject the login if the value changed.
}
```

```java
// For encrypted files, persist the salt and exact parameters alongside the ciphertext.
var params = Argon2Parameters.rfc9106LowMemory();
var argon = Argon2.of(params);
byte[] salt = argon.generateSalt();
byte[] key = argon.deriveKey(password, salt, 32);
try {
    // Initialize the application's cipher here.
} finally {
    Arrays.fill(key, (byte) 0);
}
```

Passwords are borrowed for the call. The caller clears its own arrays. Both `verifyAndRehash` and `verifyAndMigrate` use a private snapshot for authentication and replacement. They clear the snapshot even if a callback fails. Keep the original stable while it is being copied. By default, character inputs use UTF-8 with no normalization, preserve embedded NULs and reject malformed UTF-16. Keep the array stable through conversion. The default encoder validates and sizes the input first. Engine operations use a scoped heap encoding with temporary locking off and an isolated native encoding when enabled. Both paths erase the temporary bytes on return or failure. For UTF-8 PHC operations the core checks the UTF-16 length as a cheap lower bound, then validates the text and checks its exact UTF-8 byte count before allocating the encoding. Over-limit writes throw `PasswordPolicyException`, verification rejects the input and migration can defer the replacement. Malformed text detected during conversion raises `MalformedPasswordException` (an `IllegalArgumentException`). Spring verification treats that input as a mismatch. Raw derivation keeps its own input limits. Byte inputs pass through unchanged. Mutable arrays returned from immutable public values are defensive copies. All sensitive objects redact `toString()`. No passwords, peppers, keys or complete PHC strings in exceptions, logs or metrics.
