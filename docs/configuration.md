# Engine configuration

[API guide](API.md)

For typed sizes, arithmetic and budget limits, see [memory sizes and budgets](memory.md). For admission and scheduling, see [runtime configuration](runtime.md).

## Algorithm parameters

```java
var parameters = Argon2Parameters.builder()
    .algorithm(Algorithm.ARGON2ID)
    .version(Version.V13)
    .memory(MemorySize.ofMiB(64))
    .iterations(3)
    .parallelism(4)
    .outputLength(32)
    .build();

var argon = Argon2.builder()
    .parameters(parameters)
    .saltLength(16)
    .runtime(Argon2Runtime.shared())
    .verificationPolicy(VerificationPolicy.defaults())
    .build();
```

## Algorithm and parameter types

| Type | Members |
| --- | --- |
| `Algorithm` | `ARGON2ID`, `ARGON2I`, `ARGON2D`, `id()`, `phcName()`, `fromId(int)`, `parse(String)` |
| `Version` | `V10` (16), `V13` (19), `number()`, `fromNumber(int)` |
| `Argon2Parameters` | `builder()`, `toBuilder()`, `algorithm()`, `version()`, `memory()`, `iterations()`, `parallelism()`, `outputLength()` as OptionalLong, `keyId()`, `associatedData()`, `blockCount()`, `workspaceSize()`, `fields()`, `encodeParams()` |
| `Argon2ParameterFields` | `parse(String)`, `encode()`, `memory()`, `iterations()`, `parallelism()`, `keyId()`, `associatedData()`, `resolve(Algorithm, Version, OptionalLong)` |
| `Argon2Parameters.Builder` | `algorithm(Algorithm)`, `version(Version)`, `memory(MemorySize)`, `iterations(long)`, `parallelism(int)`, `outputLength(long)`, `variableOutputLength()`, `keyId(KeyId)`, `associatedData(AssociatedData)`, `build()` |
| `PhcMetadata` | Sealed base class with `bytes()`, `base64()`, `length()` and `isEmpty()` |
| `KeyId`, `AssociatedData` | `empty()`, `of(byte[])`, `fromBase64(String)`, `MAX_LENGTH` and the inherited `PhcMetadata` methods |
| `Argon2Limits` | Public constants for password, salt, secret, memory, pass, lane, tag, key ID, data and PHC bounds. Separate algorithm limits from operational budgets. |

Parameters retain the requested memory cost. The actual number of 1 KiB blocks is rounded down to a multiple of four times the lane count after checking the minimum of eight blocks per lane. The original requested cost remains an input to derivation. Use checked arithmetic. Rust unsigned 32-bit lengths and costs use Java `long` where needed, while JVM array overloads observe array limits. Oversize outputs require segments. No truncation.

`KeyId` is public metadata up to 8 bytes. `AssociatedData` is public input up to 32 bytes and affects the derived value. Key IDs do not independently change the tag. A pepper is secret and never goes into the PHC text. These limits reflect [RustCrypto's parameter model](https://docs.rs/argon2/0.6.0/argon2/struct.Params.html).

Use `PhcMetadata` for operations that read either public field. The factories and builders keep the concrete types separate. Equal bytes in a `KeyId` and an `AssociatedData` value represent different fields and compare unequal. Both types copy supplied arrays and return a fresh array from `bytes()`.

```java
PhcMetadata field = KeyId.of(new byte[] {1, 2, 3});
String encoded = field.base64(); // AQID
```

`Algorithm.phcName()` reuses the lowercase identifier for each variant. PHC parsing still requires the exact lowercase spelling.

When the corresponding PHC fields are absent, the parser reuses the immutable values from `KeyId.empty()` and `AssociatedData.empty()`. Use `isEmpty()` to test for absence. Each parse creates a fresh record, and an omitted version remains unspecified.

## Standalone PHC parameter fields

Use `Argon2ParameterFields.parse(text)` for a comma-separated field such as `m=65536,t=3,p=4`. This replaces the former `Argon2Parameters.parseParams(String)` shortcut. The algorithm, revision and output length are carried elsewhere in a complete PHC record. Supply them explicitly when reconstructing parameters.

```java
var original = Argon2Parameters.builder()
        .algorithm(Algorithm.ARGON2I).version(Version.V10).outputLength(24).build();
var fields = Argon2ParameterFields.parse(original.encodeParams());
var restored = fields.resolve(original.algorithm(), original.version(), original.outputLength());
assert restored.equals(original);
```

`parameters.fields()` and `hash.fields()` expose the immutable fields directly, including for versionless hashes. Use `OptionalLong.empty()` for variable output. For a complete password hash, prefer `PasswordHash.parse(text)` and its revision-aware `parameters` methods.

```kotlin
val fields = "m=65536,t=3,p=4".parseArgon2ParameterFields()
val fixed = fields.resolve(Algorithm.ARGON2I, Version.V10, 24L)
val variable = fields.resolve(Algorithm.ARGON2ID, Version.V13, null)
check(fixed.fields == variable.fields)
```

## Named profiles

| Factory on Argon2Parameters | Memory | Passes | Lanes | Output |
| --- | ---: | ---: | ---: | ---: |
| `rustCryptoDefaults()` | 19 MiB | 2 | 1 | Variable, 32-byte PHC default |
| `rfc9106LowMemory()` | 64 MiB | 3 | 4 | 32 bytes |
| `rfc9106HighMemory()` | 2 GiB | 1 | 4 | 32 bytes |

All three use Argon2id v1.3. The RFC profiles pair with a 16-byte salt. `Argon2.id()` and `Argon2.builder()` start with the 64 MiB profile and variable raw output length. `Argon2.i()` and `Argon2.d()` explicitly select compatibility variants. For one internally allocated high-memory operation, allow exactly 2 GiB plus 63 bytes with locking off or 2 GiB plus 65,535 bytes with locking enabled. For PHC operations, also raise `maxMemory` to at least `MemorySize.ofGiB(2)`. [RFC 9106 §4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4)

## Engine creation

`Argon2` is immutable and thread-safe. Create via `id()`, `i()`, `d()`, `of(Argon2Parameters)`, `builder()` or `toBuilder()`. Inspect `parameters()`, `saltLength()`, `runtime()` and `verificationPolicy()`. The builder accepts `secret(Secret)` or `keyring(PepperKeyring)`, `parameters`, the individual parameter setters above, `saltLength(int)`, `secureRandom(SecureRandom)`, `runtime(Argon2Runtime)`, `verificationPolicy(VerificationPolicy)` and `build()`. A preset replaces earlier algorithm parameters. Subsequent setters override it. The last secret or keyring setter replaces the other selection. The caller owns any borrowed secret and must keep it open while the engine uses it.

Call `engine.validatePasswordHashing()` to check the PHC write profile, exact encoded size and workspace budget at startup. With a keyring this reads the current public key ID. Each write checks the actual salt, tag and metadata lengths before computing Argon2. Raw derivation retains the upstream output range even when a fixed size falls outside the PHC tag range. Writable Spring adapters check PHC configuration at construction. Validation also checks the lifetime of the runtime and any borrowed secret.

Use `clearAssociatedData()` and `clearKeyId()` to reset copied parameter or engine builders. On the engine builder, `withoutSecret()` removes either kind of borrowed key source. It leaves application-owned secrets open. Reset policy overrides with `rejectVersionless()` and `defaultRehashPolicy()`.

`Argon2Parameters.DEFAULT_MEMORY`, `DEFAULT_ITERATIONS` and `DEFAULT_PARALLELISM` describe the ArgonLane builder. The corresponding `RUST_CRYPTO_DEFAULT_*` constants describe the pinned RustCrypto profile. Both use `DEFAULT_OUTPUT_LENGTH` for PHC tags unless configured otherwise.

## Iteration calibration

Run calibration offline with your intended worker count, memory, lanes and workspace settings. The engine keeps its current iterations as a floor. The iteration ceiling is the lowest of the optional maximum, the verification policy ceiling (six by default) and the Argon2 limit. The encoded length policy can impose a lower ceiling. A nonpositive target or a ceiling below the floor is invalid.

```java
var engine = Argon2.id();
var result = engine.calibrateIterations(java.time.Duration.ofMillis(250), 6);
if (result.meetsTarget()) {
    var candidate = engine.toBuilder().iterations(result.iterations()).build();
    candidate.validatePasswordHashing();
    // Review candidate under representative service load before adopting it.
}
```

The one-argument overload uses the policy ceiling. `IterationCalibration` in the `report` package exposes `iterations()`, `median()`, `target()`, `meetsTarget()` and `limit()`. After a warm-up, each candidate runs three synthetic raw derivations with fixed public inputs. The search doubles the count until it reaches a ceiling or exceeds the target, then uses binary search within the bracket. If the floor already takes too long, the report keeps it and `meetsTarget()` returns false. No settings change automatically.

Use `result.limit()` in Java or `result.limit` in Kotlin to see why the search stopped.

| `CalibrationLimit` | Meaning |
| --- | --- |
| `TARGET_DURATION` | The next measured pass count took longer than the requested time. |
| `ITERATION_CEILING` | The chosen pass count reached the caller or policy ceiling. |
| `ENCODED_LENGTH` | The next pass count would make the PHC record too long. For example, `t=10` needs one more character than `t=9`. |
| `MINIMUM_EXCEEDS_TARGET` | The starting count already took too long. This is the only case where `meetsTarget()` returns false. |

A longer iteration field can rule out a candidate before measurement. The search still checks intermediate counts. An invalid starting profile or a runtime failure raises an exception.

Probes share the configured runtime, admission limits, cache, statistics and listeners. They validate a synthetic profile, skip random salt generation and never request peppers. Real key lookup, PHC formatting and live traffic can change timings. The target describes a single derivation. The full calibration can take longer and does not interrupt individual operations.

## Password profiles

`PasswordProfile` combines algorithm parameters and the salt length used for PHC writes. Use `PasswordProfile.from(engine)`, `PasswordProfile.from(storedHash)` or the `rfc9106LowMemory()` and `rfc9106HighMemory()` factories. For records without a version, use `PasswordProfile.from(storedHash, effectiveVersion)`. Only copy trusted settings. Profiles contain public metadata and sizes, with no salt, tag, or secret bytes. Apply a profile to an engine or Spring encoder builder with `profile(profile)`. A profile resolves variable output to the default 32-byte tag. Read the effective byte count directly with `profile.tagLength()` in Java or `profile.tagLength` in Kotlin. This makes it equal to a profile extracted from a matching stored hash. Applying that profile fixes the output length on the new builder. The original raw parameters remain variable. Changing a profile does not raise runtime or verification limits.
