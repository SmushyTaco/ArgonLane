# Password hashes and verification

[API guide](API.md) | [Password migration](migration.md)

These signatures have both `char[]` and `byte[]` password overloads. The core avoids requiring immutable password strings. Salt generation uses a trusted JDK SecureRandom by default. PHC writes snapshot the salt before selecting a key. Derivation and encoding use the same bytes even if a listener later changes the caller's array.

```java
byte[] generateSalt()
byte[] generateSalt(int length)
String hash(char[] password)
String hash(char[] password, byte[] salt)
PasswordHash hashParsed(char[] password)
PasswordHash hashParsed(char[] password, byte[] salt)
PasswordHash hashCustom(char[] password, byte[] salt, Argon2Parameters parameters)
boolean verify(char[] password, String encoded)
boolean verify(char[] password, PasswordHash parsed)
Verification verifyDetailed(char[] password, String encoded)
Verification verifyDetailed(char[] password, PasswordHash parsed)
AssessedVerification verifyAndAssess(char[] password, String encoded)
AssessedVerification verifyAndAssess(char[] password, PasswordHash parsed)
boolean needsRehash(String encoded)
boolean needsRehash(PasswordHash parsed)
UpgradeResult verifyAndRehash(char[] password, String encoded)
UpgradeResult verifyAndRehash(char[] password, PasswordHash parsed)
RehashAssessment assessRehash(PasswordHash parsed)
RehashAssessment assessRehash(String encoded)
```

`PasswordHash.parse(String)` and `tryParse(String)` accept complete PHC strings. `of(Argon2Parameters, byte[] salt, byte[] tag)` constructs a validated value. Accessors include `encode()`, `parameters()`, `parameters(Version)`, `keyId()`, `salt()`, `tag()`, `hasExplicitVersion()`, `explicitVersion()`. Parsing and encoding preserve an absent version. `PasswordHash.encodedLength()` (Kotlin `encodedLength`) gives the canonical ASCII length, including optional fields. It stores only a count, so checking a policy limit requires no additional encoded PHC string. Read the following fields even when the record omits the revision. These reads never select a default version.

| Java accessor | Kotlin property | Stored value |
| --- | --- | --- |
| `algorithm()` | `algorithm` | Argon2 variant |
| `memory()` | `memory` | Requested size before workspace rounding |
| `iterations()` | `iterations` | Pass count |
| `parallelism()` | `parallelism` | Logical lanes |
| `associatedData()` | `associatedData` | Public context |
| `keyId()` | `keyId` | Public pepper selector, empty if absent |
| `saltLength()` | `saltLength` | Salt bytes |
| `tagLength()` | `tagLength` | Tag bytes |

The length accessors avoid copying the salt and tag. Use `parameters()` for a record with an explicit revision or `parameters(Version)` when you know the missing revision. Equality and hash codes include the parameters, explicit version presence, salt and tag. Use `verify` for authentication. Structural equality is intended for stored values. Require an explicit compatibility policy before verifying versionless hashes. Avoid arbitrary PHC extensions or silent parameter loss.

For authentication alone, use `verify`. A rotating keyring opens the stored key directly. An unavailable current write key or failing migration callback cannot prevent verification when the required read key is available. `verifyDetailed` returns the authentication status without resolving the current write key or consulting a rehash policy. Both methods accept a PHC string or a parsed record. For versionless records, `explicitVersion()` is empty and verification uses the configured compatibility rule.

## Shared verification outcomes

The sealed `VerificationOutcome` interface provides `status()`, `matches()`, `unmappable()` and `violation()` on `Verification`, `AssessedVerification` and `UpgradeResult`. A match can leave the credential unchanged. Check `replacementGenerated()` on the upgrade result separately.

```java
VerificationOutcome check = engine.verifyDetailed(password, stored);
boolean authenticated = check.matches();
boolean encodingRefused = check.unmappable();
```

Status is `MATCH`, `MISMATCH`, `UNMAPPABLE`, `MALFORMED`, `DISALLOWED` or `UNKNOWN_KEY_ID`. `MALFORMED` describes a malformed PHC record. `UNMAPPABLE` describes valid password characters outside the selected encoding. Boolean verification returns false for all nonmatches. Operational failures such as unavailable native code, admission timeouts, key-store outages and allocation failures throw typed exceptions. Reject malformed encodings, duplicate fields, integer overflow and resource excess before allocating the large workspace. Compare tags in constant time.

`violation()` returns an `Optional<PasswordPolicyViolation>` containing the first rejected constraint exactly when the status is `DISALLOWED`. A rejected password has no assessment or replacement. Keep these details in application diagnostics and return a generic authentication failure to the caller.

When several checks could fail, verification follows the same order for PHC text and a parsed `PasswordHash`.

1. Check `maxEncodedLength` against the PHC text length or the parsed record’s cached `encodedLength()`. An oversized record returns `DISALLOWED` with `ENCODED_LENGTH` before copying or converting the password. Boolean verification returns `false`, and migration returns `AUTHENTICATION_FAILED`. Migration planning reports `ENCODED_LENGTH` even if the version is missing.
2. Parse text that fits the limit. Invalid PHC syntax yields `MALFORMED`.
3. Check the supplied password bytes or encode the characters under `maxPasswordSize`. A password that exceeds the byte limit yields `PASSWORD_LENGTH`. Conversion can also detect malformed or unmappable characters.
4. Resolve the stored version and check associated data, algorithm, version, memory, iterations, parallelism, salt length, tag length and key ID before authentication.

Both limits are inclusive. For example, with `maxPasswordSize(MemorySize.ofBytes(1))`, the character `é` fits in ISO-8859-1 (one byte) and exceeds the limit in UTF-8 (two bytes). Supplying the single byte `0xE9` directly also fits. When migrating between charsets, the source checks the original encoding and the destination checks the replacement encoding. Raw key derivation uses separate limits.

The byte limit also applies to compact encodings. For example, a trusted charset that packs four digits into two bytes can accept those digits under a two-byte limit. Spring and core migration check the encoder output when the UTF-16 length alone cannot establish that the input is too long. Before copying an unusually long character sequence, Spring may run a bounded encoding check and erase its temporary byte array. The actual operation checks the stable copy again. The separate character limit for third-party Spring routes still applies.

| Example refusal | Status | Violation |
| --- | --- | --- |
| Password exceeds the byte ceiling after encoding | `DISALLOWED` | `PASSWORD_LENGTH` |
| PHC text exceeds the length ceiling | `DISALLOWED` | `ENCODED_LENGTH` |
| Requested memory exceeds the configured maximum | `DISALLOWED` | `MEMORY_COST` |
| A record omits the revision and no compatibility rule is set | `DISALLOWED` | `MISSING_VERSION` |
| A required pepper key ID is missing or unknown | `UNKNOWN_KEY_ID` | Empty |
| The selected charset cannot represent the password | `UNMAPPABLE` | Empty |
| Incorrect password | `MISMATCH` | Empty |

The verification constructors require a constraint for `DISALLOWED` and reject it for every other status. `MISSING_KEY_ID` remains a migration planning diagnostic available through `MigrationDecision.sourceViolation()`. Boolean verification and Spring `matches` continue to return false for refusals.

Use `verifyAndAssess` when the caller needs a migration decision as well. The returned `AssessedVerification` exposes `status()`, `matches()`, `violation()`, `assessment()`, `needsRehash()` and `reasons()`. An absent assessment means authentication failed and policy evaluation was skipped. A present assessment can recommend keeping the current record even when it lists differences. `UpgradeResult.verification()` returns this same result type. Use `needsRehash()` to read the policy decision.

```java
Verification check = engine.verifyDetailed(password, stored);
if (check.matches()) {
    // Authentication succeeded without contacting the write-key provider.
}
```

`hash.parameters()` requires an explicit revision. When the source format omits it, use `hash.parameters(effectiveVersion)` with the revision established by the source verifier. A missing revision in the no-argument form or a conflict with a stored revision throws `IllegalArgumentException`. Resolving a revision leaves `encode()` and `explicitVersion()` unchanged. Kotlin also offers `hash.explicitParametersOrNull`.

Both `assessRehash` and `needsRehash` have twelve overloads. Choose PHC text (`String`) or a parsed `PasswordHash` as the first argument. Each accepts these six argument lists.

| Arguments after the record | Source revision | Input for the policy |
| --- | --- | --- |
| None | Stored or configured fallback | UTF-8 |
| `Charset` | Stored or configured fallback | Specified charset |
| `PasswordEncoding` | Stored or configured fallback | Binary or text |
| `Version` | Supplied and checked | UTF-8 |
| `Version, Charset` | Supplied and checked | Specified charset |
| `Version, PasswordEncoding` | Supplied and checked | Binary or text |

If the record omits its revision, supply one established by a trusted verifier or configure `versionlessAs`. Without either, both methods throw `IllegalArgumentException` before consulting the keyring. A supplied revision must agree with any explicit revision. The source record stays unchanged, including the result of `hasExplicitVersion()`. The destination engine determines the target revision.

```java
// The source application established Argon2 1.0 for this legacy record.
boolean rewrite = destination.needsRehash(encoded, Version.V10);

// If you need the reasons, get the recommendation from the same assessment.
var assessment = destination.assessRehash(parsed, Version.V10, PasswordEncoding.binary());
boolean recommended = assessment.recommended();
```

These calls inspect metadata only. They do not authenticate a password or change verification policy. Authentication still reports `DISALLOWED` for a versionless record when no interpretation is configured.

`verifyAndRehash` accepts either password representation and either PHC text or a parsed `PasswordHash`. It returns an `UpgradeResult` with `verification()`, `violation()`, `replacement()` and `retainedProfile()`. A failed comparison never produces a replacement. Use `reductions()` and `wouldDowngrade()` for the proposed writer settings. Use `appliedReductions()` and `downgraded()` for the generated replacement. Both sets are immutable and empty after failed authentication.

```java
var stored = PasswordHash.parse(encoded);
var result = engine.verifyAndRehash(password, stored);
if (!result.matches()) {
    denyLogin();
} else if (result.replacement().isPresent()
        && !replaceIfUnchanged(encoded, result.replacement().orElseThrow().encode())) {
    denyLogin();
} else {
    completeLogin();
}
```

The engine resolves an unspecified PHC output length to 32 bytes once for profile comparisons. An explicit 32-byte target and the implicit default give the same assessment. This leaves variable-length raw derivation unchanged. Matching profiles still require the appropriate version, salt length, encoding and key checks. The engine evaluates a custom rehash policy on every assessment and preserves the selected write key.

`assessRehash` and `needsRehash` inspect metadata without authenticating. `reasons()` lists reasons to rewrite. `recommended()` reports the policy decision. `reductions()` returns an immutable set of `CostReduction` values. `wouldDowngrade()` is true exactly when that set is nonempty. Lane count alone does not imply greater strength. For mixed profiles the default defers a target rewrite. If key rotation is required it retains the verified profile and salt length, chooses a fresh salt and uses the current key. An explicit `RehashPolicy` returning true authorizes the target even if a protected parameter decreases. Returning false keeps the effective source algorithm, version, memory, iterations, parallelism, salt length and tag length during mandatory rotation. The new key ID, fresh salt and any explicitly permitted change of associated data still apply. If the destination cannot accept the retained profile, migration defers the write. Keep callbacks safe for unauthenticated metadata.

| Reduction | Configured target compared with the effective source |
| --- | --- |
| `MEMORY` | Fewer requested KiB |
| `ITERATIONS` | Fewer passes |
| `VERSION` | Earlier Argon2 revision |
| `SALT_LENGTH` | Shorter salt |
| `OUTPUT_LENGTH` | Shorter tag |

For example, moving from 128 MiB and one pass to 64 MiB and two passes yields `ITERATIONS` in `reasons()` and `MEMORY` in `reductions()`. The default policy declines this rewrite. A required key rotation can still retain the original profile. The reductions describe the configured target before retention. Inspect `plan.replacementProfile()` for the actual proposed write.

A custom policy sees the request before making its decision. Inspect `context.migrationIntent()` for `NONE`, `ENGINE_CHANGE`, `ROUTE_CHANGE` or `ENGINE_AND_ROUTE_CHANGE`. A different engine requests a rewrite even at equal cost. The core builder's `routeChanged(true)` signals a route rewrite. Spring signals both changes when a distinct legacy engine writes through a new route. A same-engine alias requests a route rewrite when `upgradeLegacyIds(true)` is set. Ordinary profile checks report `NONE`.

Use `context.migrationRequested()` (Kotlin `context.isMigrationRequested`) to include charset changes. A charset-only conversion has `MigrationIntent.NONE` and `context.charsetChanged() == true`. Inspect `wouldDowngrade()` before returning true. Migration intent alone grants no permission to reduce costs, remove a pepper or change associated data.

After planning, read `decision.assessment()` even if the decision has no write plan. After verification, use `result.assessment()` or the Spring listener's `report.assessment()`. Each available assessment retains the original `migrationIntent()`. Engine and route reasons appear only after approval. The callback can already see a charset change in `context.reasons()`.

| Change | Reason | Java assessment | Kotlin assessment |
| --- | --- | --- | --- |
| Write through another engine | `ENGINE_CHANGE` | `engineChanged()` | `engineChanged` |
| Rewrite a credential route | `ROUTE_CHANGE` | `routeChanged()` | `routeChanged` |
| Convert the password encoding | `CHARSET_CHANGE` | `charsetChanged()` | `charsetChanged` |

These reasons can coexist. For example, switching engines and retiring a legacy ID yields both `ENGINE_CHANGE` and `ROUTE_CHANGE`. A same-engine, same-route charset conversion adds only `CHARSET_CHANGE` to an otherwise current profile. Use `assessment.migrationRequested()` (Kotlin `assessment.isMigrationRequested`) for any of the three requests, including a declined one. An ordinary cost increase or key rotation alone leaves that flag false. Use `recommended()` to check the write decision and authenticate the original credential before writing.

For example, if policy declines a request to retire a legacy Spring alias on the same engine, the assessment has `migrationIntent() == MigrationIntent.ROUTE_CHANGE` and `migrationRequested() == true`. Both `routeChanged()` and `recommended()` are false. If the rewrite was approved but a later write failed, `routeChanged()` and `recommended()` remain true and `status()` is `DEFERRED`. Only `MIGRATED` indicates a generated replacement.

```java
result.assessment().ifPresent(comparison -> {
    boolean requested = comparison.migrationIntent().routeChangeRequested();
    boolean approved = comparison.routeChanged();
    // Record requested and approved separately from result.status().
});
```

```kotlin
report.assessmentOrNull?.let { comparison ->
    val requested = comparison.migrationIntent.engineChangeRequested
    val approved = comparison.engineChanged
    // A policy veto can leave requested true and approved false.
}
```

The callback receives an immutable `RehashContext`. Its `reasons()` and `reductions()` sets are computed once and reused throughout that decision. `wouldDowngrade()` reads the same reductions. Approval and mandatory rotation still run for each assessment. The default policy uses the same comparison logic without constructing a callback context.

`RehashContext` is now a final value class. Its constructors and Java component-style accessors are unchanged. Replace any record patterns with accessor calls. Kotlin callers can import `com.smushytaco.argonlane.kotlin.*` to keep property syntax such as `context.migrationIntent` and `context.reasons`.

Use `stored()` for the original record and `effectiveParameters()` for the version used during verification. The proposed `target()` includes the selected key ID and effective PHC tag length. Variable output resolves to 32 bytes for this comparison. Raw key derivation remains variable. Compare `sourceProfile()` and `targetProfile()` (Kotlin `sourceProfile` and `targetProfile`) to include the salt lengths. A raw-only output size outside PHC bounds remains inspectable through `target()`, while `targetProfile()` throws `PasswordPolicyException` with `OUTPUT_LENGTH`. The context also exposes `targetSaltLength()`, immutable `reasons()` and `reductions()`, and `wouldDowngrade()`. A single `verifyAndRehash` operation selects the write ID once and uses that same ID for its replacement. Keep old keys readable during rotation.

When constructing a context directly, pass `new RehashContext(stored, effectiveParameters, target, targetSaltLength, requiresKeyRotation, migrationIntent)`. The context derives its reasons from the two profiles. A missing or changed revision contributes `VERSION`, even if an earlier target revision also appears in the reductions. Only the keyring can establish whether a different identifier requires rotation. Passing `true` requires a nonempty target ID different from the stored ID. Custom approval and any approved engine and route changes appear in the subsequent assessment.

The three-argument `RehashAssessment(reasons, recommended, reductions)` infers the original engine and route request from the approved reasons. Supply a fourth `MigrationIntent` to represent a declined request. For an approved rewrite the supplied intent must match the engine and route reasons exactly. Charset changes remain independent. The intent participates in record equality.

When constructing a `RehashAssessment`, include `RehashReason.VERSION` whenever the reductions contain `CostReduction.VERSION`, even if a custom policy approves the downgrade. An upgrade from v1.0 to v1.3 has the version reason alone. A downgrade from v1.3 to v1.0 has both the reason and the reduction. A recommended rewrite with reductions requires a mandatory rotation, explicit custom approval, or an approved engine change. A route or charset change alone cannot authorize lower costs.

Exceptions from your `RehashPolicy` propagate unchanged through `planRehash`, `canUpgradeAutomatically` and `verifyAndMigrate`. Return `false` to decline a discretionary rewrite. Mandatory key rotation remains enabled. If the destination key provider fails to select or open the write key, migration reports `WRITE_KEY_UNAVAILABLE`. Planning selects a key ID without opening the key. For an Argon2 write with an automatically generated salt, the engine validates the password, PHC profile, encoded size and fixed workspace budget before requesting random bytes. Supplied salts bypass the random source. Exceptions from the salt generator propagate unchanged, even if the exception type also represents a key, policy or admission failure. Live admission failures during the replacement write preserve successful authentication and report the admission reason.

## Character encodings and erasure

Keep UTF-8 for new records. For legacy records choose the original trusted `Charset` explicitly for each call. The PHC text does not record that choice. An incorrect encoding can yield different bytes even for identical characters. ArgonLane never substitutes characters. If a user enters `café` for a legacy US-ASCII record, the password contains valid Unicode but cannot be encoded. Here is how each operation handles that case.

| Operation | Outcome for unmappable text |
| --- | --- |
| `verify`, `verifyRaw`, Spring `matches` | `false` |
| `verifyDetailed`, `verifyAndAssess` | `status()` is `UNMAPPABLE` |
| `verifyAndRehash` | `status()` is `UNMAPPABLE`, with no replacement |
| `verifyAndMigrate` | `AUTHENTICATION_FAILED` for the source, or `DEFERRED` with `DESTINATION_ENCODING_UNSUPPORTED` for an authenticated conversion |
| `writeAfterAuthentication` | `DESTINATION_ENCODING_UNSUPPORTED` |
| Ordinary hashing, raw derivation and `PasswordBuffers.withEncoded` | `MalformedPasswordException` |

Verification stops before derivation or policy assessment on an unmappable input. If a custom charset requires pairs of characters and receives a single valid digit, the same unmappable outcomes apply even when its encoder reports an incomplete sequence. Invalid PHC records and input limits can be rejected before encoding finishes. Core encoding still throws `MalformedPasswordException` for malformed UTF-16, such as an unpaired surrogate. Spring treats malformed password text as a failed match. PHC byte ceilings include any byte order mark or final encoder output.

```java
var charset = java.nio.charset.StandardCharsets.ISO_8859_1;
try {
    boolean matches = engine.verify(password, charset, stored);
    // Only after authentication, a new engine.hash(password) writes strict UTF-8.
} finally {
    PasswordBuffers.wipe(password);
}
```

Use `PasswordBuffers.requireEncodable(charset)` to validate configured encodings. Decode-only charsets such as `ISO-2022-CN` raise `IllegalArgumentException`. The same check runs when configuring migrations, JCA key specifications and Spring adapters. A valid charset can still lack a particular character.

Every character-password operation in core and JCA has an overload with `Charset` immediately after `char[]`. Existing calls default to UTF-8. A configured migration reads with its source charset and the resulting plan writes with its destination charset. `verifyAndRehash` uses one encoding for both operations. Use `PasswordMigration` for different encodings. Use `hash(password, charset)` or `hash(password, charset, salt)`, and `verify(password, charset, stored)` with either a string or a parsed `PasswordHash`. For key derivation use `deriveKey(password, charset, salt, length)`. For additional byte-based APIs, `PasswordBuffers.withEncoded(password, charset, bytes -> ...)` erases its temporary storage on success and failure. Keep the bytes inside the callback. This general helper does not impose an engine policy before encoding. Prefer the bounded PHC overloads when handling login requests.

`com.smushytaco.argonlane.password.PasswordBuffers.wipe` overwrites an entire `byte[]` or `char[]`, the remaining range of a writable `ByteBuffer` or `CharBuffer`, or the supplied `MemorySegment` slice. Buffer positions, limits and marks are unchanged. Wiping never closes the arena or removes other copies made by the application, JVM or charset provider.

For writable nonempty native segments and ordinary direct buffers, ArgonLane uses RustCrypto `zeroize` through the verified native bridge. The first such wipe may load the bridge. Give the operation exclusive access to the range until it returns. Wiping a slice does not touch its parent outside the slice. Kotlin `wipe()` extensions use the same implementation.

ArgonLane caches the verified native wipe function. A failed bridge load leaves the next call free to retry. Each wipe still checks the current buffer range and retains the segment scope through the call. The cached function holds no caller buffer or address. After warmup, HotSpot can eliminate temporary segment views for direct buffers. Allocation depends on the JVM and on which buffer types reach the same call site. See the [buffer benchmarks](benchmarks.md#memory-management-and-locking).

Heap arrays, heap segments and memory mappings use Java writes. A missing, rejected or disabled native bridge also leaves Java cleanup available. These writes are best effort and have no explicit compiler-resistant erasure guarantee. No Java heap address is passed to Rust for wiping. Wiping a mapping does not guarantee erasure of persistent copies. These fallback rules apply only to cleanup. Argon2 operations still require a valid native bridge.

ArgonLane can encode directly into a temporary native buffer and borrow it through verification and replacement. The buffer is erased before its scope closes. This avoids creating an intermediate Java byte array for eligible inputs. See [temporary memory policy](memory-locking.md) for the size and locking rules. Cross-charset migration still needs a stable character snapshot. The public `PasswordBuffers.withEncoded` callback always receives an exact-length Java array and must finish using it before returning.

### Reusing a segment for repeated wipes

When the same code handles both ordinary direct buffers and arena-backed buffers, converting each buffer to a segment can allocate a temporary object on the JVM heap. If you already own a reusable buffer, create one view per buffer and reuse it. For occasional wipes, `PasswordBuffers.wipe(buffer)` remains the simplest option.

`MemorySegment.ofBuffer` captures the **remaining range at the time of the call**. A fixed range can be wiped repeatedly with `PasswordBuffers.wipe(view)`. Later cursor changes do not change that range. For changing ranges, capture a full view at position zero with the limit at capacity, then slice it using the current byte offsets.

**Java**

```java
import com.smushytaco.argonlane.password.PasswordBuffers;
import java.lang.foreign.MemorySegment;
import java.nio.ByteBuffer;

ByteBuffer buffer = ByteBuffer.allocateDirect(4096);
MemorySegment storage = MemorySegment.ofBuffer(buffer);

// Repeat for each range. This example selects bytes 8 through 39.
buffer.position(8).limit(40);
PasswordBuffers.wipe(storage.asSlice(buffer.position(), buffer.remaining()));
```

**Kotlin**

```kotlin
import com.smushytaco.argonlane.kotlin.wipe
import java.lang.foreign.MemorySegment
import java.nio.ByteBuffer

val buffer = ByteBuffer.allocateDirect(4096)
val storage = MemorySegment.ofBuffer(buffer)

buffer.position(8).limit(40)
storage.asSlice(buffer.position().toLong(), buffer.remaining().toLong()).wipe()
```

Both examples leave the cursor unchanged. If reading advanced the position past the secret, wipe the original sensitive range, since the remaining range excludes bytes already read. Offsets here are in bytes and apply to a `ByteBuffer`.

Keep the view local to the buffer owner. A segment can keep its backing storage alive. Release references when returning a buffer to a pool, wipe before closing the arena, and respect thread confinement. The same access checks and native erasure rules apply. See the [benchmark guide](benchmarks.md#memory-management-and-locking) to measure this on your JVM.

## Pepper handling

A rotating keyring and a nonempty static key ID cannot coexist on an engine. Java, Kotlin and Spring reject the combination with `IllegalArgumentException` at construction, regardless of setter order. Even a static ID that happens to match today's write ID would become stale after rotation. The conflict check never queries the provider.

When converting an existing engine, clear the ID after copying its settings. Keep each historical ID on its stored credential so verification can select the original key.

```java
var rotating = previous.toBuilder().clearKeyId().keyring(keys).build();
var encoder = ArgonLanePasswordEncoder.builder()
        .profile(trustedProfile).clearKeyId().keyring(keys).build();
```

```kotlin
val rotating = argon2 {
    profile(trustedProfile)
    clearKeyId()
    keyring = keys
}
```

Calling `previous.withKeyring(keys)` directly requires an empty configured ID. A fixed secret can still carry a static public ID. The keyring restriction applies to engine configuration. It leaves stored records and per-call `hashCustom` ID checks unchanged.

```java
try (var pepper = Secret.copyOf(pepperBytes)) {
    String stored = argon.withSecret(pepper).hash(password);
    boolean ok = argon.withSecret(pepper).verify(password, stored);
}
```

`Secret` owns a wipe-on-close native copy, with `copyOf(byte[])`, `copyOf(MemorySegment)`, `length()`, `isClosed()` and `close()`. `withSecret(Secret)` returns a borrowing engine view. It cannot be used after closing the secret. The view preserves the secret for custom hashes. Use `engine.usesPepper()` to check whether a fixed secret or keyring is configured. A public key ID alone has no such effect. After authentication, `usesPepper(stored)` distinguishes a keyring's legacy unpeppered reads from protected records. A fixed secret applies even when the identifier is absent. With a keyring, ordinary writes always use the current ID. A `hashCustom` request may omit the ID or specify that same ID. A conflicting ID fails before opening the key.

`Secret.copyOf(MemorySegment)` checks size, lifetime and thread access before allocating the copy. Keep the source alive until copying finishes. An empty, oversized, closed or inaccessible source raises `IllegalArgumentException`. If native storage allocation fails during a copy or `deriveSecret`, the library closes the new arena and reports `MemoryAllocationException` with stage `ALLOCATE` and reason `OUT_OF_MEMORY`. When enabled, JFR records one `Failure` event per failed allocation.

For rotation, `withKeyring(PepperKeyring)` selects the write ID with `currentKeyId()`. Each successful `open(KeyId)` must hand ArgonLane a fresh, open `Secret`. ArgonLane closes it after use. Return `Optional.empty()` for an unknown ID and throw on provider outages. Allow old IDs explicitly. Never use an untrusted ID as a file path or arbitrary key-store lookup.

Keep the runtime open until the operation finishes. ArgonLane checks it before selecting a write ID and again before opening a key. This includes key selection during migration planning. A closed runtime raises `IllegalStateException` before the lookup, even if the provider is offline.

An unknown read ID gives `UNKNOWN_KEY_ID`. A keyring that returns an already-closed secret causes `PepperProviderException` during verification or ordinary hashing. Neither case retries without a pepper. Reading legacy records without a key ID requires explicit opt-in. If the destination key arrives closed after successful authentication, `verifyAndMigrate` and `writeAfterAuthentication` report `WRITE_KEY_UNAVAILABLE` and provide no replacement. Keep the existing credential.
