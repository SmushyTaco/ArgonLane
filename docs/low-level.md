# Key derivation and low-level memory

[API guide](API.md)

Use `Argon2` for ordinary key derivation. Import `com.smushytaco.argonlane.lowlevel.Argon2Workspace` when managing scratch memory explicitly. The [Kotlin example](../examples/src/main/kotlin/example/HashExample.kt) uses `withWorkspace` to close the workspace at the end of the block.

For derivation, whole arrays and heap segments, including slices and read-only inputs, can share a 128-byte native staging block. The password, salt, output and one empty-input sentinel must fit. The private `al_packed` entry point checks the bounds, rejects overlap with the workspace and forwards the disjoint ranges to `al_run`. Java invokes the [native wipe path](passwords.md#character-encodings-and-erasure) on the entire staging block even on failure. Larger derivations, mixed layouts, peppers, associated data and block filling use the general binding. The runtime sizes a single staging area for heap copies and their empty-input sentinel before invoking Rust.

The runtime owns a confined arena for private derivation scratch when pooling and workspace locking are off. On all ten targets the Rust allocator supplies zeroed, 64-byte-aligned storage for a single private arena. Java revokes the arena's views before returning the allocation to Rust. Eligible unlocked staging follows the aligned workspace in the same allocation. Rust sees only the prefix as workspace. For protected staging the runtime always reserves separate pages against the temporary and global sensitive budgets, applies the configured lock policy before copying, and wipes the pages before unlocking and releasing them. Pooled, workspace-locked and caller-owned scratch keep their original lease and disposal rules.

For nonempty native password inputs with native salt and destination, no pepper or associated data and temporary locking off, the binding can borrow all three segments directly. Borrowed buffers remain the caller's responsibility. All paths require live, accessible inputs and writable, disjoint output. The runtime releases private scratch during admission cleanup and clears a published result on late cleanup failure.

Both `char[]` and `byte[]` are accepted for array password parameters. Binary buffer APIs take exact bytes. The output buffer determines the requested length, and a fixed output length in the parameters must agree. All lengths use bytes, including the [JCA specification](jca.md).

```java
byte[] deriveKey(char[] password, byte[] salt, int length)
void deriveKeyInto(char[] password, byte[] salt, byte[] out)
void deriveKeyInto(char[] password, byte[] salt, byte[] out, int offset, int length)
void deriveKeyInto(ByteBuffer password, ByteBuffer salt, ByteBuffer out)
void deriveKeyInto(MemorySegment password, MemorySegment salt, MemorySegment out)
void deriveKeyInto(char[] password, byte[] salt, MemorySegment out)
Secret deriveSecret(char[] password, byte[] salt, int length)
SecretKey deriveSecretKey(char[] password, byte[] salt, String algorithm, int length)
```

Reuse input views only within the lifetime of their buffers. For example, a batch that already owns one password array and separate salts can prepare the password view once. If the salt buffer is also reused, prepare its view once and refill that buffer before each call. Each view retains its backing array and reflects any later writes. Keep buffers exclusive to the caller during derivation and clear sensitive arrays when finished. Avoid keeping a password view in a static cache or thread local.

```java
// password and salt are caller-owned byte arrays. Each call gets a fresh output.
try {
    var passwordView = MemorySegment.ofArray(password);
    var saltView = MemorySegment.ofArray(salt);
    while (readNextSaltInto(salt)) {
        byte[] key = new byte[32];
        try {
            engine.deriveKeyInto(passwordView, saltView, MemorySegment.ofArray(key));
            useKey(key);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }
} finally {
    Arrays.fill(password, (byte) 0);
}
```

For a single call with whole byte arrays, use the array overload directly. See the [allocation benchmarks](benchmarks.md#prepared-segments-and-temporary-protection) for measurements with fresh and prepared views.

Pass exactly `engine.parameters().workspaceSize().toBytes()` bytes as scratch. Directly passing a larger workspace throws `IllegalArgumentException` before admission. To reuse a larger allocation, borrow its exact prefix. A view owns no allocation and inherits its parent's runtime reservation and page lock. It holds the parent exclusively until closed. Closing a view wipes the prefix and leaves the tail untouched. Close the owner to wipe all storage.

```java
try (var view = workspace.view(engine.parameters())) {
    engine.deriveKeyInto(password, salt, output, view);
}
```

```kotlin
engine.withWorkspace(workspace) { view ->
    engine.deriveKeyInto(password, salt, output, view)
}
```

Kotlin also provides `workspace.withView(parameters) { ... }` for a profile independent of an engine.

Every `deriveKeyInto` overload accepts an additional trailing `Argon2Workspace`. Password and salt are read as inputs and may share storage, including partially overlapping slices. Keep them stable for the entire call. The writable output range must be disjoint from both inputs. The entire workspace must be disjoint from both inputs and the output. For `fillMemory`, the writable block storage must be disjoint from both inputs. These rules apply to the actual ranges, so adjacent slices of the same allocation are fine. Keep all segments live and accessible throughout the call. Buffers consume their remaining range via duplicated views, leaving positions and limits unchanged. Invalid calls leave output untouched. Raw requests check salt and output lengths, key source, liveness and workspace budget before allocating the result. Native execution failures clear partially written output. Do not promise to erase copies made by a JCA provider or the JVM.

```java
try (var workspace = argon.runtime().allocateWorkspace(argon.parameters())) {
    argon.deriveKeyInto(password, salt, out, workspace);
    // The workspace is now cleared and can be reused.
}
```

| Type | API |
| --- | --- |
| `Argon2Workspace` | `allocate(parameters)`, `allocate(parameters, MemoryLock)`, `wrap(MemorySegment)`, `view(parameters)`, `blockCount()`, `size()`, `allocationSize()`, `isLocked()`, `isClosed()`, `clear()`, `close()` |
| `MemoryLock` | `OFF`, `BEST_EFFORT`, `REQUIRED`. Required fails before use if locking cannot be obtained. Report the actual result. |
| `Argon2Blocks` | `allocate(parameters)`, `allocate(parameters, MemoryLock)`, `wrap(MemorySegment)`, `blockCount()`, `size()`, `allocationSize()`, `getWord(long block, int word)`, `setWord(long block, int word, long value)`, `copyBlockTo(long block, MemorySegment target)`, `xorBlock(long target, long source)`, `BLOCK_BYTES`, `WORDS_PER_BLOCK`, `isLocked()`, `isClosed()`, `clear()`, `close()` |
| `Argon2.lowLevel()` | Returns `Argon2LowLevel` bound to the same parameters, secret and runtime. |

```java
// Argon2LowLevel uses raw byte segments.
void hashPasswordInto(MemorySegment password, MemorySegment salt, MemorySegment out)
void hashPasswordIntoWithMemory(MemorySegment password, MemorySegment salt,
                                MemorySegment out, Argon2Workspace memory)
void fillMemory(MemorySegment password, MemorySegment salt, Argon2Blocks blocks)
```

The same three low-level calls support byte arrays for the inputs and output. `fillMemory` exposes RustCrypto's specialized fill operation with a zero-length output in its initial hash. It leaves the filled blocks accessible until explicitly cleared or closed. It cannot be resumed to derive a key. A failure clears any partially filled blocks.

A block is 1,024 bytes, or 128 64-bit words. Allocate native memory with `arena.allocate(parameters.workspaceSize().toBytes(), Argon2Blocks.BLOCK_ALIGNMENT)` in Java or `arena.allocateArgon2Memory(parameters)` in Kotlin. Kotlin also exposes `parameters.workspaceAlignment` as a `Long`. The required alignment is 64 bytes and is checked against the native library at load time. Wrap the resulting segment with `Argon2Workspace.wrap` or `Argon2Blocks.wrap` and close the wrapper before closing the arena. Caller-owned storage must be writable, exclusively lent and valid for the entire operation. Wrapped memory is wiped on close and remains owned by the caller. Owned memory is wiped and released. The workspace rejects concurrent use, overlap with an input or output, and use after close. Closing must never free memory while native workers are using it. Heap-backed inputs can use bounded staging copies. Wrapping a native workspace requires an appropriate lifetime scope for parallel access.

[Upstream operations](https://docs.rs/argon2/0.6.0/argon2/struct.Argon2.html) and [memory block implementation](https://github.com/RustCrypto/password-hashes/blob/master/argon2/src/block.rs).

## Raw tag verification

```java
boolean matches = engine.verifyRaw(password, salt, expectedTag);
```

Use the same parameters, associated data and fixed secret as the original derivation. Supply a trusted salt and expected tag length. Both `byte[]` and strict UTF-8 `char[]` inputs work. The explicit encoding overload `verifyRaw(password, charset, salt, expectedTag)` returns false if the charset cannot represent the supplied characters. A variable-output engine derives exactly the tag length. A fixed profile rejects a different length. Invalid lengths, unavailable resources and rotating keyrings raise the same errors as raw derivation. PHC policy limits do not apply.

Raw and PHC verification derive and compare within one native call. Plain heap inputs with temporary locking off use `max(128, passwordBytes + saltBytes + 2 * tagBytes + 1)` bytes for both inputs, two disjoint tags and a sentinel. The packed range follows private scratch when possible. With temporary locking enabled, only requests fitting the 128-byte block use that layout.

For peppers, associated data, native inputs and larger protected requests, `al_verify` accepts independent candidate and expected ranges. The candidate follows the temporary lock policy. The caller-supplied expected tag uses spare space in the reservation where possible. If it cannot fit, a separate unlocked copy of that existing reference keeps the locked-page charge unchanged. Java requests in-place erasure of both temporary ranges before release. Rust checks the complete candidate with `ctutils::CtEq`, wipes it and returns the comparison status. Caller-owned inputs remain intact. Prefer `verify` for complete PHC records so the engine checks its verification policy.
