# RustCrypto correspondence

[API guide](API.md)

| RustCrypto public surface | JVM equivalent |
| --- | --- |
| Algorithm IDs, version conversion, defaults, constant bounds | `Algorithm`, `Version`, `Argon2Limits`, `rustCryptoDefaults()` |
| Params, builders, conversions, formatting, optional output length | `Argon2Parameters` and its builder, parameter codecs and size queries |
| `PhcMetadata`, `KeyId` and `AssociatedData` | Immutable binary values, base64 conversion and field-specific bounds |
| `new`, `new_with_secret`, `From<Params>`, `params` | `builder`, `withSecret`, `of`, `parameters` |
| `hash_password_into`, `Kdf`, `Pbkdf` | Raw key output, JCA and direct FFM overloads |
| `hash_password_into_with_memory` | Explicit owned and borrowed workspaces |
| `fill_memory` | Explicit low-level block output with a separate lifetime |
| `Block` | Allocation, word access, copying, XOR and erasure |
| Random-salt, supplied-salt and customized hashing | `hash`, `hashParsed`, `hashCustom` and injected RNG |
| PHC object and text verification | `PasswordHash` plus both forms of `verify`, `verifyDetailed` and `verifyAndAssess` |
| Errors | Separate bridge status codes for each error of the pinned crate |
| Rayon and zeroization features | Bounded runtime and cleanup on all supported paths |

This scope covers algorithm operations exported by [RustCrypto argon2](https://docs.rs/argon2/0.6.0/argon2/). Generic Rust traits such as Clone, Debug and From become ordinary JVM idioms. Dependencies re-exported by the crate do not bring their entire unrelated APIs into scope. Private compression functions, undocumented symbols and unstable Rust layouts stay private.

See [CONTRIBUTING](../CONTRIBUTING.md) for the verification and release commands.

## Native source layout

The [ABI entry points](../argonlane-native/src/lib.rs) expose the same private ABI on all ten targets. The `al_zeroize` entry point erases an exclusively borrowed native range in place, including any padding. It uses the `Zeroize` implementation for slices of `MaybeUninit<u8>` so the wipe does not require reading or initializing padding first.
[Execution](../argonlane-native/src/execution.rs) validates buffers and manages workspace erasure.
[Worker pools](../argonlane-native/src/workers.rs) own the Rayon threads.
[Status translation](../argonlane-native/src/status.rs) maps upstream errors to the JVM contract.
[Page locking](../argonlane-native/src/locking/mod.rs) checks arguments before dispatching to
[Unix](../argonlane-native/src/locking/unix.rs) or [Windows](../argonlane-native/src/locking/windows.rs).
The [native regression suite](../argonlane-native/src/tests.rs) checks interoperability and ABI invariants.
